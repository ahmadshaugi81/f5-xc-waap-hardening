#!/usr/bin/env python3
"""
F5 Distributed Cloud - HTTP Load Balancer posture check and hardening, with rollback.

Modes:
  dry-run   check every load balancer and write a report, change nothing (default)
  apply     back up, then harden load balancer by load balancer after confirmation
  rollback  restore every load balancer from one run, or a single one
  backup    back up every load balancer, change nothing

Run without options to be asked for everything:
  python3 xc_http_lb_harden.py             (English)
  python3 xc_http_lb_harden.py --lang id   (Indonesian)
Or go straight to a mode:
  python3 xc_http_lb_harden.py --mode apply --tenant mytenant -n app1
  python3 xc_http_lb_harden.py --mode backup --tenant mytenant -n all
  python3 xc_http_lb_harden.py --rollback backup-http-lb/<run>
  python3 xc_http_lb_harden.py --rollback backup-http-lb/<run>/<namespace>/<lb>.before.json

The API token is always asked for with a hidden prompt. It is never saved.
"""

import argparse
import concurrent.futures
import copy
import csv
import datetime
import difflib
import getpass
import http.client
import io
import json
import math
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BACKUP_ROOT = os.path.join(BASE_DIR, "backup-http-lb")
REPORT_ROOT = os.path.join(BASE_DIR, "report-http-lb")
BACKUP_KIND = "xc-http-lb-backup"
NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
TIMEOUT, QUERY_TIMEOUT = 60, 20  # seconds; metric and log queries give up sooner
LANG = "en"  # set by --lang


def tr(english, indonesian=None):
    """Return the text in the selected language. Keep both versions side by side."""
    return indonesian if LANG == "id" and indonesian is not None else english


class Quit(Exception):
    pass


class ApiError(Exception):
    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects, so the token cannot be sent to another host."""

    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, base, secret):
        self.base = base
        self._secret = secret
        self._opener = urllib.request.build_opener(
            NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))

    def _call(self, method, path, params=None, body=None, timeout=TIMEOUT):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url, method=method)
        req.add_header("Authorization", "APIToken " + self._secret)
        req.add_header("Accept", "application/json")
        if body is not None:
            req.data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            try:
                text = e.read().decode("utf-8", "replace")[:600]
            except (OSError, http.client.HTTPException):
                text = ""
            redirect = tr(" (redirect: check the tenant address)",
                          " (redirect: cek alamat tenant)")
            hint = {301: redirect, 302: redirect,
                    401: tr(" (token is wrong or expired)", " (token salah atau expired)"),
                    403: tr(" (token has no permission)", " (token tidak punya izin)")}
            raise ApiError(f"HTTP {e.code}{hint.get(e.code, '')}: {text}", e.code) from None
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            raise ApiError(tr(f"connection failed: {getattr(e, 'reason', e)}",
                              f"koneksi gagal: {getattr(e, 'reason', e)}")) from None
        try:
            return json.loads(raw) if raw.strip() else {}
        except ValueError:
            raise ApiError(tr("response is not JSON (check the tenant address)",
                              "response bukan JSON (cek alamat tenant)")) from None

    def get(self, path, params=None):
        for attempt in range(4):
            try:
                return self._call("GET", path, params)
            except ApiError as e:
                if e.code not in (429, 503) or attempt == 3:
                    raise
                time.sleep(2 ** attempt)

    def put(self, path, body):
        # Never retried automatically: an update with an unknown result is checked by GET.
        return self._call("PUT", path, body=body)

    def create(self, path, body):
        return self._call("POST", path, body=body)

    def query(self, path, body):
        """Read-only POST used by the metric and log APIs."""
        for attempt in range(4):
            try:
                return self._call("POST", path, body=body, timeout=QUERY_TIMEOUT)
            except ApiError as e:
                if e.code not in (429, 503) or attempt == 3:  # 429: about 20 queries at once
                    raise
                time.sleep(2 ** (attempt + 1))


def has(d, key):
    return isinstance(d, dict) and d.get(key) is not None


def first_present(d, keys):
    return next((k for k in keys if has(d, k)), None)


def set_choice(d, group, key, value):
    """Set one member of a oneof group and remove the others."""
    for k in group:
        d.pop(k, None)
    d[key] = value


def write_private(path, text):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    part = path + ".part"
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(part, path)


def unused_path(directory, stem):
    path, n = os.path.join(directory, stem + ".json"), 2
    while os.path.exists(path):
        path, n = os.path.join(directory, f"{stem}-{n}.json"), n + 1
    return path


HELP = ("""
  How to answer:
    y = yes
    n = no, go to the next question or load balancer
    q = quit. Load balancers already updated stay updated,
        the rest are not changed.""", """
  Cara menjawab:
    y = ya
    n = tidak, lanjut ke pertanyaan atau LB berikutnya
    q = keluar. LB yang sudah di-update tetap ter-update,
        sisanya tidak diubah.""")


def ask(prompt, choices, default=None, hint=None):
    """Ask until one of the choices is given. 'q' always quits."""
    while True:
        try:
            ans = input(prompt).strip().lower()
        except EOFError:
            raise Quit from None
        if ans == "q":
            raise Quit
        if not ans and default:
            return default
        if ans in choices:
            return ans
        print(hint or tr(f"    Please answer one of: {', '.join(choices)}, or q to quit.",
                         f"    Jawab salah satu: {', '.join(choices)}, atau q untuk keluar."))


def yes(prompt):
    return ask(f"{prompt} [y/n/q]: ", ("y", "n"), hint=tr(*HELP)) == "y"


def ask_start(count):
    """The first question. Unlike the later ones, "n" stops here."""
    print(tr(f"\nStart hardening? Load balancers to review: {count}, one at a time."
             "\nNothing is sent until you confirm it for each load balancer."
             "\n    y = start with the first load balancer"
             "\n    n = stop here, nothing is changed",
             f"\nMulai hardening? Ada {count} LB, diproses satu per satu."
             "\nBelum ada yang dikirim sampai Anda konfirmasi di tiap LB."
             "\n    y = mulai dari LB pertama"
             "\n    n = berhenti di sini, tidak ada yang diubah"))
    if ask(tr("Choose [y/n]: ", "Pilih [y/n]: "), ("y", "n")) == "n":
        raise Quit
    print(tr(*HELP))


def resolve_namespaces(client, text):
    if text.strip().lower() == "all":
        data = client.get("/api/web/namespaces")
        return sorted({i["name"] for i in data.get("items") or [] if i.get("name")} | {"shared"})
    names = list(dict.fromkeys(x.strip() for x in text.split(",") if x.strip()))
    bad = [n for n in names if not NAME_RE.match(n)]
    if bad or not names:
        raise ValueError(tr(f"invalid namespace: {', '.join(bad) or '(empty)'}",
                            f"namespace tidak valid: {', '.join(bad) or '(kosong)'}"))
    return names


def tenant_url(text):
    text = text.strip().rstrip("/")
    if not text:
        raise ValueError(tr("tenant is required", "tenant wajib diisi"))
    if "://" not in text:
        text = "https://" + (text if "." in text else f"{text}.console.ves.volterra.io")
    u = urllib.parse.urlsplit(text)
    if not u.hostname or (u.scheme != "https" and u.hostname != "localhost"):
        raise ValueError(tr("tenant address must use https", "alamat tenant harus https"))
    return f"{u.scheme}://{u.netloc}"


# --------------------------------------------------------------------------- #
# Objects in the tenant
# --------------------------------------------------------------------------- #
LB_KIND = "http_loadbalancers"
# Returned by GET but not accepted by Replace.
READ_ONLY = ("auto_cert_info", "cert_state", "dns_info", "host_name", "internet_vip_info",
             "state", "downstream_tls_certificate_expiration_timestamps")


def quote(text):
    return urllib.parse.quote(text, safe="")


def collection(ns, kind=LB_KIND):
    return f"/api/config/namespaces/{quote(ns)}/{kind}"


def object_path(ns, name, kind=LB_KIND):
    return f"{collection(ns, kind)}/{quote(name)}"


def fetch_lb(client, ns, name):
    """Return (replace_form, raw_get_response). replace_form is a ready PUT body."""
    raw = client.get(object_path(ns, name), {"response_format": "GET_RSP_FORMAT_FOR_REPLACE"})
    form = raw.get("replace_form")
    if not (isinstance(form, dict) and form.get("spec")):
        raw = client.get(object_path(ns, name))
        meta, spec = raw.get("metadata"), raw.get("spec")
        if not (isinstance(meta, dict) and isinstance(spec, dict) and spec):
            raise ApiError(tr("response has neither replace_form nor spec",
                              "response tidak berisi replace_form maupun spec"))
        keep = ("annotations", "description", "disable", "labels", "name", "namespace")
        form = {"metadata": {k: meta[k] for k in keep if k in meta},
                "spec": {k: v for k, v in spec.items() if k not in READ_ONLY}}
    form = copy.deepcopy(form)
    form["metadata"] = form.get("metadata") or {}
    for key, want in (("name", name), ("namespace", ns)):
        if form["metadata"].get(key) not in (None, "", want):
            raise ApiError(tr(f"metadata.{key} does not match the requested load balancer",
                              f"metadata.{key} tidak cocok dengan LB yang diminta"))
        form["metadata"][key] = want
    return form, raw


class Tenant:
    """Reads the objects a load balancer refers to, once per object."""

    def __init__(self, client):
        self.client, self._cache = client, {}

    def spec(self, kind, ref, ns):
        """Return the spec of a referenced object, or None if it cannot be read."""
        key = (kind, ref.get("namespace") or ns, ref.get("name") or "")
        if key not in self._cache:
            try:
                self._cache[key] = self.client.get(object_path(key[1], key[2], kind)).get("spec")
            except ApiError:
                self._cache[key] = None
        return self._cache[key]

    def active_policies(self, ns):
        """Service policies inherited from the namespace, or None if unavailable."""
        key = ("active", ns, "")
        if key not in self._cache:
            try:
                data = self.client.get(f"/api/config/namespaces/{quote(ns)}/active_service_policies")
                self._cache[key] = data.get("service_policies") or []
            except ApiError:
                self._cache[key] = None
        return self._cache[key]


# --------------------------------------------------------------------------- #
# Reading a load balancer
# --------------------------------------------------------------------------- #
LB_TYPES = ("https", "https_auto_cert", "http")
STRONG_CIPHERS = {
    "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"}
ALL_IPI = ("SPAM_SOURCES", "WINDOWS_EXPLOITS", "WEB_ATTACKS", "BOTNETS", "SCANNERS", "REPUTATION",
           "PHISHING", "PROXY", "MOBILE_THREATS", "TOR_PROXY", "DENIAL_OF_SERVICE", "NETWORK")
IPI_TARGET = [x for x in ALL_IPI if x != "SPAM_SOURCES"]  # frequent false positives
UID_NAMES = {
    "client_ip": "IP", "tls_fingerprint": "JA3", "ja4_tls_fingerprint": "JA4",
    "ip_and_tls_fingerprint": "IP+JA3", "ip_and_ja4_tls_fingerprint": "IP+JA4",
    "client_asn": "ASN", "client_country": "country", "client_region": "region",
    "client_city": "city", "cookie_name": "cookie", "http_header_name": "header",
    "ip_and_http_header_name": "IP+header", "jwt_claim_name": "JWT claim",
    "query_param_key": "query parameter", "none": "none"}
# Weaker than IP+JA4 with an IP fallback, so the script may replace them.
UID_REPLACEABLE = {"client_ip", "tls_fingerprint", "ja4_tls_fingerprint",
                   "ip_and_tls_fingerprint", "ip_and_ja4_tls_fingerprint"}
# One value covers many people: rate limit and mitigation would hit all of them.
UID_SHARED = {"tls_fingerprint", "ja4_tls_fingerprint", "client_asn", "client_country",
              "client_region", "client_city", "none"}
CHALLENGES = ("enable_challenge", "js_challenge", "captcha_challenge", "policy_based_challenge")


def lb_type(spec):
    return first_present(spec, LB_TYPES)


def proxy(spec):
    """The https or https_auto_cert block, or None for a plain HTTP load balancer."""
    kind = lb_type(spec)
    return spec[kind] if kind in ("https", "https_auto_cert") else None


def tls_config(spec):
    block = proxy(spec) or {}
    for key in ("tls_cert_params", "tls_parameters"):
        if has(block, key):
            return block[key].get("tls_config") or {}
    return block.get("tls_config") or {}


def read_tls(spec):
    """Return (text, is it at least as strong as High)."""
    cfg = tls_config(spec)
    if has(cfg, "custom_security"):
        custom = cfg["custom_security"]
        low = custom.get("min_version") or "TLS_AUTO"
        weak = [c for c in custom.get("cipher_suites") or [] if c not in STRONG_CIPHERS]
        text = f"CUSTOM {low}" + (tr(f", {len(weak)} weak cipher(s)",
                                     f", {len(weak)} cipher lemah") if weak else "")
        return text, low in ("TLSv1_2", "TLSv1_3") and not weak
    level = first_present(cfg, ("low_security", "medium_security"))
    return (level.split("_")[0].upper(), False) if level else ("HIGH", True)


def read_uid(tenant, spec, ns):
    """Return {kinds, text, ok, replaceable, shared, readable} for the user identifier."""
    if not has(spec, "user_identification"):
        kinds, name = ["client_ip"], ""
    else:
        ref = spec["user_identification"]
        name = ref.get("name") or "?"
        body = tenant.spec("user_identifications", ref, ns)
        rules = (body or {}).get("rules") or []
        kinds = [first_present(r, UID_NAMES) for r in rules if isinstance(r, dict)]
        if not kinds or None in kinds:
            return {"kinds": [], "text": tr(f"{name} (cannot be read)", f"{name} (tidak terbaca)"),
                    "ok": False, "replaceable": False, "shared": False, "readable": False}
    text = " > ".join(UID_NAMES[k] for k in kinds)
    ok = kinds[0] == "ip_and_ja4_tls_fingerprint" and "client_ip" in kinds[1:]
    return {"kinds": kinds, "text": f"{text} ({name})" if name else text, "ok": ok,
            "replaceable": not ok and set(kinds) <= UID_REPLACEABLE,
            "shared": bool(set(kinds) & UID_SHARED), "readable": True}


def expired(rule):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return (rule.get("expiration_timestamp") or "9")[:19] < now


def uid_conflicts(tenant, spec, ns):
    """Return (rules matching a user identifier value, things that could not be checked)."""
    found, unknown = [], []
    for field, title in (("trusted_clients", "Trusted Client"),
                         ("blocked_clients", "Client Blocking")):
        for rule in spec.get(field) or []:
            if rule.get("user_identifier"):
                late = expired(rule)
                found.append(f"{title}: {(rule.get('metadata') or {}).get('name') or '?'}"
                             + (tr(" (expired, can be deleted)", " (kedaluwarsa, bisa dihapus)")
                                if late else ""))
    if has(spec, "no_service_policies"):
        refs = []
    elif has(spec, "active_service_policies"):
        refs = spec["active_service_policies"].get("policies") or []
    else:
        refs = tenant.active_policies(ns)
        if refs is None:
            refs = []
            unknown.append(tr("namespace service policies", "service policy namespace"))
    during_attack = (spec.get("l7_ddos_protection") or {}).get("ddos_policy_custom")
    for ref in list(refs) + ([during_attack] if during_attack else []):
        if ref.get("tenant") == "ves-io":  # built-in policies have no user matcher
            continue
        name = ref.get("name") or "?"
        body = tenant.spec("service_policys", ref, ns)
        if body is None:
            unknown.append(f"service policy {name}")
            continue
        rules = [((r.get("metadata") or {}).get("name"), r.get("spec"))
                 for r in (body.get("rule_list") or {}).get("rules") or []]
        for old in (body.get("legacy_rule_list") or {}).get("rules") or []:
            rules.append((old.get("name"), tenant.spec("service_policy_rules", old, ns)))
        for rule_name, rule in rules:
            if rule is None:
                unknown.append(f"service policy {name}/{rule_name}")
                continue
            match = rule.get("user_identity_matcher") or {}
            if match.get("exact_values") or match.get("regex_values"):
                found.append(f"Service policy: {name}/{rule_name}")
    return found, unknown


# --------------------------------------------------------------------------- #
# Traffic of the last 7 days
# --------------------------------------------------------------------------- #
DAYS = 7
RPS_FACTOR, RPS_MIN, RPS_NO_TRAFFIC, RPS_MAX = 3, 500, 1000, 50000
VH_PREFIX = "ves-io-http-loadbalancer-"
TOPK = 100  # the most values the log API returns


def rate_text(rate):
    return f"{rate:.0f}" if rate >= 10 else f"{rate:.1f}"


def window():
    now = int(time.time())
    return {"start_time": str(now - DAYS * 86400), "end_time": str(now)}


def buckets(data, name):
    agg = (data.get("aggs") or {}).get(name) or {}
    return {b.get("key"): int(float(b.get("count") or 0))
            for b in (agg.get("field_aggregation") or {}).get("buckets") or []}


def log_counts(client, ns, query, fields):
    """Count access logs per field value. Raises ApiError if logs cannot be read."""
    body = {"namespace": ns, "query": query, **window(),
            "aggs": {f: {"field_aggregation": {"field": f, "topk": TOPK}} for f in fields}}
    data = client.query(f"/api/data/namespaces/{quote(ns)}/access_logs/aggregation", body)
    return {f: buckets(data, f) for f in fields}


def peak_rates(client, ns):
    """Return {virtual host: highest requests per second}.

    Asked day by day: one query over all 7 days returns a much lower peak.
    Measured against known traffic, the value behaves like an average over a few minutes,
    so shorter bursts are higher than what is returned here.
    """
    kind, now = "PEAK_REQUEST_RATE", int(time.time())

    def one_day(n):
        return client.query(f"/api/data/namespaces/{quote(ns)}/graph/service", {
            "namespace": ns, "group_by": ["VHOST"],
            "start_time": str(now - (n + 1) * 86400), "end_time": str(now - n * 86400),
            "field_selector": {"node": {"metric": {"upstream": [kind]}}}})

    out = {}
    with concurrent.futures.ThreadPoolExecutor(DAYS) as pool:
        for data in pool.map(one_day, range(DAYS)):  # one failed day raises: the peak may be in it
            for node in (data.get("data") or {}).get("nodes") or []:
                vhost = (node.get("id") or {}).get("vhost")
                metric = (node.get("data") or {}).get("metric") or {}
                for m in metric.get("upstream") or []:
                    if m.get("type") != kind:
                        continue  # an average would make the threshold too low
                    for point in (m.get("value") or {}).get("raw") or []:
                        try:
                            rate = float(point.get("value"))
                        except (TypeError, ValueError):
                            continue
                        if vhost and rate == rate:  # skip NaN
                            out[vhost] = max(out.get(vhost, 0.0), rate)
    return out


def read_traffic(client, ns):
    """Return {"peaks": dict or None, "logs": dict or None} for one namespace."""
    result = {"peaks": None, "logs": None}
    try:
        result["peaks"] = peak_rates(client, ns)
    except (ApiError, ValueError, TypeError, AttributeError):
        pass
    try:
        logs = log_counts(client, ns, "{}", ["VH_NAME"])["VH_NAME"]
        result["logs"] = logs if len(logs) < TOPK else None  # a full list may be cut off
    except (ApiError, ValueError, TypeError, AttributeError):
        pass
    return result


def advise_rps(traffic, name):
    """Return (recommended RPS or None, peak or None, explanation)."""
    vhost = VH_PREFIX + name
    peak = (traffic["peaks"] or {}).get(vhost)
    if peak or (peak is not None and (traffic["logs"] or {}).get(vhost)):
        shown, want = rate_text(peak), math.ceil(peak * RPS_FACTOR)
        if want < RPS_MIN:
            return RPS_MIN, peak, tr(f"7-day peak: {shown} RPS, using the minimum of {RPS_MIN}",
                                     f"peak 7 hari: {shown} RPS, dipakai batas minimum {RPS_MIN}")
        if want > RPS_MAX:
            return RPS_MAX, peak, tr(f"7-day peak: {shown} RPS, using the maximum of {RPS_MAX}",
                                     f"peak 7 hari: {shown} RPS, dipakai batas maksimum {RPS_MAX}")
        return want, peak, tr(f"3x the 7-day peak of {shown} RPS",
                              f"3x peak 7 hari terakhir: {shown} RPS")
    # "No traffic" needs both sources to agree; anything else counts as unreadable.
    if traffic["peaks"] is None or traffic["logs"] is None or traffic["logs"].get(vhost):
        return None, None, tr("traffic could not be read, RPS is not changed",
                              "trafik tidak bisa dibaca, RPS tidak diubah")
    return RPS_NO_TRAFFIC, None, tr(
        f"no traffic in the last {DAYS} days, using the starting value {RPS_NO_TRAFFIC}",
        f"tidak ada trafik {DAYS} hari terakhir, dipakai nilai awal {RPS_NO_TRAFFIC}")


def rps_caution():
    return tr("Short bursts can be higher than this peak, and scanner traffic is counted too. If you "
              "expect bursts, such as a flash sale, set your own number.",
              "Lonjakan singkat bisa lebih tinggi dari peak ini, dan trafik scanner ikut terhitung. "
              "Kalau ada lonjakan seperti flash sale, isi angka sendiri.")


def tls_advice(client, ns, name, traffic):
    """Explain whether a TLS level below High looks safe to raise."""
    unreadable = tr("Client TLS versions could not be checked.",
                    "Versi TLS client tidak bisa dicek.")
    try:
        got = log_counts(client, ns, '{vh_name="%s"}' % (VH_PREFIX + name),
                         ["TLS_VERSION", "TLS_CIPHER_SUITE"])
    except (ApiError, ValueError, TypeError, AttributeError):
        return unreadable
    versions = {k: n for k, n in got["TLS_VERSION"].items() if re.search(r"TLS", k or "", re.I)}
    old = {k: n for k, n in versions.items() if re.search(r"v?1[._]?[01]$|TLSv1$", k, re.I)}
    ciphers = {(k or "").split("/")[-1]: n for k, n in got["TLS_CIPHER_SUITE"].items()}
    old.update({k: n for k, n in ciphers.items() if re.search(r"CBC|^TLS_RSA_|^AES|-SHA$", k)})
    if old:
        seen = ", ".join(f"{k}: {n}" for k, n in sorted(old.items()))
        return tr(f"Do not raise it yet, old clients are still seen ({seen}).",
                  f"Jangan dinaikkan dulu, masih ada client lama ({seen}).")
    if versions:
        return tr("Looks safe to raise to High: no old client in the 7-day logs (logs are sampled).",
                  "Terlihat aman dinaikkan ke High: tidak ada client lama di log 7 hari "
                  "(log hanya sampel).")
    if traffic["logs"] is None or traffic["logs"].get(VH_PREFIX + name):
        return unreadable
    return tr("Can be raised to High, but there is no traffic yet to check the clients.",
              "Bisa dinaikkan ke High, tetapi belum ada trafik untuk mengecek client.")


# --------------------------------------------------------------------------- #
# Assessing a load balancer
# --------------------------------------------------------------------------- #
UID_OBJECT, MUM_OBJECT = "auto-create-uid-hardening", "auto-create-mum-hardening"
SERVER_NAME = "http/s"
SLOW_HEADERS, SLOW_TOTAL, SLOW_UPLOAD = 10000, 60000, 300000  # milliseconds
RATE, BURST = 30, 5
PURGE_DAYS = 7  # the longest XC allows
# Settings this script can change: key -> label
ITEMS = {
    "hsts": "HSTS", "path": "Path normalization", "server": "Server header",
    "location": "Add location header", "ipi": "IP reputation", "rps": "L7 DDoS RPS threshold",
    "slow": "Slow DDoS mitigation", "uid": "User identification",
    "mud": "Malicious user detection", "mum": "Malicious user mitigation", "rate": "Rate limit",
    "api_disc": "API discovery"}  # offered only if the load balancer serves an API or mobile app
NEEDS_UID = ("mud", "mum", "rate")  # unsafe while one identifier covers many people
OK, GAP, BLOCKED, CONFLICT, CUSTOM, REVIEW, NA = (
    "OK", "GAP", "BLOCKED", "CONFLICT", "CUSTOM", "REVIEW", "NA")


def finding(key, label, now, status, want="", why="", todo="", **extra):
    return {"key": key, "label": label, "now": now, "status": status, "want": want,
            "why": why, "todo": todo, **extra}


def seconds(ms):
    return f"{(ms or 0) / 1000:g}s"


def app_type_label(form):
    """The App Type label, unless it is the one XC creates for a single load balancer."""
    value = ((form.get("metadata") or {}).get("labels") or {}).get("ves.io/app_type") or ""
    return "" if value.startswith("ves-io-") else value


def assess_https(spec):
    block = proxy(spec)
    if block is None:
        return [finding(k, ITEMS[k], "HTTP LB", NA) for k in ("hsts", "path", "server")]
    on, off = "ON", "OFF"
    out = [finding("hsts", ITEMS["hsts"], on if block.get("add_hsts") else off,
                   OK if block.get("add_hsts") else GAP, on)]
    norm = has(block, "enable_path_normalize")
    out.append(finding("path", ITEMS["path"], on if norm else off, OK if norm else GAP, on))
    if has(block, "server_name"):
        same = block["server_name"] == SERVER_NAME
        out.append(finding("server", ITEMS["server"], block["server_name"], OK if same else CUSTOM,
                           "" if same else SERVER_NAME,
                           "" if same else tr("custom name, not changed",
                                              "nama custom, tidak diubah")))
    else:
        kind = first_present(block, ("append_server_name", "pass_through"))
        now = {"append_server_name": "append", "pass_through": "pass-through"}.get(kind, "volt-adc")
        why = tr("can expose the origin server name and version",
                 "bisa membuka nama dan versi server origin") if kind else ""
        out.append(finding("server", ITEMS["server"], now, GAP, SERVER_NAME, why))
    return out


def assess_protection(spec, advice):
    out = []
    shown = bool(spec.get("add_location"))
    out.append(finding("location", ITEMS["location"], "ON" if shown else "OFF",
                       GAP if shown else OK, "OFF"))
    active = (spec.get("enable_ip_reputation") or {}).get("ip_threat_categories") or []
    missing = [x for x in IPI_TARGET if x not in active]
    out.append(finding("ipi", ITEMS["ipi"],
                       tr(f"{len(active)} categories", f"{len(active)} kategori") if active
                       else "OFF", GAP if missing else OK,
                       tr("11 categories", "11 kategori"),
                       tr("missing: ", "belum aktif: ") + ", ".join(missing)
                       if missing and active else ""))

    ddos, (want, peak, why) = spec.get("l7_ddos_protection") or {}, advice
    limit = ddos.get("rps_threshold")
    if limit:
        low = peak and limit < peak
        out.append(finding("rps", ITEMS["rps"], str(limit), OK if limit == want else CUSTOM,
                           str(want or "") if low else "",
                           tr(f"custom value, not changed; LOWER than the 7-day peak ({rate_text(peak)} RPS)",
                              f"nilai custom, tidak diubah; LEBIH RENDAH dari peak 7 hari "
                              f"({rate_text(peak)} RPS)") if low else
                           tr("custom value, not changed", "nilai custom, tidak diubah"),
                           tr("Raise the threshold.", "Naikkan threshold.") if low else ""))
    elif want is None:
        out.append(finding("rps", ITEMS["rps"], tr("default (10000)", "default (10000)"), REVIEW,
                           tr("3x the 7-day peak", "3x peak 7 hari"), why,
                           tr("Check the traffic in the console, then set it by hand.",
                              "Cek trafik di console, lalu isi manual.")))
    else:
        out.append(finding("rps", ITEMS["rps"], "default (10000)", GAP, str(want), why,
                           rps=want, peak=peak))

    slow = spec.get("slow_ddos_mitigation")
    if proxy(spec) is None:  # XC rejects custom values on a plain HTTP load balancer
        out.append(finding("slow", ITEMS["slow"], "HTTP LB", NA))
    elif slow is None:
        out.append(finding("slow", ITEMS["slow"], "default", GAP,
                           f"{seconds(SLOW_HEADERS)} / {seconds(SLOW_TOTAL)}"))
    else:
        head, total = slow.get("request_headers_timeout") or SLOW_HEADERS, slow.get("request_timeout")
        open_end = has(slow, "disable_request_timeout")
        now = f"{seconds(head)} / " + ("no timeout" if open_end else
                                       seconds(total) if total else "default")
        same = not open_end and head == SLOW_HEADERS and total in (SLOW_TOTAL, SLOW_UPLOAD)
        out.append(finding("slow", ITEMS["slow"], now, OK if same else CUSTOM,
                           f"{seconds(SLOW_HEADERS)} / {seconds(SLOW_TOTAL)}"
                           if open_end or head > SLOW_HEADERS else "",
                           tr("custom value, not changed", "nilai custom, tidak diubah")))
    return out


def assess_users(tenant, form, ns):
    spec = form["spec"]
    uid = read_uid(tenant, spec, ns)
    target = tr("IP+JA4, IP as fallback", "IP+JA4, fallback IP")
    item = finding("uid", ITEMS["uid"], uid["text"], OK, target, uid=uid)
    if not uid["readable"]:
        item.update(status=REVIEW, why=tr("the policy could not be read", "policy tidak bisa dibaca"))
    elif uid["replaceable"]:
        rules, unknown = uid_conflicts(tenant, spec, ns)
        if rules:
            item.update(status=CONFLICT,
                        why=tr("needs fixing, but these rules match user identifier values: ",
                               "perlu diperbaiki, tetapi bentrok dengan rule berbasis nilai UID: ")
                        + "; ".join(rules),
                        todo=tr("Change those rules to IP prefixes, then run this script again.",
                                "Ganti rule itu ke IP prefix, lalu jalankan script lagi."))
        elif unknown:
            item.update(status=CONFLICT,
                        why=tr("not changed, these could not be checked for conflicts: ",
                               "tidak diubah, ini tidak bisa dicek bentroknya: ")
                        + "; ".join(unknown),
                        todo=tr("Give the token read access, then run this script again.",
                                "Beri token akses baca, lalu jalankan script lagi."))
        else:
            item["status"] = GAP
    elif not uid["ok"]:
        item.update(status=CUSTOM, want=target if uid["shared"] else "",
                    why=tr("custom policy, not changed", "policy custom, tidak diubah"),
                    todo=tr("Use IP+JA4 instead: this identifier is shared by many people.",
                            "Ganti ke IP+JA4: identifier ini dipakai bersama banyak orang.")
                    if uid["shared"] else "")
    out = [item]

    # Unsafe unless this run can also replace the identifier.
    stuck = (uid["shared"] or not uid["readable"]) and item["status"] != GAP
    nat = "" if uid["ok"] or item["status"] == GAP or uid["kinds"][:1] != ["client_ip"] else tr(
        "users behind one NAT count as one user", "user di balik satu NAT dihitung satu user")

    def dependent(key, now, want):
        if stuck:
            return finding(key, ITEMS[key], now, BLOCKED, want,
                           tr("not safe with the current user identifier",
                              "tidak aman dengan user identifier saat ini"),
                           tr("Fix user identification first, then enable this.",
                              "Perbaiki user identification dulu, baru aktifkan ini."))
        return finding(key, ITEMS[key], now, GAP, want, nat)

    label = app_type_label(form)
    single = spec.get("single_lb_app") or {}
    if has(spec, "multi_lb_app") or label:
        out.append(finding("mud", ITEMS["mud"], "App Type" + (f" ({label})" if label else ""),
                           CUSTOM, "", tr("managed by App Type, not changed",
                                          "diatur lewat App Type, tidak diubah")))
    elif has(spec, "enable_malicious_user_detection") or has(single,
                                                             "enable_malicious_user_detection"):
        out.append(finding("mud", ITEMS["mud"], "ON", OK, "ON"))
    else:
        out.append(dependent("mud", "OFF", "ON"))
        if first_present(spec, ("enable_challenge", "policy_based_challenge")):
            out[-1]["wakes"] = True
            out[-1]["why"] = out[-1]["why"] or tr("turns on the mitigation already set on this LB",
                                                  "menghidupkan mitigasi yang sudah terpasang di LB ini")

    challenge = first_present(spec, CHALLENGES)
    if challenge == "enable_challenge":
        ref = spec[challenge].get("malicious_user_mitigation") or {}
        out.append(finding("mum", ITEMS["mum"], ref.get("name") or "default", OK))
    elif challenge:
        out.append(finding("mum", ITEMS["mum"], challenge, CUSTOM, "",
                           tr("existing challenge, not changed",
                              "challenge yang sudah ada, tidak diubah")))
    else:
        out.append(dependent("mum", "OFF", tr("by application type", "sesuai jenis aplikasi")))

    limit = (spec.get("rate_limit") or {}).get("rate_limiter") or {}
    if has(spec, "rate_limit"):
        unit = (limit.get("unit") or "SECOND").lower()
        span = f"{limit.get('period_multiplier')} " if (limit.get("period_multiplier") or 1) > 1 else ""
        same = (limit.get("total_number"), unit, span, limit.get("burst_multiplier")) == (
            RATE, "second", "", BURST) and not has(limit, "action_block")
        out.append(finding("rate", ITEMS["rate"], f"{limit.get('total_number', '?')}/{span}{unit}",
                           OK if same else CUSTOM, "",
                           tr("custom value, not changed", "nilai custom, tidak diubah")))
    elif has(spec, "api_rate_limit"):
        out.append(finding("rate", ITEMS["rate"], "API rate limit", CUSTOM, "",
                           tr("existing API rate limit, not changed",
                              "API rate limit yang sudah ada, tidak diubah")))
    else:
        out.append(dependent("rate", "OFF", tr(f"{RATE}/second per user, burst {BURST}x",
                                               f"{RATE}/detik per user, burst {BURST}x")))
    return out


def waf_mode(tenant, ref, ns):
    body = tenant.spec("app_firewalls", ref, ns)
    if body is None:
        return tr("mode unknown", "mode tidak terbaca")
    return "BLOCKING" if has(body, "blocking") else "MONITORING"


def assess_waf(tenant, spec, ns):
    """Where a WAF policy is attached, on the load balancer and on its routes."""
    out, lb_on = [], has(spec, "app_firewall")
    attach = tr("Attach an App Firewall policy.", "Pasang policy App Firewall.")
    block = tr("Check security events, then set the policy to Blocking.",
               "Cek security event, lalu ubah policy ke Blocking.")
    routes = [r for r in spec.get("routes") or [] if not has(r, "route_state_disabled")]
    own = off = custom = 0
    for n, route in enumerate(routes, 1):
        if has(route, "custom_route_object"):
            custom += 1
            continue
        if not has(route, "simple_route"):
            continue  # redirects and direct responses never reach an origin
        simple = route["simple_route"]
        opts, path = simple.get("advanced_options") or {}, simple.get("path") or {}
        where = f"route {n} ({path.get('prefix') or path.get('path') or path.get('regex') or '/'})"
        if has(opts, "app_firewall"):
            own += 1
            mode = waf_mode(tenant, opts["app_firewall"], ns)
            if mode != "BLOCKING":
                out.append(finding("waf_route", "WAF", f"{where}: {opts['app_firewall'].get('name')} "
                                   f"({mode})", REVIEW, "BLOCKING", "", block))
        elif has(opts, "disable_waf") or not lb_on:
            off += 1
            out.append(finding("waf_route", "WAF", f"{where}: OFF", REVIEW, "BLOCKING", "", attach))
    if lb_on:
        mode = waf_mode(tenant, spec["app_firewall"], ns)
        out.insert(0, finding("waf", "WAF", f"{spec['app_firewall'].get('name')} ({mode})",
                              OK if mode == "BLOCKING" else REVIEW, "BLOCKING", "",
                              "" if mode == "BLOCKING" else block))
    else:
        default = first_present(spec, ("default_pool", "default_pool_list")) \
            or spec.get("default_route_pools")
        bad = off or default or not own
        out.insert(0, finding("waf", "WAF", tr(f"OFF on the LB, own policy on {own} route(s)",
                                               f"OFF di LB, terpasang di {own} route"),
                              REVIEW if bad else OK, "BLOCKING", "", attach if bad else ""))
    if custom:
        out.append(finding("waf_route", "WAF", tr(f"{custom} custom route object(s)",
                                                  f"{custom} custom route object"), REVIEW, "", tr(
            "not checked by this script", "tidak dicek oleh script ini"),
            tr("Check their WAF setting in the console.", "Cek setting WAF-nya di console.")))
    return out


def certificates(spec):
    block = proxy(spec) or {}
    return {(c.get("namespace"), c.get("name"))
            for c in (block.get("tls_cert_params") or {}).get("certificates") or []}


def vip(spec):
    return json.dumps({k: v for k, v in spec.items() if k.startswith("advertise_")
                       and v is not None}, sort_keys=True)


def assess_tls(client, form, ns, traffic, siblings):
    spec = form["spec"]
    if proxy(spec) is None:
        return [finding("tls", "TLS level", "HTTP LB", NA)]
    text, strong = read_tls(spec)
    out = [finding("tls", "TLS level", text, OK if strong else REVIEW, "HIGH", "",
                   "" if strong else tls_advice(client, ns, form["metadata"]["name"], traffic))]
    strict = has((proxy(spec) or {}).get("coalescing_options"), "strict_coalescing")
    weak = [o["metadata"]["name"] for o in siblings
            if o["metadata"]["name"] != form["metadata"]["name"] and not strict
            and certificates(o["spec"]) & certificates(spec) and vip(o["spec"]) == vip(spec)
            and not read_tls(o["spec"])[1]]
    if strong and weak:
        out.append(finding("tls_shared", "TLS level", text, REVIEW, "", tr(
            "shares its VIP and certificate with weaker load balancers: ",
            "berbagi VIP dan sertifikat dengan LB yang lebih lemah: ") + ", ".join(weak), tr(
            "Weak ciphers can still be offered here until those are raised.",
            "Cipher lemah masih bisa muncul di sini sampai LB itu dinaikkan.")))
    return out


def rule_names(rules):
    return ", ".join((r.get("metadata") or {}).get("name") or "?" for r in rules)


def assess_review(tenant, spec, ns, app_type=False):
    """Settings that depend on the application. Reported, never changed."""
    out = []

    def note(key, label, now, why, todo):
        out.append(finding(key, label, now, REVIEW, "", why, todo))

    if "SPAM_SOURCES" in ((spec.get("enable_ip_reputation") or {}).get("ip_threat_categories") or []):
        note("spam", "IP reputation", "SPAM_SOURCES ON",
             tr("often blocks legitimate users, not changed",
                "sering memblokir user sah, tidak diubah"),
             tr("Turn it off if real users are blocked.", "Matikan kalau ada user sah yang terblokir."))
    ddos = spec.get("l7_ddos_protection") or {}
    extra = [k for k in ("clientside_action_js_challenge", "clientside_action_captcha_challenge",
                         "mitigation_js_challenge", "mitigation_captcha_challenge",
                         "ddos_policy_custom") if has(ddos, k)]
    if extra:
        note("ddos_extra", "DDoS protection", ", ".join(extra),
             tr("custom value, not changed; API and mobile clients cannot solve a challenge",
                "nilai custom, tidak diubah; client API dan mobile tidak bisa menjawab challenge"),
             tr("Check that it fits the application.", "Pastikan cocok dengan aplikasinya."))
    if has(spec, "no_service_policies"):
        policies = 0
    elif has(spec, "active_service_policies"):
        policies = len(spec["active_service_policies"].get("policies") or [])
    else:
        policies = tenant.active_policies(ns)
        policies = None if policies is None else len(policies)
    if policies == 0:
        note("sp", "Service policy", "OFF", "", tr("Consider one, for example to limit countries, "
                                                   "paths or methods.",
                                                   "Pertimbangkan, misalnya untuk membatasi negara, "
                                                   "path, atau method."))
    if not (has(spec, "bot_defense") or has(spec, "bot_defense_advanced")
            or has(spec, "bot_defense_advanced_protection") or has(spec, "bot_protection")):
        note("bot", "Bot Defense", "OFF", "", tr(
            "Strongly recommended for transactional applications, on specific endpoints such as login, "
            "registration, OTP, checkout and payment. Set it up by hand, this script does not.",
            "Sangat disarankan untuk aplikasi transaksional, di endpoint tertentu seperti login, "
            "registrasi, OTP, checkout, dan pembayaran. Atur secara manual, tidak dilakukan script ini."))
    if not has(spec, "client_side_defense"):
        note("csd", "Client-Side Defense", "OFF", "", tr(
            "Consider it for web pages that handle personal or payment data.",
            "Pertimbangkan untuk halaman web yang memproses data pribadi atau pembayaran."))
    if not (has(spec, "enable_api_discovery")
            or has(spec.get("single_lb_app"), "enable_discovery")):
        # XC default mitigation sends browser challenges, so that load balancer serves a website.
        web = has(spec.get("enable_challenge"), "default_mitigation_settings")
        offer = not web and not app_type
        out.append(finding("api_disc", ITEMS["api_disc"], "OFF", REVIEW, "ON", "", tr(
            "If this LB serves an API or mobile app, turn it on now: you cannot protect endpoints you do "
            "not know about. ", "Kalau LB ini melayani API atau aplikasi mobile, segera aktifkan: endpoint "
            "yang tidak diketahui tidak bisa dilindungi. ") + (tr(
                "Run this script in apply mode and choose API, mobile, or web & API.",
                "Jalankan script ini di mode apply, lalu pilih API, mobile, atau web & API.") if offer
            else tr("Set it in the App Type.", "Atur lewat App Type.") if app_type
            else tr("Turn it on in the console.", "Aktifkan di console.")), offer=offer))
    if not has(spec, "api_specification"):
        note("api_def", "API definition", "OFF", "", tr(
            "Urgent if this LB serves an API or mobile app: without it, XC cannot tell a valid API request "
            "from an invalid one. Create it by hand from your OpenAPI file or from the discovered APIs.",
            "Mendesak kalau LB ini melayani API atau aplikasi mobile: tanpa ini, XC tidak bisa membedakan "
            "request API yang valid dan tidak. Buat manual dari file OpenAPI atau dari API yang ditemukan."))
    api = spec.get("api_specification") or {}
    off = [name for name, on in (
        (tr("OpenAPI validation", "validasi OpenAPI"),
         first_present(api, ("validation_all_spec_endpoints", "validation_custom_list"))),
        ("API protection rules", spec.get("api_protection_rules")),
        ("JWT validation", spec.get("jwt_validation")),
        (tr("custom sensitive data policy", "sensitive data policy custom"),
         has(spec, "sensitive_data_policy"))) if not on]
    if off:
        note("api_sec", "API security", "OFF: " + ", ".join(off), "", tr(
            "If this LB serves an API or mobile app, set these up by hand after the API definition. Use JWT "
            "validation only if the API uses JWT.",
            "Kalau LB ini melayani API atau aplikasi mobile, atur secara manual setelah API definition. "
            "JWT validation hanya kalau API-nya memakai JWT."))

    note("login", tr("Login protection", "Proteksi login"), tr("check by hand", "perlu dicek manual"),
         tr("malicious user detection counts a failed login only if the application answers HTTP 401",
            "malicious user detection menghitung login gagal hanya kalau aplikasi membalas HTTP 401"),
         tr("If this LB has a login or OTP page, try a wrong password and a wrong OTP, then check the "
            "response code in the Requests tab. Whatever the code is, add a rate limit for those "
            "paths only, starting at about 10 requests per minute per user.",
            "Kalau LB ini punya halaman login atau OTP, coba password dan OTP yang salah, lalu lihat "
            "response code-nya di tab Requests. Apa pun kodenya, pasang rate limit khusus di path itu, "
            "mulai dari sekitar 10 request per menit per user."))
    check = tr("Check that each one is still needed.", "Pastikan semuanya masih diperlukan.")
    trusted = spec.get("trusted_clients") or []
    if trusted:
        gone = [r for r in trusted if expired(r)]
        note("trusted", tr("Exception: trusted clients", "Pengecualian: trusted client"),
             rule_names(trusted), tr("expired, no longer applied: ", "kedaluwarsa, tidak berlaku lagi: ")
             + rule_names(gone) if gone else "", check)
    waf = spec.get("waf_exclusion") or {}
    rules = (waf.get("waf_exclusion_inline_rules") or {}).get("rules") or \
        spec.get("waf_exclusion_rules") or []
    if rules or has(waf, "waf_exclusion_policy"):
        note("waf_exc", tr("Exception: WAF exclusion", "Pengecualian: WAF exclusion"),
             rule_names(rules) or waf["waf_exclusion_policy"].get("name"), "", check)
    if has(spec, "enable_trust_client_ip_headers"):
        heads = spec["enable_trust_client_ip_headers"].get("client_ip_headers") or []
        note("xff", tr("Exception: trusted client IP headers",
                       "Pengecualian: trusted client IP header"), ", ".join(heads),
             tr("clients can fake their IP if they can reach this LB directly",
                "client bisa memalsukan IP kalau bisa mengakses LB ini langsung"),
             tr("Allow only your trusted proxy to reach this LB.",
                "Izinkan hanya proxy tepercaya yang bisa mengakses LB ini."))
    skips = policy_skips(tenant, spec, ns)
    if skips:
        note("sp_skip", tr("Exception: service policy", "Pengecualian: service policy"),
             "; ".join(skips), "", check)
    return out


def policy_skips(tenant, spec, ns):
    """Service policy rules that skip WAF, bot or other protections."""
    refs = (spec.get("active_service_policies") or {}).get("policies") or []
    if has(spec, "service_policies_from_namespace"):
        refs = tenant.active_policies(ns) or []
    found = []
    for ref in refs:
        body = tenant.spec("service_policys", ref, ns) if ref.get("tenant") != "ves-io" else None
        for rule in ((body or {}).get("rule_list") or {}).get("rules") or []:
            text = json.dumps(rule.get("spec") or {})
            if re.search(r'"(waf_skip_processing|bot_skip_processing|skip_processing)": \{', text):
                found.append(f"{ref.get('name')}/{(rule.get('metadata') or {}).get('name')}")
    return found


def assess(client, tenant, form, ns, traffic, siblings):
    """Return every finding for one load balancer, in display order."""
    spec = form["spec"]
    return (assess_https(spec) + assess_protection(spec, advise_rps(traffic, form["metadata"]["name"]))
            + assess_users(tenant, form, ns) + assess_tls(client, form, ns, traffic, siblings)
            + assess_waf(tenant, spec, ns)
            + assess_review(tenant, spec, ns, has(spec, "multi_lb_app") or bool(app_type_label(form))))


# --------------------------------------------------------------------------- #
# Building the new configuration
# --------------------------------------------------------------------------- #
def build_spec(old, keys, ans, ns):
    """Apply the accepted settings to a copy of the spec. Everything else is preserved."""
    new = copy.deepcopy(old)
    block = proxy(new)
    if "hsts" in keys:
        block["add_hsts"] = True
    if "path" in keys:
        set_choice(block, ("enable_path_normalize", "disable_path_normalize"),
                   "enable_path_normalize", {})
    if "server" in keys:
        set_choice(block, ("default_header", "append_server_name", "pass_through", "server_name"),
                   "server_name", SERVER_NAME)
    if "location" in keys:
        new["add_location"] = False
    if "ipi" in keys:
        active = (old.get("enable_ip_reputation") or {}).get("ip_threat_categories") or []
        set_choice(new, ("enable_ip_reputation", "disable_ip_reputation"), "enable_ip_reputation",
                   {"ip_threat_categories": active + [x for x in IPI_TARGET if x not in active]})
    if "rps" in keys:
        ddos = new.get("l7_ddos_protection")
        if ddos is None:  # spell out the defaults, keeping an older challenge action
            ddos = {"clientside_action_none": {}, "ddos_policy_none": {}}
            if has(old, "l7_ddos_action_js_challenge"):
                ddos["mitigation_js_challenge"] = copy.deepcopy(old["l7_ddos_action_js_challenge"])
            else:
                ddos["mitigation_block"] = {}
            new["l7_ddos_protection"] = ddos
        set_choice(ddos, ("default_rps_threshold", "rps_threshold"), "rps_threshold", ans["rps"])
    if "slow" in keys:
        set_choice(new, ("slow_ddos_mitigation", "system_default_timeouts"), "slow_ddos_mitigation",
                   {"request_headers_timeout": SLOW_HEADERS,
                    "request_timeout": SLOW_TOTAL if ans.get("upload") == "no" else SLOW_UPLOAD})
    if "uid" in keys:
        set_choice(new, ("user_id_client_ip", "user_identification"), "user_identification",
                   {"namespace": ns, "name": UID_OBJECT})
    if "mud" in keys:
        group = ("enable_malicious_user_detection", "disable_malicious_user_detection")
        set_choice(new, group, group[0], {})
        if first_present(new.get("single_lb_app"), group):
            set_choice(new["single_lb_app"], group, group[0], {})
    if "mum" in keys:
        action = {"default_mitigation_settings": {}} if ans.get("app") == "web" else \
            {"malicious_user_mitigation": {"namespace": ns, "name": MUM_OBJECT}}
        set_choice(new, CHALLENGES + ("no_challenge",), "enable_challenge",
                   {**action, "default_js_challenge_parameters": {},
                    "default_captcha_challenge_parameters": {}})
    if "api_disc" in keys:
        setting = {"disable_learn_from_redirect_traffic": {}, "discovered_api_settings": {
            "purge_duration_for_inactive_discovered_apis": PURGE_DAYS}}
        set_choice(new, ("enable_api_discovery", "disable_api_discovery"), "enable_api_discovery",
                   setting)
        group = ("enable_discovery", "disable_discovery")
        if first_present(new.get("single_lb_app"), group):
            set_choice(new["single_lb_app"], group, group[0], copy.deepcopy(setting))
    if "rate" in keys:
        set_choice(new, ("rate_limit", "disable_rate_limit", "api_rate_limit"), "rate_limit", {
            "rate_limiter": {"total_number": RATE, "unit": "SECOND", "period_multiplier": 1,
                             "burst_multiplier": BURST, "leaky_bucket": {}, "disabled": {}},
            "no_ip_allowed_list": {}, "no_policies": {}})
    return new


UID_SPEC = {"rules": [{"ip_and_ja4_tls_fingerprint": {}}, {"client_ip": {}}]}
MUM_SPEC = {"mitigation_type": {"rules": [
    {"threat_level": {"high": {}}, "mitigation_action": {"block_temporarily": {}}}]}}
HELPERS = {UID_OBJECT: ("user_identifications", UID_SPEC),
           MUM_OBJECT: ("malicious_user_mitigations", MUM_SPEC)}


def normalize(value):
    """Drop nulls, proto defaults and server-filled reference fields, for comparing."""
    if isinstance(value, dict):
        out = {k: normalize(v) for k, v in value.items() if k not in ("tenant", "kind", "uid")}
        return {k: v for k, v in out.items() if v is not None and v is not False and v != ""
                and v != [] and v != 0}
    if isinstance(value, list):
        items = [normalize(v) for v in value]
        return sorted(items) if items and all(isinstance(x, str) for x in items) else items
    return value


# Empty members a tenant may add or leave out, because they only spell out a default.
DEFAULT_NAMES = {"mitigation_block", "clientside_action_none", "ddos_policy_none", "leaky_bucket",
                 "disabled", "l7_ddos_action_default", "system_default_timeouts",
                 "user_id_client_ip", "service_policies_from_namespace", "non_default_loadbalancer",
                 "enable_http10"}
# Looks like a default by its prefix but is not: HTTP/1.0 is allowed unless this is set.
NOT_DEFAULT = {"disable_http10"}
FILLED_BY_TENANT = ("tenant", "kind", "uid") + READ_ONLY


def is_default(key, value):
    if value in (None, False, 0, "", []):
        return True
    if value == {}:
        return key not in NOT_DEFAULT and (
            key in DEFAULT_NAMES or key.startswith(("disable_", "default_", "no_", "inherited_")))
    return isinstance(value, dict) and all(is_default(k, v) for k, v in value.items())


def compare(sent, got, path=""):
    """Return (lost or changed, added) field paths between what was sent and what is stored."""
    lost, added, dropped = [], [], []
    if isinstance(sent, dict) and isinstance(got, dict):
        for key in [k for k in {**sent, **got} if k not in FILLED_BY_TENANT]:
            a, b, here = sent.get(key), got.get(key), f"{path}.{key}".lstrip(".")
            if a is None or (key not in sent):
                if not is_default(key, b):
                    added.append(here)
            elif b is None and is_default(key, a):
                dropped += [here] if a == {} else []
            elif b is None:
                lost.append(here)
            else:
                more = compare(a, b, here)
                lost, added = lost + more[0], added + more[1]
        # A default left out while something else appears beside it means it was replaced.
        if dropped and any(x.count(".") == dropped[0].count(".") for x in added):
            lost += dropped
        return lost, added
    if isinstance(sent, list) and isinstance(got, list):
        if all(isinstance(x, str) for x in sent + got):
            return ([] if sorted(sent) == sorted(got) else [path]), []
        if len(sent) != len(got):
            return [path], []
        for n, (a, b) in enumerate(zip(sent, got)):
            more = compare(a, b, f"{path}[{n}]")
            lost, added = lost + more[0], added + more[1]
        return lost, added
    return ([] if sent == got or (not sent and not got) else [path]), []


def differences(sent, form, strict=False):
    """Paths that make a saved form wrong. strict also refuses anything added."""
    lost, added = compare(sent["spec"], form["spec"])
    if strict:
        lost += compare({"m": normalize(sent["metadata"])}, {"m": normalize(form["metadata"])})[0]
    return lost + (added if strict else [])


def ensure_helper(client, ns, name):
    """Create a helper object once per namespace. Return True if it was created now."""
    kind, spec = HELPERS[name]

    def matches():
        found = client.get(object_path(ns, name, kind)).get("spec") or {}
        return not any(compare(spec, found))

    try:
        same, exists = matches(), True
    except ApiError as e:
        if e.code != 404:
            raise
        same, exists = False, False
    if exists and not same:
        raise ApiError(tr(f"{name} already exists with different content; rename or fix it first",
                          f"{name} sudah ada dengan isi berbeda; ganti nama atau perbaiki dulu"))
    if exists:
        return False
    client.create(collection(ns, kind), {
        "metadata": {"name": name, "namespace": ns, "description": "Created by xc_http_lb_harden.py"},
        "spec": copy.deepcopy(spec)})
    if not matches():
        raise ApiError(tr(f"{name} was created but its content differs",
                          f"{name} sudah dibuat tetapi isinya berbeda"))
    return True


def comparable(form):
    meta = {k: v for k, v in normalize(form.get("metadata") or {}).items() if v != {}}
    return {"metadata": meta, "spec": normalize({k: v for k, v in form["spec"].items()
                                                 if k not in READ_ONLY})}


def show_diff(old, new):
    a, b = (json.dumps(normalize(x), indent=2, sort_keys=True).splitlines() for x in (old, new))
    for line in difflib.unified_diff(a, b, tr("current", "sekarang"), tr("after", "sesudah"),
                                     lineterm="", n=2):
        print("    " + line)


# --------------------------------------------------------------------------- #
# Backup, update and rollback
# --------------------------------------------------------------------------- #
def show_changes(old, new, detail=True):
    if detail:
        return show_diff(old, new)
    a, b = normalize(old), normalize(new)
    names = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
    print(tr("    Settings that differ: ", "    Setting yang berbeda: ") + ", ".join(names))


def save_backup(path, base, ns, name, form, raw):
    if os.path.exists(path):
        raise OSError(tr(f"file already exists: {path}", f"file sudah ada: {path}"))
    write_private(path, json.dumps({
        "kind": BACKUP_KIND, "tenant_url": base, "namespace": ns, "name": name,
        "saved_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "replace_form": form, "raw_response": raw,
    }, indent=2))
    if load_backup(path)["replace_form"] != form:
        raise OSError(tr(f"backup content does not match after writing: {path}",
                         f"isi backup tidak cocok setelah ditulis: {path}"))


def load_backup(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict) or data.get("kind") != BACKUP_KIND:
        raise ValueError(tr("not a backup file from this script",
                            "bukan file backup dari script ini"))
    form = data.get("replace_form")
    if not (isinstance(form, dict) and isinstance(form.get("spec"), dict) and form["spec"]):
        raise ValueError(tr("replace_form is empty", "replace_form kosong"))
    for key in ("namespace", "name"):
        if not NAME_RE.match(str(data.get(key, ""))):
            raise ValueError(tr(f"{key} is not valid", f"{key} tidak valid"))
        if (form.get("metadata") or {}).get(key) != data[key]:
            raise ValueError(tr(f"{key} is inconsistent inside the file",
                                f"{key} tidak konsisten di dalam file"))
    return data


def put_and_check(client, ns, name, body, strict=False):
    """PUT, then GET until it is stored. Return (ok, message, current form or None, rejected)."""
    problem, rejected, now, wrong = None, False, None, []
    try:
        client.put(object_path(ns, name), body)
    except ApiError as e:
        # Only a clear 4xx proves that nothing was saved. Anything else may still be saved later.
        problem, rejected = str(e), e.code in (400, 401, 403, 404, 405, 409, 412, 413, 422)
    for wait in (0,) if rejected else (0, 1, 2, 3, 4, 5):
        time.sleep(wait)
        try:
            now, _ = fetch_lb(client, ns, name)
        except ApiError as e:
            problem = problem or tr(f"verification failed: {e}", f"verifikasi gagal: {e}")
            continue
        wrong = differences(body, now, strict)
        if not wrong:
            return True, "ok", now, False
    return False, problem or tr("not stored as sent: ", "tidak tersimpan sesuai yang dikirim: ") \
        + ", ".join(wrong[:8]), now, rejected


def restore(client, ns, name, form):
    return put_and_check(client, ns, name, form, strict=True)[:3]


# Run statuses that a rollback of the whole run includes. BACKUP comes from the backup mode.
TOUCHED = ("UPDATED", "UNKNOWN", "FAILED", "ROLLBACK_FAILED", "BACKUP")


def touched_rows(run_dir):
    with open(os.path.join(run_dir, "_summary.csv"), encoding="utf-8-sig", newline="") as f:
        return [r for r in csv.DictReader(f) if r.get("status") in TOUCHED]


MONTHS = ("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec",
          "Jan Feb Mar Apr Mei Jun Jul Agu Sep Okt Nov Des")


def backup_time(path):
    """When a backup was taken, from the file itself: copying a folder changes the file dates."""
    try:
        with open(path, encoding="utf-8") as f:
            found = re.search(r'"saved_at": "([^"]+)"', f.read(2000))  # near the top of the file
        return datetime.datetime.fromisoformat(found.group(1)).astimezone()
    except (OSError, ValueError, AttributeError):
        return datetime.datetime.fromtimestamp(os.path.getmtime(path)).astimezone()


def when(moment):
    """For example: 25 Dec 2026 21:45:34 (2 hours ago)."""
    minutes = int((datetime.datetime.now().astimezone() - moment).total_seconds() // 60)
    if minutes < 1:
        ago = tr("just now", "baru saja")
    else:
        n, unit, unit_id = ((minutes, "minute", "menit") if minutes < 60 else
                            (minutes // 60, "hour", "jam") if minutes < 1440 else
                            (minutes // 1440, "day", "hari"))
        ago = tr(f"{n} {unit}{'' if n == 1 else 's'} ago", f"{n} {unit_id} lalu")
    month = tr(*MONTHS).split()[moment.month - 1]
    return f"{moment.day:02d} {month} {moment:%Y %H:%M:%S} ({ago})"


def choose_rollback():
    """Return a run directory or a single backup file."""
    print(tr("\n  1. One run    : restore every LB updated or backed up in one run"
             "\n  2. Per LB     : restore one LB from one backup file",
             "\n  1. Satu run   : kembalikan semua LB yang di-update atau di-backup dalam satu run"
             "\n  2. Per LB     : kembalikan satu LB dari satu file backup"))
    if ask(tr("Choose the rollback type: ", "Pilih jenis rollback: "), ("1", "2")) == "2":
        return choose_backup()
    runs = []
    for name in os.listdir(BACKUP_ROOT) if os.path.isdir(BACKUP_ROOT) else []:
        path = os.path.join(BACKUP_ROOT, name)
        if os.path.isfile(os.path.join(path, "_summary.csv")):
            rows = touched_rows(path)
            if rows:
                # Found inside this folder, so it still works after being moved.
                saved = [os.path.join(path, r["namespace"], os.path.basename(r["backup_file"]))
                         for r in rows]
                saved = [s for s in saved if os.path.isfile(s)]
                taken = min(map(backup_time, saved)) if saved else backup_time(
                    os.path.join(path, "_summary.csv"))
                runs.append((taken, path, rows))
    if not runs:
        raise ValueError(tr("no run to roll back yet", "belum ada run yang bisa di-rollback"))
    runs.sort(reverse=True, key=lambda r: r[0])
    print(tr("\nAvailable runs (newest first):", "\nRun yang tersedia (terbaru di atas):"))
    for n, (taken, path, rows) in enumerate(runs, 1):
        print(f"\n  {n}. {when(taken)}  -  {len(rows)} LB")
        print(f"       {os.path.basename(path)}")
        if rows[0]["status"] == "BACKUP":  # can be the whole tenant, so only the namespaces
            print("       [BACKUP] namespace: " + ", ".join(dict.fromkeys(r["namespace"] for r in rows)))
            continue
        for r in rows:
            print(f"       {r['namespace']}/{r['lb']}  [{r['status']}]")
    pick = ask(tr("Choose a run number (q to quit): ",
                  "Pilih nomor run (q untuk keluar): "), [str(n) for n in range(1, len(runs) + 1)])
    return runs[int(pick) - 1][1]


def load_run(run_dir):
    """Load the backup of every LB touched in a run. Any bad file stops the rollback."""
    plan = []
    for row in touched_rows(run_dir):
        ns, name = row["namespace"], row["lb"]
        if not (NAME_RE.match(ns) and NAME_RE.match(name)):
            raise ValueError(tr("invalid LB name in _summary.csv",
                                "nama LB di _summary.csv tidak valid"))
        # Resolve inside run_dir, so the folder still works after being moved.
        folder = os.path.join(run_dir, ns)
        path = os.path.join(folder, os.path.basename(row["backup_file"]))
        try:
            data = load_backup(path)
        except (OSError, ValueError) as e:
            raise ValueError(tr(f"backup {ns}/{name} cannot be used: {e}",
                                f"backup {ns}/{name} tidak bisa dipakai: {e}")) from None
        if (data["namespace"], data["name"]) != (ns, name):
            raise ValueError(tr(f"backup {path} does not belong to {ns}/{name}",
                                f"isi backup {path} bukan untuk {ns}/{name}"))
        after = os.path.join(folder, f"{name}.after.json")
        known = None
        if os.path.isfile(after):
            with open(after, encoding="utf-8") as f:
                known = json.load(f)
        plan.append({"ns": ns, "name": name, "path": path, "data": data, "after": known,
                     "backup": row["status"] == "BACKUP"})
    if not plan:
        raise ValueError(tr("this run has no LB to restore",
                            "tidak ada LB yang bisa dikembalikan dari run ini"))
    if len({i["data"]["tenant_url"] for i in plan}) != 1:
        raise ValueError(tr("this run contains backups from more than one tenant",
                            "run ini berisi backup dari lebih dari satu tenant"))
    return plan


def save_and_restore(client, item_path, data, now, raw):
    """Save the current state, then restore the backup. Return (ok, message, saved file)."""
    ns, name = data["namespace"], data["name"]
    safety = unused_path(os.path.dirname(os.path.abspath(item_path)), f"{name}.pre-rollback")
    save_backup(safety, client.base, ns, name, now, raw)
    ok, msg, _ = restore(client, ns, name, data["replace_form"])
    return ok, msg, safety


def rollback_run(client, run_dir, plan):
    print(f"\nRollback run: {os.path.basename(os.path.abspath(run_dir))}"
          f"\nBackup: {when(min(backup_time(i['path']) for i in plan))}")
    todo = []
    for item in plan:
        ns, name, form = item["ns"], item["name"], item["data"]["replace_form"]
        item.update(status="NOT_PROCESSED", note="", saved="")
        print(f"\n  {ns}/{name}" + (tr("  (shared: can be used by many namespaces)",
                                       "  (shared: bisa dipakai banyak namespace)")
                                    if ns == "shared" else ""))
        try:
            item["now"], _ = fetch_lb(client, ns, name)
        except ApiError as e:
            item["status"], item["note"] = "READ_FAILED", str(e)
            print(tr(f"    [!] cannot be read, skipped: {e}",
                     f"    [!] tidak bisa dibaca, dilewati: {e}"))
            continue
        if not differences(form, item["now"], True):
            item["status"] = "ALREADY_SAME"
            print(tr("    Already the same as the backup.", "    Sudah sama dengan backup."))
            continue
        # Differs from what this run left behind: someone changed it afterwards.
        # A run of the backup mode changed nothing, so there is no result to compare with.
        item["drift"] = not item["backup"] and (
            not item["after"] or comparable(item["after"]) != comparable(item["now"]))
        show_changes(item["now"]["spec"], form["spec"], detail=False)
        if item["drift"]:
            print(tr("    [!] Differs from the result of this run (changed again afterwards, or the "
                     "update result is uncertain).\n        You will be asked separately.",
                     "    [!] Berbeda dari hasil run ini (diubah lagi setelahnya, atau hasil "
                     "update tidak pasti).\n        Akan ditanyakan tersendiri."))
        todo.append(item)

    choice = "p"
    try:
        if todo and todo[0]["backup"]:  # nothing tells wanted changes apart, so ask for each one
            print(tr(f"\nDifferent from the backup: {len(todo)}. You will be asked for each one.",
                     f"\nBerbeda dari backup: {len(todo)}. Akan ditanyakan satu per satu."))
            print(tr(*HELP))
        elif todo:
            print(f"\nRollback {len(todo)} LB?")
            print(tr("    a = all at once", "    a = semua sekaligus"))
            print(tr("    p = ask per LB", "    p = tanya per LB"))
            print(tr("    n = cancel, nothing is changed", "    n = batal, tidak ada yang diubah"))
            print(tr("    q = quit, nothing is changed", "    q = keluar, tidak ada yang diubah"))
            choice = ask(tr("Choose [a/p/n/q]: ", "Pilih [a/p/n/q]: "), ("a", "p", "n"))
            if choice == "n":
                raise Quit
            if choice == "p" or any(i["drift"] for i in todo):
                print(tr(*HELP))
        for n, item in enumerate(todo, 1):
            ns, name, form = item["ns"], item["name"], item["data"]["replace_form"]
            print(f"\n[{n}/{len(todo)}] {ns}/{name}")
            if choice == "p" or item["drift"]:
                show_changes(item["now"]["spec"], form["spec"])
                if item["drift"]:
                    print(tr("  Warning: changes made after this run will be lost.",
                             "  Perhatian: perubahan yang dibuat setelah run ini ikut hilang."))
                elif item["backup"]:
                    print(tr("  Warning: changes made after this backup will be lost.",
                             "  Perhatian: perubahan yang dibuat setelah backup ini ikut hilang."))
                if not yes(tr("  Restore this LB?", "  Kembalikan LB ini?")):
                    item["status"] = "SKIPPED"
                    continue
            try:
                fresh, raw = fetch_lb(client, ns, name)
                if comparable(fresh) != comparable(item["now"]):
                    item["status"] = "CHANGED_BY_OTHERS"
                    print(tr("  The LB just changed in the tenant, skipped. Run the rollback again.",
                             "  LB baru saja berubah di tenant, dilewati. Jalankan rollback lagi."))
                    continue
                item["status"], item["note"] = "UNKNOWN", tr("interrupted during rollback",
                                                             "terputus saat rollback")
                ok, item["note"], item["saved"] = save_and_restore(
                    client, item["path"], item["data"], fresh, raw)
            except (ApiError, OSError) as e:
                ok, item["note"] = False, str(e)
            item["status"] = "ROLLED_BACK" if ok else "ROLLBACK_FAILED"
            print(tr("  SUCCEEDED and verified.",
                     "  BERHASIL dan terverifikasi.") if ok else tr(f"  FAILED: {item['note']}",
                                                            f"  GAGAL: {item['note']}"))
            if not ok and n < len(todo) and not yes(tr("  Continue to the next LB?",
                                                       "  Lanjut ke LB berikutnya?")):
                raise Quit
    except (Quit, KeyboardInterrupt, EOFError):
        print(tr("\nStopped. Load balancers not processed yet are unchanged.",
                 "\nDihentikan. LB yang belum diproses tidak diubah."))

    print("\n" + "=" * 78 + tr("\nROLLBACK SUMMARY", "\nRINGKASAN ROLLBACK"))
    lines = [["namespace", "lb", "status", "pre_rollback_file", "note"]]
    for i in plan:
        lines.append([i["ns"], i["name"], i["status"], i["saved"], i["note"]])
        note = f"  ({i['note']})" if i["note"] not in ("", "ok") else ""
        print(f"  {i['status']:<18} {i['ns']}/{i['name']}{note}")
    buf = io.StringIO()
    csv.writer(buf).writerows(lines)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    log = os.path.join(run_dir, f"_rollback_{stamp}.csv")
    write_private(log, "\ufeff" + buf.getvalue())
    print(tr(f"\nRollback log: {log}", f"\nCatatan rollback: {log}"))
    bad = ("READ_FAILED", "ROLLBACK_FAILED", "CHANGED_BY_OTHERS", "UNKNOWN")
    return 1 if any(i["status"] in bad for i in plan) else 0


def choose_backup():
    files = []
    for folder, _, names in os.walk(BACKUP_ROOT):
        files += [os.path.join(folder, n) for n in names
                  if re.search(r"\.(before|pre-rollback)(-\d+)?\.json$", n)]
    files = sorted(((backup_time(f), f) for f in files), reverse=True)
    if not files:
        raise ValueError(tr(f"no backup found in {BACKUP_ROOT}",
                            f"belum ada backup di {BACKUP_ROOT}"))
    print(tr("\nAvailable backups (newest first):", "\nBackup yang tersedia (terbaru di atas):"))
    lines = []
    for taken, path in files:
        folder, name = os.path.split(path)
        run, ns = os.path.split(os.path.relpath(folder, BACKUP_ROOT))
        kind = tr("before rollback", "sebelum rollback") if ".pre-rollback" in name else \
            tr("backup mode", "mode backup") if run.endswith("_backup") else \
            tr("before hardening", "sebelum hardening")
        lines.append((when(taken), f"{ns}/{name.split('.')[0]}", kind, run))
    widths = [max(len(line[i]) for line in lines) for i in range(3)]
    for n, line in enumerate(lines, 1):
        print(f"  {n:>{len(str(len(lines)))}}. "
              + "  ".join(text.ljust(w) for text, w in zip(line, widths)) + f"  {line[3]}")
    pick = ask(tr("Choose a number (q to quit): ",
                  "Pilih nomor (q untuk keluar): "), [str(n) for n in range(1, len(files) + 1)])
    return files[int(pick) - 1][1]


def rollback(client, path, data):
    ns, name, form = data["namespace"], data["name"], data["replace_form"]
    now, raw = fetch_lb(client, ns, name)
    print(tr(f"\nRollback {ns}/{name} to the backup of {when(backup_time(path))}",
             f"\nRollback {ns}/{name} ke backup {when(backup_time(path))}"))
    if not differences(form, now, True):
        print(tr("The tenant configuration already matches the backup. Nothing was changed.",
                 "Konfigurasi di tenant sudah sama dengan backup. Tidak ada yang diubah."))
        return 0
    show_changes(now["spec"], form["spec"])
    if comparable(now)["metadata"] != comparable(form)["metadata"]:
        print(tr("  Metadata (labels/description/annotations) will also be restored.",
                 "  Metadata (label/description/annotation) juga akan dikembalikan."))
    print(tr("\n    y = restore this LB from the backup\n    n = cancel, nothing is changed",
             "\n    y = kembalikan LB ini ke isi backup\n    n = batal, tidak ada yang diubah"))
    if ask(tr("Choose [y/n]: ", "Pilih [y/n]: "), ("y", "n")) == "n":
        print(tr("Cancelled.", "Dibatalkan."))
        return 0
    ok, msg, safety = save_and_restore(client, path, data, now, raw)
    print(tr(f"State before rollback saved to: {safety}",
             f"Kondisi sebelum rollback disimpan di: {safety}"))
    print(tr("Rollback SUCCEEDED and verified.",
             "Rollback BERHASIL dan terverifikasi.") if ok else tr(f"Rollback FAILED: {msg}",
                                                           f"Rollback GAGAL: {msg}"))
    return 0 if ok else 1


# --------------------------------------------------------------------------- #
# Posture table
# --------------------------------------------------------------------------- #
OPEN = (GAP, BLOCKED, CONFLICT)  # a recommendation of this script that is not met
COLUMNS = (
    ("HTTPS", (("HSTS", "hsts"), ("Path norm", "path"), ("Server", "server"), ("TLS", "tls"))),
    ("WAF / IP", (("WAF", "waf"), ("IPI", "ipi"), ("Location", "location"))),
    ("DDoS", (("RPS", "rps"), ("Slow", "slow"), ("Rate", "rate"))),
    ("User", (("UID", "uid"), ("MUD", "mud"), ("MUM", "mum"))),
)


def is_open(f):
    """True if a recommendation of this script is not met, or could not be judged."""
    return f["status"] in OPEN or (f["key"] in ("rps", "uid") and f["status"] == REVIEW)


def gaps_of(found):
    return [f for f in found if is_open(f)]


def count_domains(spec):
    n = len(spec.get("domains") or [])
    return tr(f"{n} domain" + ("" if n == 1 else "s"), f"{n} domain")


def print_domains(spec, limit=10):
    """List the domains, and warn when one change reaches more than one of them."""
    names = spec.get("domains") or []
    print(f"  {count_domains(spec)}:")
    for name in names[:limit]:
        print(f"    - {name}")
    if len(names) > limit:
        print(tr(f"    ... and {len(names) - limit} more, see the report",
                 f"    ... dan {len(names) - limit} lagi, lihat laporan"))
    if len(names) > 1 or any("*" in name for name in names):
        print(tr("  ! Changes apply to ALL of these domains. Answer for the most sensitive one, for "
                 "example\n    one that serves an API, mobile clients or large uploads.\n",
                 "  ! Perubahan berlaku untuk SEMUA domain di atas. Jawab berdasarkan domain yang "
                 "paling\n    sensitif, misalnya yang melayani API, mobile, atau upload besar.\n"))


def short(text, width=34):
    return text if len(text) <= width else text[:width - 3] + "..."


def print_posture(entries):
    table = [[["Load balancer"]] + [[title] for title, _ in COLUMNS]]
    for (ns, name), entry in entries.items():
        state = {}
        for f in entry["found"]:
            state.setdefault(f["key"], f)
        gaps = len(gaps_of(entry["found"]))
        notes = sum(f["status"] in (REVIEW, CUSTOM) and not is_open(f) for f in entry["found"])
        row = [[short(name), f"ns: {ns}", count_domains(entry["form"]["spec"]), f"{gaps} gap" if gaps else "HARDENED",
                tr(f"{notes} note(s)", f"{notes} catatan")]
               + (["DISABLED"] if entry["disabled"] else [])
               + ([tr("LOCKED (see report)", "TERKUNCI (lihat laporan)")] if entry["owner"] else [])]
        for _, items in COLUMNS:
            cell = []
            for title, key in items:
                f = state[key]
                mark = " *" if is_open(f) else " !" if f["status"] in (REVIEW, CUSTOM) else ""
                cell.append(f"{title}: {'-' if f['status'] == NA else short(f['now'])}{mark}")
            row.append(cell)
        table.append(row)
    widths = [max(len(line) for row in table for line in row[i]) for i in range(len(table[0]))]
    sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    print(sep)
    for n, row in enumerate(table):
        for i in range(max(len(cell) for cell in row)):
            print("| " + " | ".join((cell[i] if i < len(cell) else "").ljust(w)
                                    for cell, w in zip(row, widths)) + " |")
        print(sep.replace("-", "=") if n == 0 else sep)
    print(tr("  * = does not meet the recommendation    ! = note, see the report",
             "  * = belum sesuai rekomendasi    ! = ada catatan, lihat laporan"))


# --------------------------------------------------------------------------- #
# Questions about one load balancer
# --------------------------------------------------------------------------- #
WARNINGS = {
    "hsts": ("Browsers will refuse plain HTTP for this domain and remember it, even after a rollback.",
             "Browser akan menolak HTTP biasa untuk domain ini dan mengingatnya, walau sudah rollback."),
    "ipi": ("IPs in these categories will be blocked.", "IP dalam kategori ini akan diblokir."),
    "mum": ("Users seen as malicious will be challenged or blocked.",
            "User yang dianggap berbahaya akan diberi challenge atau diblokir."),
    "rate": ("Users above the limit get HTTP 429.", "User yang melewati batas mendapat HTTP 429."),
}


def ask_rps(item):
    peak = item.get("peak")
    print(tr("\n  L7 DDoS RPS threshold (all users of this LB together)",
             "\n  L7 DDoS RPS threshold (total semua user di LB ini)"))
    if peak is not None:
        print(tr(f"    Peak, last {DAYS} days : {rate_text(peak)} RPS (average over a few minutes)",
                 f"    Peak {DAYS} hari terakhir : {rate_text(peak)} RPS (rata-rata beberapa menit)"))
    print(tr(f"    Recommended       : {item['rps']} RPS ({item['why']})",
             f"    Rekomendasi          : {item['rps']} RPS ({item['why']})"))
    if peak is not None:
        print("    ! " + rps_caution())
    while True:
        try:
            text = input(tr(f"  [Enter = use {item['rps']}, or type another number]: ",
                            f"  [Enter = pakai {item['rps']}, atau ketik angka lain]: ")).strip()
        except EOFError:
            raise Quit from None
        if text.lower() == "q":
            raise Quit
        if not text:
            return item["rps"]
        if text.isdigit() and 1 <= int(text) <= RPS_MAX:
            if peak and int(text) < peak and not yes(tr(
                    "    That is below the 7-day peak, normal traffic can trigger it. Use it anyway?",
                    "    Itu di bawah peak 7 hari, trafik normal bisa memicunya. Tetap pakai?")):
                continue
            return int(text)
        print(tr(f"    Type a number from 1 to {RPS_MAX}, press Enter, or q to quit.",
                 f"    Ketik angka 1 sampai {RPS_MAX}, tekan Enter, atau q untuk keluar."))


def offers_discovery(found):
    """True if API discovery is off and this script may turn it on."""
    return any(f.get("offer") for f in found)


def ask_details(items, keys, discovery=False, one_by_one=False):
    """Ask only what the chosen settings need. Adds api_disc to keys for an API or mobile app."""
    ans = {}
    if "mum" in keys or discovery:
        print(tr("\n  What does this LB serve?", "\n  LB ini melayani apa?"))
        if "mum" in keys:
            print(tr("  (decides how malicious users are handled)",
                     "  (menentukan tindakan untuk user berbahaya)"))
        if discovery:
            print(tr("  (API discovery is offered for an API or mobile app)",
                     "  (API discovery ditawarkan untuk API atau aplikasi mobile)"))
        print(tr("    1 = web      2 = API      3 = mobile      4 = web & API      5 = not sure",
                 "    1 = web      2 = API      3 = mobile      4 = web & API      5 = tidak yakin"))
        pick = ask(tr("  Choose [Enter = 5]: ", "  Pilih [Enter = 5]: "),
                   ("1", "2", "3", "4", "5"), "5")
        ans["app"] = "web" if pick == "1" else "other"
        if discovery and pick in ("2", "3", "4"):
            if not one_by_one or yes(tr("  Turn on API discovery? It learns your API endpoints from "
                                        "traffic and blocks nothing.",
                                        "  Aktifkan API discovery? Fitur ini mempelajari endpoint API "
                                        "dari trafik dan tidak memblokir apa pun.")):
                keys.append("api_disc")
            else:
                ans["no_discovery"] = True
    if "mud" in keys and items["mud"].get("wakes"):
        print(tr("\n  This LB already has a challenge or mitigation for malicious users. Turning on "
                 "detection\n  makes it active. API and mobile clients cannot solve a challenge.",
                 "\n  LB ini sudah punya challenge atau mitigasi untuk user berbahaya. Kalau deteksi "
                 "dinyalakan,\n  mitigasi itu ikut aktif. Client API dan mobile tidak bisa menjawab "
                 "challenge."))
        if not yes(tr("  Turn on malicious user detection?",
                      "  Nyalakan malicious user detection?")):
            keys.remove("mud")
            ans["declined"] = "mud"
    if "slow" in keys:
        print(tr("\n  Do users upload large files through this LB?"
                 "\n    1 = yes      2 = no      3 = not sure",
                 "\n  Apakah user meng-upload file besar lewat LB ini?"
                 "\n    1 = ya      2 = tidak      3 = tidak tahu"))
        pick = ask(tr("  Choose [Enter = 3]: ", "  Pilih [Enter = 3]: "), ("1", "2", "3"), "3")
        ans["upload"] = "no" if pick == "2" else "yes"
    if "rps" in keys:
        ans["rps"] = ask_rps(items["rps"])
    return ans


def ask_scope():
    print(tr("\n  Apply the recommendations above?"
             "\n    a = all at once\n    p = pick one by one\n    n = skip this LB\n    q = quit",
             "\n  Terapkan rekomendasi di atas?"
             "\n    a = semua sekaligus\n    p = pilih satu per satu\n    n = lewati LB ini"
             "\n    q = keluar"))
    return ask(tr("  Choose [a/p/n/q]: ", "  Pilih [a/p/n/q]: "), ("a", "p", "n"))


def ask_items(found):
    """Return (chosen keys, {key: reason it was left out}, asked one by one). None = skip this LB."""
    items = {f["key"]: f for f in found if f["key"] in ITEMS and f["status"] == GAP}
    if not items:  # only the question about the application is left
        return [], {}, False
    scope = ask_scope()
    if scope == "n":
        return None, dict.fromkeys(items, "DECLINED"), False
    if scope == "a":
        return list(items), {}, False
    uid = next(f for f in found if f["key"] == "uid")
    keys, left = [], {}
    for key, f in items.items():
        if key in NEEDS_UID and "uid" in left and uid["uid"]["shared"]:
            left[key] = "BLOCKED"
            print(tr(f"\n  {f['label']}: skipped, fix user identification first.",
                     f"\n  {f['label']}: dilewati, perbaiki user identification dulu."))
            continue
        if key == "mum" and "mud" in left:
            left[key] = left["mud"]
            print(tr(f"\n  {f['label']}: skipped, it needs malicious user detection.",
                     f"\n  {f['label']}: dilewati, perlu malicious user detection."))
            continue
        print(tr(f"\n  {f['label']}: now {f['now']}, recommended {f['want']}",
                 f"\n  {f['label']}: sekarang {f['now']}, rekomendasi {f['want']}"))
        if key in WARNINGS:
            print("    " + tr(*WARNINGS[key]))
        if yes(tr("  Apply?", "  Terapkan?")):
            keys.append(key)
        else:
            left[key] = "DECLINED"
    return keys, left, True


# --------------------------------------------------------------------------- #
# Hardening one load balancer
# --------------------------------------------------------------------------- #
def process(client, row, entry, run_dir, save):
    ns, name = row["namespace"], row["lb"]
    folder, form = os.path.join(run_dir, ns), entry["form"]
    keys, left, one_by_one = ask_items(entry["found"])
    entry["left"] = left
    discovery = offers_discovery(entry["found"])
    if keys is None or not (keys or discovery):
        row["status"] = "SKIPPED" if keys is None else "NO_CHANGE"
        return
    items = {f["key"]: f for f in entry["found"]}
    ans = ask_details(items, keys, discovery, one_by_one)
    if "declined" in ans:
        left[ans["declined"]] = "DECLINED"
    if "no_discovery" in ans:
        left["api_disc"] = "DECLINED"
    if not keys:
        row["status"] = "NO_CHANGE"
        return
    body = copy.deepcopy(form)
    body["spec"] = build_spec(form["spec"], keys, ans, ns)
    helpers = (["uid"] if "uid" in keys else []) + \
        (["mum"] if "mum" in keys and ans["app"] != "web" else [])
    helpers = [{"uid": UID_OBJECT, "mum": MUM_OBJECT}[h] for h in helpers]

    shown = {"rps": str(ans.get("rps")),
             "slow": f"{seconds(SLOW_HEADERS)} / "
                     f"{seconds(SLOW_TOTAL if ans.get('upload') == 'no' else SLOW_UPLOAD)}",
             "mum": "default" if ans.get("app") == "web" else tr("block at High only",
                                                                 "blokir di level High saja"),
             "api_disc": tr(f"ON (purge {PURGE_DAYS} days, no learning from redirects)",
                            f"ON (purge {PURGE_DAYS} hari, tidak belajar dari redirect)")}
    print(tr(f"\n  Changes for {ns}/{name}:", f"\n  Perubahan untuk {ns}/{name}:"))
    for key in keys:
        f = items[key]
        why = f"  ({f['why']})" if key == "rps" and ans["rps"] == f["rps"] else ""
        print(f"    {f['label']:<26} {f['now']}  ->  {shown.get(key, f['want'])}{why}")
        if key in WARNINGS:
            print(f"    {'':<26} ! {tr(*WARNINGS[key])}")
    if helpers:
        print(tr("    Shared objects used, created if missing: ",
                 "    Objek yang dipakai, dibuat kalau belum ada: ") + ", ".join(helpers))
    print("\n  Detail JSON:")
    show_diff(form["spec"], body["spec"])

    size = count_domains(form["spec"])
    if not yes(tr(f"\n  Send this update to {ns}/{name} ({size})?",
                  f"\n  Kirim update ini ke {ns}/{name} ({size})?")):
        row["status"] = "CANCELLED"
        entry["left"] = {**left, **dict.fromkeys(keys, "DECLINED")}
        return

    def fail(text):
        row["status"], row["note"] = "NOT_SENT", text
        entry["left"] = {**left, **dict.fromkeys(keys, "FAILED")}
        print(tr(f"  FAILED, this LB was not changed: {text}", f"  GAGAL, LB ini tidak diubah: {text}"))

    if "uid" in keys:  # rules may have changed while the questions were answered
        rules, unknown = uid_conflicts(Tenant(client), form["spec"], ns)
        if rules or unknown:
            return fail(tr("user identification now conflicts with: ",
                           "user identification sekarang bentrok dengan: ")
                        + "; ".join(rules + unknown))
    try:
        for helper in helpers:
            if ensure_helper(client, ns, helper):
                print(tr(f"  Created {ns}/{helper}", f"  Dibuat: {ns}/{helper}"))
        fresh, _ = fetch_lb(client, ns, name)
    except ApiError as e:
        return fail(str(e))
    if comparable(fresh) != comparable(form):
        fail(tr("it changed in the tenant since the backup; run the script again",
                "LB berubah di tenant sejak backup; jalankan script lagi"))
        row["status"] = "CHANGED_BY_OTHERS"
        return show_diff(form["spec"], fresh["spec"])

    row["status"] = "UNKNOWN"  # stays if the script is interrupted during the update
    row["note"] = tr("interrupted during update; check the LB in the console",
                     "terputus saat update; cek LB di console")
    save()
    good, msg, now, rejected = put_and_check(client, ns, name, body)
    if now:
        write_private(unused_path(folder, f"{name}.after"), json.dumps(now, indent=2))
    if good:
        row.update(status="UPDATED", note="", applied="; ".join(ITEMS[k] for k in keys))
        print(tr(f"\n  SUCCEEDED and verified: {ns}/{name}",
                 f"\n  BERHASIL dan terverifikasi: {ns}/{name}"))
        if comparable(now) != comparable(body):
            print(tr("  Note: the tenant stored some fields differently from what was sent:",
                     "  Catatan: tenant menyimpan beberapa field berbeda dari yang dikirim:"))
            show_diff(body["spec"], now["spec"])
        return

    same = now is not None and comparable(now) == comparable(form)
    # Unchanged after an unclear answer: it may still be saved later, so keep it in the rollback.
    row["status"] = "NOT_SENT" if same and rejected else "UNKNOWN" if same or not now else "FAILED"
    row["note"] = msg
    entry["left"] = {**left, **dict.fromkeys(keys, "FAILED")}
    print(tr(f"\n  FAILED: {msg}", f"\n  GAGAL: {msg}"))
    if same and rejected:
        print(tr("  The LB is still the same as before the update.",
                 "  LB masih sama seperti sebelum update."))
    elif same:
        print(tr("  The LB is unchanged so far, but the update may still be saved later. Check it in the "
                 "console.", "  LB belum berubah, tetapi update mungkin masih tersimpan belakangan. Cek di "
                 "console."))
    elif yes(tr("  The LB differs from the backup or its state is unknown. Roll back now?",
                "  Kondisi LB berbeda dari backup atau tidak diketahui. Rollback sekarang?")):
        good, msg, _ = restore(client, ns, name, form)
        row["status"] = "ROLLED_BACK" if good else "ROLLBACK_FAILED"
        row["note"] += f" | rollback: {msg}"
        print(tr("  Rollback succeeded.", "  Rollback berhasil.") if good else
              tr(f"  ROLLBACK FAILED: {msg}", f"  ROLLBACK GAGAL: {msg}"))
    if not yes(tr("  Continue to the next LB?", "  Lanjut ke LB berikutnya?")):
        raise Quit


# --------------------------------------------------------------------------- #
# Reports
# --------------------------------------------------------------------------- #
STATUS_TEXT = {
    "NOT_HARDENED": ("Not hardened yet", "Belum di-harden"),
    "DECLINED": ("Declined by you", "Ditolak user"),
    "FAILED": ("Update failed", "Update gagal"),
    "CONFLICT": ("Blocked by a conflict", "Bentrok"),
    "BLOCKED": ("Needs another fix first", "Perlu perbaikan lain dulu"),
    "CUSTOM": ("Custom value, left as is", "Nilai custom, dibiarkan"),
    "REVIEW": ("Please review", "Perlu review")}
REPORT_FIELDS = ("namespace", "load_balancer", "domains", "setting", "current", "recommended", "status",
                 "reason", "next_step")
SUMMARY_FIELDS = ("namespace", "lb", "status", "gaps_before", "applied", "backup_file", "note")


def to_csv(fields, rows):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for row in rows:  # a leading = + - @ would run as a formula in a spreadsheet
        w.writerow({k: "'" + v if isinstance(v, str) and v[:1] in "=+-@" and v[1:] else v
                    for k, v in row.items()})
    return "\ufeff" + buf.getvalue()


def run_name(client, suffix=""):
    """One name per run, so its backup and report folders can be matched."""
    host = (urllib.parse.urlsplit(client.base).hostname or "tenant").split(".")[0]
    first = f"{host}_{datetime.datetime.now():%Y%m%d_%H%M%S}"
    name = first + suffix
    n = 2
    while any(os.path.exists(os.path.join(root, name)) for root in (BACKUP_ROOT, REPORT_ROOT)):
        name, n = f"{first}_{n}{suffix}", n + 1
    return name


def new_dir(root, name):
    path = os.path.join(root, name)
    os.makedirs(path, mode=0o700)
    return path


def remaining(entry):
    """Findings that are still open after this run, with their report status."""
    out = []
    for f in entry["found"]:
        if f["status"] in (OK, NA):
            continue
        status = f["status"]
        left = entry.get("left") or {}
        if status == GAP:
            status = left.get(f["key"], "NOT_HARDENED")
        elif f["key"] == "api_disc":
            status = left.get("api_disc", status)
        todo = f["todo"]
        if not todo and status in ("NOT_HARDENED", "DECLINED", "FAILED"):
            todo = tr("Run this script in apply mode.", "Jalankan script ini di mode apply.")
        why = f["why"]
        if status == "BLOCKED" and f["status"] == GAP:  # its identifier was declined in this run
            why = tr("not safe with the current user identifier",
                     "tidak aman dengan user identifier saat ini")
            todo = tr("Fix user identification first, then enable this.",
                      "Perbaiki user identification dulu, baru aktifkan ini.")
        if f["key"] == "rps" and f.get("peak") is not None:
            todo = f"{todo} {rps_caution()}".strip()
        if entry["owner"] and (is_open(f) or f.get("offer")):
            todo = tr("Change it in the object that owns this LB.",
                      "Ubah di objek yang memiliki LB ini.")
        out.append({**f, "status": status, "why": why, "todo": todo})
    return out


def write_reports(client, run, mode, entries, failed):
    folder = new_dir(REPORT_ROOT, run)
    rows, text = [], [
        tr("F5 XC HTTP LOAD BALANCER - REMAINING RECOMMENDATIONS",
           "F5 XC HTTP LOAD BALANCER - SISA REKOMENDASI"),
        f"Tenant : {client.base}", f"Mode   : {mode}",
        tr("Date   : ", "Waktu  : ") + datetime.datetime.now().astimezone().isoformat(
            sep=" ", timespec="seconds")]
    for (ns, name), entry in entries.items():
        left = remaining(entry)
        domains = entry["form"]["spec"].get("domains") or []
        text += ["", "=" * 78, f"{ns}/{name}", f"  {count_domains(entry['form']['spec'])}: "
                 + ", ".join(domains)]
        if entry.get("stale"):
            text.append("  ! " + entry["stale"])
        if entry["disabled"]:
            text.append(tr("  ! This LB is disabled.", "  ! LB ini sedang dinonaktifkan."))
        if entry["owner"]:
            text.append(tr("  ! Managed by another object, so this script does not change it: ",
                           "  ! Dikelola objek lain, jadi tidak diubah script ini: ") + entry["owner"])
        judged = {f["key"] for f in entry["found"] if is_open(f)}
        todo = [f for f in left if f["key"] in judged]
        notes = [f for f in left if f["key"] not in judged]
        if not todo:
            text.append(tr("  All settings hardened by this script are in place.",
                           "  Semua setting yang di-harden script ini sudah sesuai."))
        for title, group in ((tr("To be hardened", "Belum sesuai"), todo),
                             (tr("Notes and advice", "Catatan dan saran"), notes)):
            if group:
                text += ["", f"  {title} ({len(group)}):"]
            for f in group:
                want = f"  ->  {f['want']}" if f["want"] and f["want"] != f["now"] else ""
                text.append(f"  - {f['label']}: {f['now']}{want}")
                text.append(f"      Status : {tr(*STATUS_TEXT[f['status']])}")
                if f["why"]:
                    text.append(tr("      Reason : ", "      Alasan : ") + f["why"])
                if f["todo"]:
                    text.append(tr("      Next   : ", "      Langkah: ") + f["todo"])
        rows += [{"namespace": ns, "load_balancer": name, "domains": "; ".join(domains),
                  "setting": f["label"],
                  "current": f["now"], "recommended": f["want"], "status": f["status"],
                  "reason": f["why"], "next_step": f["todo"]} for f in left]
    for r in failed:
        text += ["", "=" * 78, f"{r['namespace']}/{r['lb'] or '*'}",
                 tr("  Could not be checked: ", "  Tidak bisa dicek: ") + r["note"]]
        rows.append({"namespace": r["namespace"], "load_balancer": r["lb"], "setting": "",
                     "status": "NOT_CHECKED", "reason": r["note"]})
    write_private(os.path.join(folder, "recommendations.txt"), "\n".join(text) + "\n")
    write_private(os.path.join(folder, "recommendations.csv"), to_csv(REPORT_FIELDS, rows))
    print(tr(f"\nReport (TXT and CSV): {folder}", f"\nLaporan (TXT dan CSV): {folder}"))


# --------------------------------------------------------------------------- #
# Check and hardening run
# --------------------------------------------------------------------------- #
def collect(client, namespaces):
    """Read every load balancer. Return (entries, rows that failed)."""
    entries, failed, jobs, info = {}, [], [], {}
    for ns in namespaces:
        try:
            items = client.get(collection(ns)).get("items") or []
        except ApiError as e:
            failed.append({"namespace": ns, "lb": "", "status": "LIST_FAILED", "note": str(e)})
            print(f"  [!] {ns}: {e}")
            continue
        for i in sorted(items, key=lambda i: i.get("name") or ""):
            if i.get("name") and i.get("namespace") in (None, "", ns):
                jobs.append((ns, i["name"]))
                info[jobs[-1]] = i

    def load(job):
        try:
            if not NAME_RE.match(job[1]):
                raise ValueError(tr("invalid name", "nama tidak valid"))
            return fetch_lb(client, *job), None
        except (ApiError, ValueError) as e:
            return None, str(e)

    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        for (ns, name), (got, error) in zip(jobs, pool.map(load, jobs)):
            if error:
                failed.append({"namespace": ns, "lb": name, "status": "READ_FAILED", "note": error})
                print(tr(f"  [!] {ns}/{name}: cannot be read, skipped: {error}",
                         f"  [!] {ns}/{name}: tidak bisa dibaca, dilewati: {error}"))
            else:
                form, raw = got
                owner = info[(ns, name)].get("owner_view") or \
                    (raw.get("system_metadata") or {}).get("owner_view") or {}
                entries[(ns, name)] = {
                    "form": form, "raw": raw,
                    "owner": f"{owner.get('kind') or '?'} {owner.get('name')}" if owner.get("name")
                    else "", "disabled": bool(form["metadata"].get("disable")
                                              or info[(ns, name)].get("disabled"))}
    return entries, failed


def assess_all(client, entries, traffic, only=None):
    tenant = Tenant(client)
    for (ns, name), entry in entries.items():
        if only is None or (ns, name) in only:
            siblings = [e["form"] for (other, _), e in entries.items() if other == ns]
            entry["found"] = assess(client, tenant, entry["form"], ns, traffic[ns], siblings)


def lb_namespaces(client, ns_text):
    names = resolve_namespaces(client, ns_text)
    if ns_text.strip().lower() == "all":
        names = [n for n in names if n != "shared"]  # holds no load balancers
    return names


def backup_only(client, ns_text):
    namespaces = lb_namespaces(client, ns_text)
    run_dir, rows = os.path.join(BACKUP_ROOT, run_name(client, "_backup")), []
    print(tr("\nBacking up load balancers...", "\nMem-backup LB..."))
    entries, failed = collect(client, namespaces)
    for (ns, name), entry in entries.items():
        path = os.path.join(run_dir, ns, f"{name}.before.json")
        try:
            save_backup(path, client.base, ns, name, entry["form"], entry["raw"])
        except OSError as e:
            failed.append({"namespace": ns, "lb": name, "status": "BACKUP_FAILED", "note": str(e)})
            print(f"  [!] {ns}/{name}: {e}")
            continue
        # Like apply, a rollback of the whole run leaves these to the object that owns them.
        note = tr(f"managed by {entry['owner']}, not part of a run rollback",
                  f"dikelola {entry['owner']}, tidak ikut rollback satu run") if entry["owner"] else ""
        rows.append({"namespace": ns, "lb": name, "backup_file": path, "note": note,
                     "status": "BACKUP_MANAGED" if note else "BACKUP"})
        print(f"  {ns}/{name}" + (f"  ({note})" if note else ""))
    if rows:
        write_private(os.path.join(run_dir, "_summary.csv"), to_csv(SUMMARY_FIELDS, rows + failed))
        print(f"\nBackup: {run_dir}")
    print(tr(f"Backed up: {len(rows)}. Failed: {len(failed)}. Nothing was changed in the tenant.",
             f"Berhasil di-backup: {len(rows)}. Gagal: {len(failed)}. Tidak ada yang diubah di tenant."))
    return 1 if failed else 0


def harden(client, ns_text, mode):
    namespaces = lb_namespaces(client, ns_text)
    run = run_name(client)
    print(tr("\nReading load balancers and 7 days of traffic...",
             "\nMembaca LB dan trafik 7 hari terakhir..."))
    entries, failed = collect(client, namespaces)
    if not entries:
        print(tr("No load balancer to check.", "Tidak ada LB yang bisa dicek."))
        if failed:
            write_reports(client, run, mode, entries, failed)
        return 1 if failed else 0
    traffic = {ns: read_traffic(client, ns) for ns in {ns for ns, _ in entries}}
    assess_all(client, entries, traffic)
    print(tr("\nCurrent posture:", "\nPosture saat ini:"))
    print_posture(entries)
    if mode == "dry-run":
        write_reports(client, run, mode, entries, failed)
        print(tr("Dry-run: nothing was changed.", "Dry-run: tidak ada yang diubah."))
        return 1 if failed else 0

    run_dir, rows = new_dir(BACKUP_ROOT, run), []

    def save():
        write_private(os.path.join(run_dir, "_summary.csv"), to_csv(SUMMARY_FIELDS, rows + failed))

    for (ns, name), entry in entries.items():
        path = os.path.join(run_dir, ns, f"{name}.before.json")
        save_backup(path, client.base, ns, name, entry["form"], entry["raw"])
        can = [f for f in entry["found"] if f["status"] == GAP and f["key"] in ITEMS
               and not entry["owner"]] or (offers_discovery(entry["found"]) and not entry["owner"])
        rows.append({"namespace": ns, "lb": name, "backup_file": path, "note": "", "applied": "",
                     "gaps_before": "; ".join(f["label"] for f in gaps_of(entry["found"])),
                     "status": "NOT_PROCESSED" if can else "NOTHING_TO_CHANGE"})
    save()
    print(f"\nBackup: {run_dir}")
    todo = [r for r in rows if r["status"] == "NOT_PROCESSED"]
    try:
        if todo:
            ask_start(len(todo))
        for n, row in enumerate(todo, 1):
            entry = entries[(row["namespace"], row["lb"])]
            print("\n" + "=" * 78 + f"\n[{n}/{len(todo)}] {row['namespace']}/{row['lb']}")
            print_domains(entry["form"]["spec"])
            for f in gaps_of(entry["found"]):
                why = f"  ({f['why']})" if f["why"] else ""
                mark = "[ ]" if f["status"] == GAP else "[-]"
                print(f"  {mark} {f['label']:<26} {f['now']}  ->  {f['want']}{why}")
            if any(f["status"] != GAP for f in gaps_of(entry["found"])):
                print(tr("  [-] = cannot be changed now, see the reason",
                         "  [-] = belum bisa diubah sekarang, lihat alasannya"))
            if offers_discovery(entry["found"]):
                print(f"  [?] {ITEMS['api_disc']:<26} OFF  ->  ON"
                      + tr(", if this LB serves an API or mobile app",
                           ", kalau LB ini melayani API atau aplikasi mobile"))
            process(client, row, entry, run_dir, save)
            save()
    except (Quit, KeyboardInterrupt, EOFError):
        print(tr("\n\nStopped. Load balancers not processed yet are unchanged.",
                 "\n\nDihentikan. LB yang belum diproses tidak diubah."))
    finally:
        save()

    print("\n" + "=" * 78 + tr("\nSUMMARY", "\nRINGKASAN"))
    for r in rows + failed:
        print(f"  {r['status']:<18} {r['namespace']}/{r['lb']}" + (f"  ({r['note']})" if r["note"]
                                                                  else ""))
    sent = {(r["namespace"], r["lb"]) for r in rows
            if r["status"] not in ("NOT_PROCESSED", "NOTHING_TO_CHANGE", "SKIPPED", "NO_CHANGE",
                                   "CANCELLED")}
    for key in sent:  # the report must show the tenant as it is now
        try:
            entries[key]["form"], _ = fetch_lb(client, *key)
        except ApiError as e:
            entries[key]["stale"] = tr(f"State after the update could not be read: {e}",
                                       f"Kondisi setelah update tidak bisa dibaca: {e}")
    assess_all(client, entries, traffic, sent)
    write_reports(client, run, mode, entries, failed)
    print(f"Backup: {run_dir}")
    good = ("UPDATED", "NOT_PROCESSED", "NOTHING_TO_CHANGE", "SKIPPED", "NO_CHANGE", "CANCELLED")
    return 1 if failed or any(r["status"] not in good for r in rows) else 0


# --------------------------------------------------------------------------- #
def main():
    global LANG
    lang = argparse.ArgumentParser(add_help=False)
    lang.add_argument("--lang", choices=("en", "id"), default="en",
                      help="en = English (default), id = Indonesian")
    LANG = lang.parse_known_args()[0].lang  # needed before the other help texts
    p = argparse.ArgumentParser(description=__doc__, parents=[lang],
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--mode", choices=("dry-run", "apply", "rollback", "backup"))
    p.add_argument("--tenant", help=tr("tenant name, hostname or URL",
                                       "nama tenant, hostname, atau URL"))
    p.add_argument("-n", "--namespace", help=tr("one, several separated by commas, or 'all'",
                                                "satu, beberapa dipisah koma, atau 'all'"))
    p.add_argument("--rollback", metavar="PATH",
                   help=tr("run folder (all LBs) or *.before.json file (one LB)",
                           "folder run (semua LB) atau file *.before.json (satu LB)"))
    args = p.parse_args()

    print("=== F5 XC HTTP Load Balancer Hardening ===")
    mode = "rollback" if args.rollback else args.mode
    if not mode:
        print(tr("\n  1. Dry-run  : check and report, no change"
                 "\n  2. Apply    : back up, then harden LB by LB"
                 "\n  3. Rollback : restore a whole run, or a single LB"
                 "\n  4. Backup   : back up every LB, no change",
                 "\n  1. Dry-run  : cek dan buat laporan, tanpa perubahan"
                 "\n  2. Apply    : backup, lalu harden per LB"
                 "\n  3. Rollback : kembalikan satu run sekaligus, atau per LB"
                 "\n  4. Backup   : backup semua LB, tanpa perubahan"))
        mode = {"1": "dry-run", "2": "apply", "3": "rollback", "4": "backup"}[
            ask(tr("Choose a mode [1]: ", "Pilih mode [1]: "), ("1", "2", "3", "4"), "1")]

    data = path = plan = ns_text = None
    if mode == "rollback":
        path = args.rollback or choose_rollback()
        if os.path.isdir(path):
            plan = load_run(path)
            data = plan[0]["data"]
        else:
            data = load_backup(path)
        base = tenant_url(args.tenant or data["tenant_url"])
        if base != data["tenant_url"]:
            raise ValueError(tr(f"this backup belongs to another tenant: {data['tenant_url']}",
                                f"backup ini milik tenant lain: {data['tenant_url']}"))
    else:
        base = tenant_url(args.tenant or input(tr("Tenant (name / hostname / URL): ",
                                                  "Tenant (nama / hostname / URL): ")))
    print(f"Tenant: {base}")
    if mode != "rollback":
        ns_text = args.namespace or input(tr("Namespace (separate with commas, or 'all'): ",
                                             "Namespace (pisahkan dengan koma, atau 'all'): "))
    typed = getpass.getpass("API token: ").strip()
    if not typed:
        raise ValueError(tr("API token is required", "API token wajib diisi"))
    client = Client(base, typed)
    if plan:
        return rollback_run(client, path, plan)
    if data:
        return rollback(client, path, data)
    return backup_only(client, ns_text) if mode == "backup" else harden(client, ns_text, mode)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Quit, KeyboardInterrupt, EOFError):
        print(tr("\nStopped.", "\nDihentikan."))
        sys.exit(130)
    except (ApiError, OSError, ValueError) as err:
        print(f"\nERROR: {err}", file=sys.stderr)
        sys.exit(1)
