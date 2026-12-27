#!/usr/bin/env python3
"""
F5 Distributed Cloud - interactive App Firewall hardening, with backup and rollback.

Modes:
  dry-run   check every policy and write a report, change nothing (default)
  apply     back up, then harden policy by policy after confirmation
  rollback  restore every policy from one run, or a single policy
  backup    back up every policy, change nothing

Run without options to be asked for everything:
  python3 xc_app_firewall_harden.py             (English)
  python3 xc_app_firewall_harden.py --lang id   (Indonesian)
Or go straight to a mode:
  python3 xc_app_firewall_harden.py --mode apply --tenant mytenant -n app1
  python3 xc_app_firewall_harden.py --mode backup --tenant mytenant -n all
  python3 xc_app_firewall_harden.py --rollback backup-app-firewall/<run>
  python3 xc_app_firewall_harden.py --rollback backup-app-firewall/<run>/<namespace>/<policy>.before.json

The API token is read from XC_API_TOKEN or a hidden prompt. It is never saved.
Field names follow the published spec ves.io.schema.app_firewall.
"""

import argparse
import copy
import csv
import datetime
import difflib
import getpass
import io
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BACKUP_ROOT = os.path.join(BASE_DIR, "backup-app-firewall")
REPORT_ROOT = os.path.join(BASE_DIR, "report-app-firewall")
BACKUP_KIND = "xc-app-firewall-backup"
NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
TIMEOUT = 60
LANG = "en"  # set by --lang


def tr(english, indonesian=None):
    """Return the text in the selected language. Keep both versions side by side."""
    return indonesian if LANG == "id" and indonesian is not None else english



LEVELS = ("high", "medium", "low")
BOTS = ("malicious", "suspicious", "good")
DEFAULT_SIG = {"high": "SIG_BLOCK", "medium": "SIG_BLOCK", "low": "SIG_IGNORE"}
DEFAULT_BOT = {"malicious": "BLOCK", "suspicious": "REPORT", "good": "REPORT"}
LEGACY_SIG = {
    "only_high_accuracy_signatures": ("high",),
    "high_medium_accuracy_signatures": ("high", "medium"),
    "high_medium_low_accuracy_signatures": ("high", "medium", "low"),
}
STAGING = ("disable_staging", "stage_new_signatures", "stage_new_and_updated_signatures")

# Violations known to XC: (code, title, enabled by default), as returned by a tenant.
VIOLATIONS = {name: (title, on) for name, title, on in (
    ("VIOL_EVASION_APACHE_WHITESPACE",
     "Apache whitespace", True),
    ("VIOL_HTTP_PROTOCOL_BAD_HTTP_VERSION",
     "Bad HTTP version", True),
    ("VIOL_HTTP_PROTOCOL_BAD_HOST_HEADER_VALUE",
     "Bad Host header value", True),
    ("VIOL_HTTP_PROTOCOL_BAD_MULTIPART_FORMDATA_REQUEST_PARSING",
     "Bad Multipart/Form-Data request parsing", False),
    ("VIOL_EVASION_BAD_UNESCAPE",
     "Bad unescape", False),
    ("VIOL_HTTP_PROTOCOL_BAD_MULTIPART_PARAMETERS_PARSING",
     "Bad multipart parameters parsing", True),
    ("VIOL_EVASION_BARE_BYTE_DECODING",
     "Bare byte decoding", True),
    ("VIOL_HTTP_PROTOCOL_BODY_IN_GET_OR_HEAD_REQUEST",
     "Body in GET or HEAD request", False),
    ("VIOL_HTTP_PROTOCOL_CRLF_CHARACTERS_BEFORE_REQUEST_START",
     "CRLF characters before request start", True),
    ("VIOL_HTTP_PROTOCOL_CONTENT_LENGTH_SHOULD_BE_A_POSITIVE_NUMBER",
     "Content-Length should be a positive number", True),
    ("VIOL_COOKIE_MODIFIED",
     "Cookie modified", True),
    ("VIOL_COOKIE_MALFORMED",
     "Cookie not RFC-compliant", False),
    ("VIOL_EVASION_DIRECTORY_TRAVERSALS",
     "Directory traversal", True),
    ("VIOL_FILE_UPLOAD",
     "Disallowed file upload content detected", True),
    ("VIOL_FILE_UPLOAD_IN_BODY",
     "Disallowed file upload content detected in body", True),
    ("VIOL_ENCODING",
     "Failed to convert character", False),
    ("VIOL_HTTP_PROTOCOL_HIGH_ASCII_CHARACTERS_IN_HEADERS",
     "High ASCII characters in headers", False),
    ("VIOL_EVASION_IIS_BACKSLASHES",
     "IIS backslashes", True),
    ("VIOL_EVASION_IIS_UNICODE_CODEPOINTS",
     "IIS unicode codepoints", True),
    ("VIOL_FILETYPE",
     "Illegal filetype", True),
    ("VIOL_METHOD",
     "Illegal method", True),
    ("VIOL_JSON_MALFORMED",
     "Malformed JSON data", True),
    ("VIOL_XML_MALFORMED",
     "Malformed XML data", True),
    ("VIOL_MALFORMED_REQUEST",
     "Malformed request", True),
    ("VIOL_MANDATORY_HEADER",
     "Mandatory HTTP header is missing", True),
    ("VIOL_ASM_COOKIE_MODIFIED",
     "Modified WAF cookie", True),
    ("VIOL_HTTP_PROTOCOL_MULTIPLE_HOST_HEADERS",
     "Multiple Host headers", True),
    ("VIOL_EVASION_MULTIPLE_DECODING",
     "Multiple decoding", True),
    ("VIOL_HTTP_PROTOCOL_NO_HOST_HEADER_IN_HTTP_1_1_REQUEST",
     "No Host header in HTTP/1.1 request", True),
    ("VIOL_HTTP_PROTOCOL_NULL_IN_REQUEST",
     "Null in request", True),
    ("VIOL_EVASION_PERCENT_U_DECODING",
     "Percent U decoding", True),
    ("VIOL_REQUEST_MAX_LENGTH",
     "Request length exceeds defined buffer size", True),
    ("VIOL_HTTP_PROTOCOL_SEVERAL_CONTENT_LENGTH_HEADERS",
     "Several Content-Length headers", True),
    ("VIOL_HTTP_PROTOCOL_UNPARSABLE_REQUEST_CONTENT",
     "Unparsable request content", True),
)}
DEFAULT_OFF = [name for name, (_, on) in VIOLATIONS.items() if not on]
# Recommended minimum: everything enabled by default, plus this one.
MINIMUM_EXTRA = "VIOL_ENCODING"  # Failed to convert character

# Hardening target: key -> (label, target text, Indonesian target text if different)
ITEMS = {
    "sig_high": ("High accuracy signature", "BLOCK"),
    "sig_medium": ("Medium accuracy signature", "BLOCK"),
    "sig_low": ("Low accuracy signature", "BLOCK"),
    "attack_types": ("Attack types", "all enabled", "semua enabled"),
    "violations": ("Violations", "minimum or all", "minimum atau semua"),
    "threat": ("Threat campaigns", "ENABLED"),
    "staging": ("Signature staging", "DISABLED"),
    "tuning": ("Automatic signature tuning", "ENABLED"),
    "bot_malicious": ("Bot malicious", "BLOCK"),
    "bot_suspicious": ("Bot suspicious", "BLOCK"),
    "bot_good": ("Bot good", "REPORT"),
    "ai": ("Enhance with AI", "ENABLED"),
    "ai_action": ("AI action by risk score", "High & Medium"),
    "mode": ("Enforcement mode", "BLOCKING"),
}
WARNINGS = {
    "sig_low": ("Low accuracy has a high false positive rate; valid traffic may be blocked.",
                "Low accuracy punya false positive tinggi; trafik valid bisa ikut terblokir."),
    "bot_suspicious": ("May block legitimate crawlers, monitoring tools and downloaders.",
                       "Bisa memblokir crawler, monitoring tool, dan downloader yang sah."),
    "mode": ("Traffic that was only logged before will now be BLOCKED.",
             "Trafik yang sebelumnya hanya dicatat akan mulai DIBLOKIR."),
}
DETECTION_KEYS = {k for k in ITEMS if k not in ("ai", "ai_action", "mode")}


class Quit(Exception):
    pass


class ApiError(Exception):
    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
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

    def _call(self, method, path, params=None, body=None):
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
            with self._opener.open(req, timeout=TIMEOUT) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")[:600]
            redirect = tr(" (redirect: check the tenant address)",
                          " (redirect: cek alamat tenant)")
            hint = {301: redirect, 302: redirect,
                    401: tr(" (token is wrong or expired)", " (token salah atau expired)"),
                    403: tr(" (token has no permission)", " (token tidak punya izin)")}
            raise ApiError(f"HTTP {e.code}{hint.get(e.code, '')}: {text}", e.code) from None
        except (urllib.error.URLError, OSError) as e:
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


def collection(ns):
    return f"/api/config/namespaces/{urllib.parse.quote(ns, safe='')}/app_firewalls"


def object_path(ns, name):
    return f"{collection(ns)}/{urllib.parse.quote(name, safe='')}"


def fetch_policy(client, ns, name):
    """Return (replace_form, raw_get_response). replace_form is a ready PUT body."""
    raw = client.get(object_path(ns, name), {"response_format": "GET_RSP_FORMAT_FOR_REPLACE"})
    form = raw.get("replace_form")
    if not (isinstance(form, dict) and form.get("spec")):
        # Get and Replace spec types have identical fields in the published spec.
        raw = client.get(object_path(ns, name))
        meta, spec = raw.get("metadata"), raw.get("spec")
        if not (isinstance(meta, dict) and isinstance(spec, dict) and spec):
            raise ApiError(tr("response has neither replace_form nor spec",
                              "response tidak berisi replace_form maupun spec"))
        keep = ("annotations", "description", "disable", "labels", "name", "namespace")
        form = {"metadata": {k: meta[k] for k in keep if k in meta}, "spec": spec}
    form = copy.deepcopy(form)
    form["metadata"] = form.get("metadata") or {}
    for key, want in (("name", name), ("namespace", ns)):
        if form["metadata"].get(key) not in (None, "", want):
            raise ApiError(tr(f"metadata.{key} does not match the requested policy",
                              f"metadata.{key} tidak cocok dengan policy yang diminta"))
        form["metadata"][key] = want
    return form, raw


def fetch_referrers(client, ns, name):
    """Return a list of 'kind namespace/name', or None if unavailable."""
    try:
        r = client.get(object_path(ns, name),
                       {"response_format": "GET_RSP_FORMAT_REFERRING_OBJECTS"})
    except ApiError:
        return None
    return [f"{o.get('kind', '?')} {o.get('namespace', '?')}/{o.get('name', '?')}"
            for o in r.get("referring_objects") or []]


# --------------------------------------------------------------------------- #
# Reading a policy
# --------------------------------------------------------------------------- #
def has(d, key):
    return isinstance(d, dict) and d.get(key) is not None


def first_present(d, keys):
    return next((k for k in keys if has(d, k)), None)


def set_choice(d, group, key, value):
    """Set one member of a oneof group and remove the others."""
    for k in group:
        d.pop(k, None)
    d[key] = value


def read_signatures(spec):
    if has(spec, "default_detection_settings"):
        return dict(DEFAULT_SIG)
    sel = (spec.get("detection_settings") or {}).get("signature_selection_setting") or {}
    if has(sel, "signature_settings_by_accuracy"):
        acc = sel["signature_settings_by_accuracy"]
        # A missing action means the enum default, SIG_BLOCK.
        return {lv: acc.get(f"{lv}_accuracy_action") or "SIG_BLOCK" for lv in LEVELS}
    if has(sel, "default_signature_setting"):
        return dict(DEFAULT_SIG)
    legacy = first_present(sel, LEGACY_SIG)
    if legacy:
        return {lv: "SIG_BLOCK" if lv in LEGACY_SIG[legacy] else "SIG_IGNORE" for lv in LEVELS}
    return {lv: None for lv in LEVELS}


def read_bots(spec):
    for holder in (spec.get("detection_settings"), spec):
        if has(holder, "bot_protection_setting"):
            cfg = holder["bot_protection_setting"]
            return {b: cfg.get(f"{b}_bot_action") or "BLOCK" for b in BOTS}
        if has(holder, "default_bot_setting"):
            return dict(DEFAULT_BOT)
    if has(spec, "default_detection_settings"):
        return dict(DEFAULT_BOT)
    return {b: None for b in BOTS}


def view_entries(spec):
    view = (spec.get("detection_settings") or {}).get("violations_view") or []
    return {v["name"]: v for v in view if isinstance(v, dict) and v.get("name")}


def violations_off(spec):
    """Disabled violations, or None if nothing is configured.

    violations_view holds the real state per violation. Without it, "default"
    means the violations in DEFAULT_OFF are disabled, despite the API spec text.
    """
    det, view = spec.get("detection_settings") or {}, view_entries(spec)
    if has(spec, "default_detection_settings") or has(det, "default_violation_settings"):
        off = list(DEFAULT_OFF)
    elif has(det, "violation_settings"):
        off = [x for x in det["violation_settings"].get("disabled_violation_types") or []
               if x != "VIOL_NONE"]
    elif view:
        off = []
    else:
        return None
    off = [x for x in off if x not in view]
    off += [name for name, v in view.items() if not v.get("enabled")]
    order = {name: n for n, name in enumerate(VIOLATIONS)}
    return sorted(off, key=lambda x: (order.get(x, len(order)), x))


def is_optional(spec, name):
    """Off by default in XC and not part of the recommended minimum."""
    if name == MINIMUM_EXTRA:
        return False
    default = view_entries(spec).get(name, {}).get("enabled_by_default")
    return default == "No" if default else name in DEFAULT_OFF


def violation_title(spec, name):
    return (view_entries(spec).get(name, {}).get("title")
            or VIOLATIONS.get(name, (name,))[0])


def read_disabled(spec, kind):
    """Disabled violations/attack types: list, or None if nothing is configured."""
    if kind == "violations":
        return violations_off(spec)
    if has(spec, "default_detection_settings"):
        return []
    sel = (spec.get("detection_settings") or {}).get("signature_selection_setting") or {}
    if has(sel, "attack_type_settings"):
        return [x for x in sel["attack_type_settings"].get("disabled_attack_types") or []
                if x != "ATTACK_TYPE_NONE"]
    return [] if has(sel, "default_attack_type_settings") else None


def analyze(spec):
    """Return {item: (current value text, meets target)}."""
    out = {}
    sig, bots = read_signatures(spec), read_bots(spec)
    default_det = has(spec, "default_detection_settings")
    det = spec.get("detection_settings") or {}
    for lv in LEVELS:
        val = sig[lv]
        out[f"sig_{lv}"] = ((val or "NOT SET").replace("SIG_", ""), val == "SIG_BLOCK")
    off = read_disabled(spec, "attack_types")
    out["attack_types"] = ("NOT SET" if off is None else
                           f"{len(off)} disabled" if off else tr("all enabled",
                                                                 "semua enabled"), off == [])
    off = violations_off(spec)
    if off and all(is_optional(spec, x) for x in off):
        out["violations"] = (tr(f"minimum ({len(off)} optional disabled)",
                                f"minimum ({len(off)} opsional disabled)"), True)
    else:
        out["violations"] = ("NOT SET" if off is None else
                             f"{len(off)} disabled" if off else tr("all enabled",
                                                                   "semua enabled"), off == [])
    if default_det or has(det, "enable_threat_campaigns"):
        out["threat"] = ("ENABLED", True)
    else:
        out["threat"] = ("DISABLED" if has(det, "disable_threat_campaigns") else "NOT SET", False)
    staging = first_present(det, STAGING)
    if staging == "disable_staging":
        out["staging"] = ("DISABLED", True)
    elif staging:
        days = (det[staging] or {}).get("staging_period")
        out["staging"] = (staging + (tr(f" ({days} days)",
                                        f" ({days} hari)") if days else ""), False)
    else:
        out["staging"] = ("NOT SET", False)
    # Automatic Attack Signatures Tuning (spec oneof: false_positive_suppression)
    if default_det or has(det, "enable_suppression"):
        out["tuning"] = ("ENABLED", True)
    else:
        out["tuning"] = ("DISABLED" if has(det, "disable_suppression") else "NOT SET", False)
    for b in BOTS:
        ok = ("REPORT", "BLOCK") if b == "good" else ("BLOCK",)
        out[f"bot_{b}"] = (bots[b] or "NOT SET", bots[b] in ok)
    if has(spec, "enable_ai_enhancements"):
        cfg = spec["enable_ai_enhancements"]
        out["ai"] = ("ENABLED", True)
        if has(cfg, "mitigate_high_medium_risk_action"):
            out["ai_action"] = ("High & Medium", True)
        else:
            out["ai_action"] = ("High only" if has(cfg, "mitigate_high_risk_action")
                                else "NOT SET", False)
    else:
        out["ai"] = ("DISABLED" if has(spec, "disable_ai_enhancements") else "NOT SET", False)
        out["ai_action"] = ("-", False)
    mode = first_present(spec, ("blocking", "monitoring"))
    out["mode"] = ((mode or "NOT SET").upper(), mode == "blocking")
    return out


def gaps_of(spec):
    return [k for k, (_, ok) in analyze(spec).items() if not ok]


# --------------------------------------------------------------------------- #
# Building the new spec
# --------------------------------------------------------------------------- #
def ensure_detection(spec):
    """Return detection_settings, spelling out the defaults if the policy used them."""
    if has(spec, "detection_settings"):
        return spec["detection_settings"]
    was_default = has(spec, "default_detection_settings")
    det = {}
    if was_default:
        # What the default means: all attack types, high+medium signatures, automatic
        # signature tuning, and threat campaigns enabled. Violations stay at the XC
        # default, which leaves those in DEFAULT_OFF disabled.
        det = {
            "signature_selection_setting": {
                "default_attack_type_settings": {}, "default_signature_setting": {}},
            "enable_suppression": {},
            "enable_threat_campaigns": {},
            "default_violation_settings": {},
        }
        if has(spec, "bot_protection_setting"):
            det["bot_protection_setting"] = copy.deepcopy(spec["bot_protection_setting"])
        else:
            det["default_bot_setting"] = {}
    set_choice(spec, ("default_detection_settings", "detection_settings"),
               "detection_settings", det)
    return det


def build_spec(old, ans):
    """Apply accepted answers to a copy of the spec. Everything else is preserved."""
    new = copy.deepcopy(old)
    if DETECTION_KEYS & set(ans):
        det = ensure_detection(new)
        sel = det.get("signature_selection_setting") or {}

        if any(f"sig_{lv}" in ans for lv in LEVELS):
            levels = {lv: "SIG_BLOCK" if f"sig_{lv}" in ans else val or DEFAULT_SIG[lv]
                      for lv, val in read_signatures(old).items()}
            set_choice(sel, ("default_signature_setting", "signature_settings_by_accuracy"),
                       "signature_settings_by_accuracy",
                       {f"{lv}_accuracy_action": levels[lv] for lv in LEVELS})
            if first_present(sel, LEGACY_SIG):  # keep the older selector consistent
                active = [lv for lv in LEVELS if levels[lv] != "SIG_IGNORE"]
                key = next(k for k, cover in LEGACY_SIG.items() if set(active) <= set(cover))
                set_choice(sel, LEGACY_SIG, key, {})

        if "attack_types" in ans:
            left = [x for x in read_disabled(old, "attack_types") or []
                    if x not in ans["attack_types"]]
            group = ("attack_type_settings", "default_attack_type_settings")
            if left:
                set_choice(sel, group, group[0], {"disabled_attack_types": left})
            else:
                set_choice(sel, group, group[1], {})
        if sel:
            det["signature_selection_setting"] = sel

        if "violations" in ans:
            off = violations_off(old)
            left = [x for x in (DEFAULT_OFF if off is None else off)
                    if x not in ans["violations"]]
            # XC takes the state from violations_view, so send every violation explicitly.
            view = copy.deepcopy(view_entries(old))
            for name, (title, on) in VIOLATIONS.items():
                view.setdefault(name, {"name": name, "title": title,
                                       "enabled_by_default": "Yes" if on else "No"})
            for name, v in view.items():
                v["enabled"] = name not in left
            det["violations_view"] = list(view.values())
            group = ("violation_settings", "default_violation_settings")
            if left:
                set_choice(det, group, group[0], {"disabled_violation_types": left})
            else:
                set_choice(det, group, group[1], {})

        if "threat" in ans:
            set_choice(det, ("enable_threat_campaigns", "disable_threat_campaigns"),
                       "enable_threat_campaigns", {})
        if "staging" in ans:
            set_choice(det, STAGING, "disable_staging", {})
        if "tuning" in ans:
            set_choice(det, ("enable_suppression", "disable_suppression"),
                       "enable_suppression", {})

        if any(f"bot_{b}" in ans for b in BOTS):
            cfg = {}
            for b, val in read_bots(old).items():
                target = "REPORT" if b == "good" else "BLOCK"
                cfg[f"{b}_bot_action"] = target if f"bot_{b}" in ans else val or DEFAULT_BOT[b]
            group = ("bot_protection_setting", "default_bot_setting")
            set_choice(det, group, group[0], cfg)
            if first_present(new, group):  # same setting also exists at the top level
                set_choice(new, group, group[0], dict(cfg))

    if "ai" in ans or "ai_action" in ans:
        action = ("mitigate_high_medium_risk_action" if "ai_action" in ans
                  else "mitigate_high_risk_action")
        set_choice(new, ("enable_ai_enhancements", "disable_ai_enhancements"),
                   "enable_ai_enhancements", {action: {}})
    if "mode" in ans:
        set_choice(new, ("blocking", "monitoring"), "blocking", {})
    return new


def normalize(value):
    """Drop nulls and the view-only list so two specs can be compared."""
    if isinstance(value, dict):
        return {k: normalize(v) for k, v in value.items()
                if v is not None and k != "violations_view"}
    if isinstance(value, list):
        items = [normalize(v) for v in value]
        return sorted(items) if all(isinstance(x, str) for x in items) else items
    return value


def canonical(spec):
    """Spec for comparing: violations are reduced to their real state.

    XC may store the same violations as default_violation_settings or as a list.
    """
    out = normalize(spec)
    det = out.get("detection_settings")
    if isinstance(det, dict):
        for k in ("violation_settings", "default_violation_settings"):
            det.pop(k, None)
        if not det.get("configured_violations"):
            det.pop("configured_violations", None)
        off = violations_off(spec)
        det["violations_disabled"] = "NOT SET" if off is None else sorted(off)
    return out


def comparable(form):
    meta = {k: v for k, v in normalize(form.get("metadata") or {}).items()
            if v not in ("", False, {})}
    return {"metadata": meta, "spec": canonical(form["spec"])}


def show_diff(old, new):
    a = json.dumps(canonical(old), indent=2, sort_keys=True).splitlines()
    b = json.dumps(canonical(new), indent=2, sort_keys=True).splitlines()
    for line in list(difflib.unified_diff(a, b, tr("current",
                                                   "sekarang"), tr("after",
                                                              "sesudah"), lineterm="", n=2)):
        print("    " + line)


def show_changes(old, new, detail=True):
    before, after = analyze(old), analyze(new)
    for k, (label, *_) in ITEMS.items():
        if before[k][0] != after[k][0]:
            print(f"    {label:<27} {before[k][0]}  ->  {after[k][0]}")
    if detail:
        print("\n  Detail JSON:")
        show_diff(old, new)


# --------------------------------------------------------------------------- #
# Files
# --------------------------------------------------------------------------- #
def write_private(path, text):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    part = path + ".part"
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(part, path)


def save_backup(path, base, ns, name, form, raw, refs=None):
    if os.path.exists(path):
        raise OSError(tr(f"file already exists: {path}", f"file sudah ada: {path}"))
    write_private(path, json.dumps({
        "kind": BACKUP_KIND, "tenant_url": base, "namespace": ns, "name": name,
        "saved_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "referring_objects": refs, "replace_form": form, "raw_response": raw,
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


def unused_path(directory, stem):
    path, n = os.path.join(directory, stem + ".json"), 2
    while os.path.exists(path):
        path, n = os.path.join(directory, f"{stem}-{n}.json"), n + 1
    return path


SUMMARY_FIELDS = ("namespace", "policy", "status", "gaps_before", "applied", "declined",
                  "gaps_after", "used_by", "backup_file", "note")


def to_csv(fields, rows):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for row in rows:  # a leading = + - @ would run as a formula in a spreadsheet
        w.writerow({k: "'" + v if isinstance(v, str) and v[:1] in "=+-@" and v[1:] else v
                    for k, v in row.items()})
    return "\ufeff" + buf.getvalue()


def save_summary(run_dir, rows):
    write_private(os.path.join(run_dir, "_summary.csv"), to_csv(SUMMARY_FIELDS, rows))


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


# --------------------------------------------------------------------------- #
# Questions
# --------------------------------------------------------------------------- #
HELP = ("""
  How to answer:
    y = yes
    n = no, go to the next question or policy
    q = quit. Policies already updated stay updated,
        the rest are not changed.""", """
  Cara menjawab:
    y = ya
    n = tidak, lanjut ke pertanyaan atau policy berikutnya
    q = keluar. Policy yang sudah di-update tetap ter-update,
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
    sent = tr("Nothing is sent until you confirm it for each policy.",
              "Belum ada yang dikirim sampai Anda konfirmasi di tiap policy.")
    print(tr(f"\nStart hardening? Policies to review: {count}, one at a time.\n{sent}"
             "\n    y = start with the first policy"
             "\n    n = stop here, nothing is changed",
             f"\nMulai hardening? Ada {count} policy, diproses satu per satu.\n{sent}"
             "\n    y = mulai dari policy pertama"
             "\n    n = berhenti di sini, tidak ada yang diubah"))
    if ask(tr("Choose [y/n]: ", "Pilih [y/n]: "), ("y", "n")) == "n":
        raise Quit
    print(tr(*HELP))


def ask_attack_types(disabled):
    """Return the attack types to enable."""
    print(f"\n  Attack types: {len(disabled)} disabled")
    for x in disabled:
        print(f"    - {x}")
    print(tr("\n  Which ones do you want to enable?", "\n  Mau enable yang mana?"))
    print(tr("    s = select all (recommended)", "    s = semua (rekomendasi)"))
    print(tr("    p = pick one by one", "    p = pilih satu per satu"))
    print(tr("    n = change nothing, go to the next item",
             "    n = tidak ada yang diubah, lanjut ke item berikutnya"))
    print(tr("    q = quit, this policy is not changed",
             "    q = keluar, policy ini tidak diubah"))
    ans = ask(tr("  Choose [s/p/n/q]: ", "  Pilih [s/p/n/q]: "), ("s", "p", "n"))
    if ans == "p":
        return [x for x in disabled if yes(f"    Enable {x}?")]
    return list(disabled) if ans == "s" else []


def ask_violations(spec):
    """Return the violations to enable: minimum, all, or chosen one by one."""
    off = violations_off(spec)
    off = list(DEFAULT_OFF) if off is None else off
    optional = [x for x in off if is_optional(spec, x)]
    minimum = [x for x in off if x not in optional]
    width = max(len(violation_title(spec, x)) for x in off)
    print(f"\n  Violations: {len(off)} disabled")
    for x in minimum + optional:
        tag = tr("[optional]", "[opsional]") if x in optional else "[minimum]"
        print(f"    - {violation_title(spec, x):<{width}}  {tag}")
    choices = ["r", "p", "n"]
    if optional:
        choices.insert(1, "s")
        print(tr("\n  [optional] = off by default in XC. May block legitimate traffic.",
                 "\n  [opsional] = mati secara default di XC. Bisa memblokir trafik sah."))
    print(tr("\n  Which ones do you want to enable?", "\n  Mau enable yang mana?"))
    print(tr("    r = recommended minimum, only those marked [minimum]",
             "    r = minimum (rekomendasi), hanya yang bertanda [minimum]"))
    if optional:
        print(tr("    s = select all, including [optional]",
                 "    s = semua, termasuk yang [opsional]"))
    print(tr("    p = pick one by one", "    p = pilih satu per satu"))
    print(tr("    n = change nothing, go to the next item",
             "    n = tidak ada yang diubah, lanjut ke item berikutnya"))
    print(tr("    q = quit, this policy is not changed",
             "    q = keluar, policy ini tidak diubah"))
    ans = ask(tr(f"  Choose [{'/'.join(choices)}/q]: ",
                 f"  Pilih [{'/'.join(choices)}/q]: "), choices)
    if ans == "p":
        return [x for x in minimum + optional if yes(f"    Enable {violation_title(spec, x)}?")]
    return {"r": minimum, "s": minimum + optional, "n": []}[ans]


def ask_scope(state, gaps):
    """Ask how to answer the gaps: a = all, m = all except mode, p = one by one."""
    choices = ["a", "p"]
    print(tr("\n  Apply all recommendations above?", "\n  Terapkan semua rekomendasi di atas?"))
    print(tr("    a = all at once", "    a = semua sekaligus"))
    if "violations" in gaps:
        print(tr("        (Violations are asked first: minimum or all)",
                 "        (Violations ditanya dulu: minimum atau semua)"))
    if "mode" in gaps:
        choices.insert(1, "m")
        print(tr(f"    m = all except Enforcement mode (stays {state['mode'][0]})",
                 f"    m = semua, kecuali Enforcement mode (tetap {state['mode'][0]})"))
    print(tr("    p = pick one by one", "    p = pilih satu per satu"))
    print(tr("    q = quit, this policy is not changed",
             "    q = keluar, policy ini tidak diubah"))
    while True:
        pick = ask(tr(f"  Choose [{'/'.join(choices)}/q]: ",
                      f"  Pilih [{'/'.join(choices)}/q]: "), choices)
        if pick != "m":
            return pick
        mode = state["mode"][0]
        print(tr(f"\n  Are you sure? Enforcement mode stays {mode}, and attacks are blocked only in"
                 "\n  BLOCKING. We strongly recommend switching to BLOCKING as soon as possible."
                 f"\n    y = yes, keep {mode} for now\n    n = no, choose again",
                 f"\n  Apa Anda yakin? Enforcement mode tetap {mode}, padahal serangan hanya diblokir di"
                 "\n  mode BLOCKING. Sebaiknya segera ubah ke BLOCKING."
                 f"\n    y = ya, tetap {mode} dulu\n    n = tidak, pilih lagi"))
        if ask(tr("  Choose [y/n/q]: ", "  Pilih [y/n/q]: "), ("y", "n")) == "y":
            return pick


def ask_items(spec):
    """Ask about the gaps. Return (answers, declined item keys)."""
    state, ans, declined = analyze(spec), {}, []
    gaps = [k for k in ITEMS if not state[k][1]]
    # With a single gap, its own question is enough.
    scope = ask_scope(state, gaps) if len(gaps) > 1 else "p"
    for key in gaps:
        label, *target = ITEMS[key]
        target = tr(*target)
        current = state[key][0]
        if key == "violations":  # always asked: minimum or all
            picked = ask_violations(spec)
            if picked:
                ans[key] = picked
            off = violations_off(spec)
            off = DEFAULT_OFF if off is None else off
            if any(not is_optional(spec, x) and x not in picked for x in off):
                declined.append(key)
            continue
        off = read_disabled(spec, key) if key == "attack_types" else None
        if scope != "p":
            if key == "mode" and scope == "m":
                declined.append(key)
            else:
                ans[key] = (off or []) if key == "attack_types" else True
            continue
        if off:
            picked = ask_attack_types(off)
            if picked:
                ans[key] = picked
            if len(picked) < len(off):
                declined.append(key)
            continue
        if key == "ai_action" and not state["ai"][1] and "ai" not in ans:
            declined.append(key)
            continue
        if key == "ai_action" and "ai" in ans:
            current = tr("High only if you answer n", "High only jika dijawab n")
        print(tr(f"\n  {label}: now {current}, recommended {target}",
                 f"\n  {label}: sekarang {current}, rekomendasi {target}"))
        if key in WARNINGS:
            print(tr(f"    Warning: {tr(*WARNINGS[key])}", f"    Perhatian: {tr(*WARNINGS[key])}"))
        if yes(tr("  Apply?", "  Terapkan?")):
            ans[key] = [] if key == "attack_types" else True
        else:
            declined.append(key)
    if scope != "p":
        print()
        for key in ans:
            if key in WARNINGS:
                print(tr(f"  Warning ({ITEMS[key][0]}): {tr(*WARNINGS[key])}",
                         f"  Perhatian ({ITEMS[key][0]}): {tr(*WARNINGS[key])}"))
    risky = [x for x in ans.get("violations", []) if x in DEFAULT_OFF]
    if risky and ("mode" in ans or state["mode"][1]):
        print(tr("  Warning (Violations): this policy will be BLOCKING, and these violations "
                 "may block\n    legitimate traffic: ",
                 "  Perhatian (Violations): policy ini akan BLOCKING, dan violation berikut bisa "
                 "memblokir\n    trafik sah: ") + ", ".join(violation_title(spec, x) for x in risky))
    return ans, declined


# --------------------------------------------------------------------------- #
# Updating
# --------------------------------------------------------------------------- #
def put_and_check(client, ns, name, body, check):
    """PUT, then GET. Return (ok, message, current form or None)."""
    problem = None
    try:
        client.put(object_path(ns, name), body)
    except ApiError as e:
        problem = str(e)
    now = None
    for attempt in range(3):
        try:
            now, _ = fetch_policy(client, ns, name)
        except ApiError as e:
            if attempt == 2:
                return False, tr(f"{problem or 'update sent'}; verification failed: {e}",
                                 f"{problem or 'update terkirim'}; verifikasi gagal: {e}"), None
        else:
            if check(now):
                return True, "ok" if not problem else tr(f"saved despite an error: {problem}",
                                                         f"tersimpan walau ada error: {problem}"), now
            if problem:
                break
        time.sleep(1)
    return False, problem or tr("configuration in the tenant does not match the target yet",
                                "konfigurasi di tenant belum sesuai target"), now


def restore(client, ns, name, form):
    want = comparable(form)
    return put_and_check(client, ns, name, form, lambda f: comparable(f) == want)


def labels(keys):
    return "; ".join(ITEMS[k][0] for k in keys)


def process(client, row, entry, run_dir, save):
    ns, name = row["namespace"], row["policy"]
    folder = os.path.join(run_dir, ns)
    while True:
        spec = entry["form"]["spec"]
        ans, declined = ask_items(spec)
        row["declined"] = labels(declined)
        left = entry["left"] = dict.fromkeys(declined, "DECLINED")
        if not ans:
            row["status"] = "NO_CHANGE"
            print(tr("\n  No changes selected.", "\n  Tidak ada perubahan yang dipilih."))
            return
        body = copy.deepcopy(entry["form"])
        body["spec"] = build_spec(spec, ans)
        print(tr(f"\n  Changes for {ns}/{name}:", f"\n  Perubahan untuk {ns}/{name}:"))
        show_changes(spec, body["spec"])

        if not yes(tr(f"\n  Send this update to {ns}/{name}?",
                      f"\n  Kirim update ini ke {ns}/{name}?")):
            row["status"] = "CANCELLED"
            entry["left"] = {**left, **dict.fromkeys(ans, "DECLINED")}
            return
        if ns == "shared":
            print(tr("  Policies in 'shared' can be used by many namespaces.",
                     "  Policy di 'shared' bisa dipakai oleh banyak namespace."))
            if input(tr(f"  Type the policy name ({name}) to confirm: ",
                        f"  Ketik nama policy ({name}) untuk konfirmasi: ")).strip() != name:
                row["status"] = "CANCELLED"
                entry["left"] = {**left, **dict.fromkeys(ans, "DECLINED")}
                print(tr("  Name does not match, cancelled.", "  Nama tidak cocok, dibatalkan."))
                return

        entry["left"] = {**left, **dict.fromkeys(ans, "FAILED")}  # until the update succeeds
        try:
            fresh, raw = fetch_policy(client, ns, name)
        except ApiError as e:
            row["status"], row["note"] = "FAILED", tr(f"GET before update failed: {e}",
                                                      f"GET sebelum update gagal: {e}")
            print(tr(f"  FAILED, nothing was changed: {e}",
                     f"  GAGAL, belum ada yang diubah: {e}"))
            return
        if comparable(fresh) == comparable(entry["form"]):
            break
        print(tr("\n  This policy CHANGED in the tenant since the backup. Update cancelled. Differences:",
                 "\n  Policy ini BERUBAH di tenant sejak backup. Update dibatalkan. Perbedaannya:"))
        show_diff(entry["form"]["spec"], fresh["spec"])
        if not yes(tr("  Back up the latest version and ask again?",
                      "  Backup versi terbaru dan ulangi pertanyaannya?")):
            row["status"] = "CHANGED_BY_OTHERS"
            row["note"] = tr("it changed in the tenant since the backup",
                             "policy berubah di tenant sejak backup")
            return
        path = unused_path(folder, f"{name}.before")
        save_backup(path, client.base, ns, name, fresh, raw, entry["refs"])
        entry["form"], row["backup_file"] = fresh, path

    def reached(form):
        # For lists, only the chosen entries must be enabled.
        state = analyze(form["spec"])
        for key, picked in ans.items():
            if key in ("attack_types", "violations"):
                off = read_disabled(form["spec"], key)
                if off is None or set(off) & set(picked):
                    return False
            elif not state[key][1]:
                return False
        return True

    row["status"] = "UNKNOWN"  # stays if the script is interrupted during the update
    row["note"] = tr("interrupted during update; check the policy in the console",
                     "terputus saat update; cek policy di console")
    save()
    ok, msg, now = put_and_check(client, ns, name, body, reached)
    if now:
        write_private(unused_path(folder, f"{name}.after"), json.dumps(now, indent=2))
        row["gaps_after"] = labels(gaps_of(now["spec"]))
    if ok:
        row["status"], row["applied"], row["note"] = "UPDATED", labels(ans), ""
        entry["left"] = left
        print(tr(f"\n  SUCCEEDED and verified: {ns}/{name}",
                 f"\n  BERHASIL dan terverifikasi: {ns}/{name}"))
        if comparable(now) != comparable(body):
            row["note"] = tr("some other fields differ from what was sent; see after.json",
                             "ada field lain yang berbeda dari yang dikirim; lihat after.json")
            print(tr("  Note: the tenant stored some fields differently from what was sent:",
                     "  Catatan: tenant menyimpan beberapa field berbeda dari yang dikirim:"))
            show_diff(body["spec"], now["spec"])
        return

    row["status"], row["note"] = "FAILED", msg
    print(tr(f"\n  FAILED: {msg}", f"\n  GAGAL: {msg}"))
    if now and comparable(now) == comparable(entry["form"]):
        print(tr("  The policy is still the same as before the update.",
                 "  Policy masih sama seperti sebelum update."))
    elif yes(tr("  The policy differs from the backup or its state is unknown. Roll back now?",
                "  Kondisi policy berbeda dari backup atau tidak diketahui. Rollback sekarang?")):
        ok, msg, _ = restore(client, ns, name, entry["form"])
        row["status"] = "ROLLED_BACK" if ok else "ROLLBACK_FAILED"
        row["note"] += f" | rollback: {msg}"
        print(tr("  Rollback succeeded.",
                 "  Rollback berhasil.") if ok else tr(f"  ROLLBACK FAILED: {msg}",
                                                    f"  ROLLBACK GAGAL: {msg}"))
    if not yes(tr("  Continue to the next policy?", "  Lanjut ke policy berikutnya?")):
        raise Quit


# --------------------------------------------------------------------------- #
# Posture table
# --------------------------------------------------------------------------- #
# Column title -> item keys, one line per item: (short name, key)
POSTURE = (
    ("Mode", (("", "mode"),)),
    ("Signature", (("High", "sig_high"), ("Medium", "sig_medium"), ("Low", "sig_low"))),
    ("Violations / Attack types", (("Viol", "violations"), ("Attack", "attack_types"))),
    ("Other protection", (("Threat", "threat"), ("Staging", "staging"), ("Tuning", "tuning"))),
    ("Bot", (("Malicious", "bot_malicious"), ("Suspicious", "bot_suspicious"),
             ("Good", "bot_good"))),
    ("AI", (("", "ai"), ("Risk", "ai_action"))),
)
POSTURE_ID = {"Other protection": "Proteksi lain"}
SHORT = {"stage_new_signatures": "NEW", "stage_new_and_updated_signatures": "NEW+UPDATED"}


def print_posture(policies):
    """Print one block per policy. policies: [(namespace, name, spec)]"""
    table = [[["Policy"]] + [[tr(title, POSTURE_ID.get(title))] for title, _ in POSTURE]]
    for ns, name, spec in policies:
        state = analyze(spec)
        gaps = sum(not ok for _, ok in state.values())
        row = [[name, f"ns: {ns}", tr(f"{gaps} gap(s)", f"{gaps} gap") if gaps else "HARDENED"]]
        for _, items in POSTURE:
            cell = []
            for short, key in items:
                value, ok = state[key]
                for old, new in SHORT.items():
                    if value.split(" ")[0] == old:
                        value = value.replace(old, new, 1)
                cell.append((f"{short}: " if short else "") + value + ("" if ok else " *"))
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
    print(tr("  * = does not meet the recommendation", "  * = belum sesuai rekomendasi"))


# --------------------------------------------------------------------------- #
# Reports
# --------------------------------------------------------------------------- #
STATUS_TEXT = {
    "NOT_HARDENED": ("Not hardened yet", "Belum di-harden"),
    "DECLINED": ("Declined by you", "Ditolak user"),
    "FAILED": ("Update failed", "Update gagal"),
    "REVIEW": ("Please review", "Perlu review")}
REPORT_FIELDS = ("namespace", "policy", "used_by", "setting", "current", "recommended", "status",
                 "reason", "next_step")
NOT_BLOCKED = ("matching requests are not blocked", "request yang cocok tidak diblokir")
BOT_NOT_BLOCKED = ("these bots are not blocked", "bot ini tidak diblokir")
REASONS = {
    "sig_high": NOT_BLOCKED, "sig_medium": NOT_BLOCKED, "sig_low": NOT_BLOCKED,
    "threat": ("threat campaign detection is off", "deteksi threat campaign mati"),
    "staging": ("signatures in staging are only monitored, not blocked",
                "signature yang masih staging hanya dipantau, tidak memblokir"),
    "tuning": ("false positives are not suppressed automatically",
               "false positive tidak dikurangi secara otomatis"),
    "bot_malicious": BOT_NOT_BLOCKED, "bot_suspicious": BOT_NOT_BLOCKED,
    "bot_good": ("good bots are not reported", "bot good tidak dilaporkan"),
    "ai": ("AI risk analysis does not affect what is blocked",
           "analisis risiko AI tidak memengaruhi apa yang diblokir"),
    "ai_action": ("medium-risk requests are not mitigated",
                  "request dengan risiko medium tidak ditindak"),
    "mode": ("attacks are only logged, not blocked", "serangan hanya dicatat, tidak diblokir"),
}
ADVICE = {
    "sig_low": ("Watch for false positives afterwards.", "Setelah itu, pantau false positive."),
    "bot_suspicious": ("If a legitimate bot is blocked, allow it with a WAF exclusion rule.",
                       "Kalau ada bot sah yang terblokir, izinkan lewat WAF exclusion rule."),
    "mode": ("Check the security events first: traffic that is only logged now will be blocked.",
             "Cek security event dulu: trafik yang sekarang hanya dicatat akan diblokir."),
}


def reason(spec, key, value):
    if key in ("violations", "attack_types"):
        off = read_disabled(spec, key)
        if off:
            names = [violation_title(spec, x) for x in off if not is_optional(spec, x)] \
                if key == "violations" else off
            return tr("disabled: ", "yang mati: ") + ", ".join(names)
    if key == "ai_action" and value == "-":
        return tr("needs Enhance with AI", "perlu Enhance with AI")
    if value == "NOT SET" or key not in REASONS:
        return tr("not set in the policy", "belum diatur di policy")
    return tr(*REASONS[key])


def remaining(entry):
    """What is still open after this run. Return (gaps, notes)."""
    spec, gaps, notes = entry["form"]["spec"], [], []
    for key, (value, ok) in analyze(spec).items():
        if ok:
            continue
        label, *target = ITEMS[key]
        todo = tr("Run this script in apply mode.", "Jalankan script ini di mode apply.")
        if key in ADVICE:
            todo += " " + tr(*ADVICE[key])
        gaps.append({"setting": label, "current": value, "recommended": tr(*target),
                     "status": entry.get("left", {}).get(key, "NOT_HARDENED"),
                     "reason": reason(spec, key, value), "next_step": todo})
    off = violations_off(spec)
    optional = [x for x in (DEFAULT_OFF if off is None else off) if is_optional(spec, x)]
    if optional:
        notes.append({
            "setting": tr("Optional violations", "Violations opsional"),
            "current": f"{len(optional)} disabled", "recommended": "", "status": "REVIEW",
            "reason": tr("off by default in XC, may block legitimate traffic: ",
                         "mati secara default di XC, bisa memblokir trafik sah: ")
            + ", ".join(violation_title(spec, x) for x in optional),
            "next_step": tr("Enable them only if your application does not need this traffic.",
                            "Aktifkan hanya kalau aplikasi Anda tidak memerlukan trafik seperti ini.")})
    return gaps, notes


def write_reports(client, run, mode, entries, rows):
    folder = new_dir(REPORT_ROOT, run)
    out, text = [], [
        tr("F5 XC APP FIREWALL - REMAINING RECOMMENDATIONS",
           "F5 XC APP FIREWALL - SISA REKOMENDASI"),
        f"Tenant : {client.base}", f"Mode   : {mode}",
        tr("Date   : ", "Waktu  : ") + datetime.datetime.now().astimezone().isoformat(
            sep=" ", timespec="seconds")]
    for r in rows:
        ns, name = r["namespace"], r["policy"]
        text += ["", "=" * 78, f"{ns}/{name or '*'}"]
        entry = entries.get((ns, name))
        if not entry:
            text.append(tr("  Could not be checked: ", "  Tidak bisa dicek: ") + r["note"])
            out.append({"namespace": ns, "policy": name, "status": "NOT_CHECKED",
                        "reason": r["note"]})
            continue
        text.append(tr("  Used by: ", "  Dipakai oleh: ")
                    + (r["used_by"] or tr("(none)", "(tidak ada)")))
        if "FAILED" in entry.get("left", {}).values() and r.get("note"):
            text.append(tr("  ! The update did not succeed: ", "  ! Update tidak berhasil: ")
                        + r["note"])
        if entry.get("stale"):
            text.append("  ! " + entry["stale"])
        gaps, notes = remaining(entry)
        if not gaps:
            text.append(tr("  All settings hardened by this script are in place.",
                           "  Semua setting yang di-harden script ini sudah sesuai."))
        for title, group in ((tr("To be hardened", "Belum sesuai"), gaps),
                             (tr("Notes and advice", "Catatan dan saran"), notes)):
            if group:
                text += ["", f"  {title} ({len(group)}):"]
            for f in group:
                want = f"  ->  {f['recommended']}" if f["recommended"] else ""
                text += [f"  - {f['setting']}: {f['current']}{want}",
                         f"      Status : {tr(*STATUS_TEXT[f['status']])}",
                         tr("      Reason : ", "      Alasan : ") + f["reason"],
                         tr("      Next   : ", "      Langkah: ") + f["next_step"]]
        out += [{"namespace": ns, "policy": name, "used_by": r["used_by"], **f}
                for f in gaps + notes]
    write_private(os.path.join(folder, "recommendations.txt"), "\n".join(text) + "\n")
    write_private(os.path.join(folder, "recommendations.csv"), to_csv(REPORT_FIELDS, out))
    print(tr(f"\nReport (TXT and CSV): {folder}", f"\nLaporan (TXT dan CSV): {folder}"))


# --------------------------------------------------------------------------- #
# Hardening run
# --------------------------------------------------------------------------- #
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


def collect(client, namespaces, run_dir=None):
    """Read every policy, and back it up if run_dir is given. Return (rows, entries, errors)."""
    rows, entries, errors = [], {}, 0
    for ns in namespaces:
        try:
            items = client.get(collection(ns)).get("items") or []
        except ApiError as e:
            errors += 1
            rows.append({"namespace": ns, "policy": "", "status": "LIST_FAILED", "note": str(e)})
            print(f"  [!] {ns}: {e}")
            continue
        for item in sorted(items, key=lambda i: i.get("name") or ""):
            name = item.get("name") or ""
            if item.get("namespace") not in (None, "", ns):
                continue  # owned by another namespace; handled when that one is selected
            row = {"namespace": ns, "policy": name, "status": "NOT_PROCESSED"}
            rows.append(row)
            try:
                if not NAME_RE.match(name):
                    raise ValueError(tr("invalid policy name", "nama policy tidak valid"))
                form, raw = fetch_policy(client, ns, name)
                refs = fetch_referrers(client, ns, name)
                if run_dir:
                    row["backup_file"] = os.path.join(run_dir, ns, f"{name}.before.json")
                    save_backup(row["backup_file"], client.base, ns, name, form, raw, refs)
            except (ApiError, OSError, ValueError) as e:
                errors += 1
                row["status"], row["note"] = "BACKUP_FAILED" if run_dir else "READ_FAILED", str(e)
                print(tr(f"  [!] {ns}/{name}: backup failed, skipped: {e}",
                         f"  [!] {ns}/{name}: backup gagal, dilewati: {e}")
                      if run_dir else tr(f"  [!] {ns}/{name}: cannot be read: {e}",
                                       f"  [!] {ns}/{name}: tidak bisa dibaca: {e}"))
                continue
            gaps = gaps_of(form["spec"])
            entries[(ns, name)] = {"form": form, "refs": refs}
            row.update(gaps_before=labels(gaps),
                       used_by=tr("unknown",
                                  "tidak diketahui") if refs is None else "; ".join(refs))
            if not gaps:
                row["status"] = "ALREADY_HARDENED"
    return rows, entries, errors


def backup_only(client, ns_text):
    namespaces = resolve_namespaces(client, ns_text)
    run_dir = os.path.join(BACKUP_ROOT, run_name(client, "_backup"))
    print(tr("\nBacking up policies...", "\nMem-backup policy..."))
    rows, entries, errors = collect(client, namespaces, run_dir)
    for r in rows:
        if (r["namespace"], r["policy"]) in entries:
            r["status"] = "BACKUP"
            print(f"  {r['namespace']}/{r['policy']}")
    if entries:
        save_summary(run_dir, rows)
        print(f"\nBackup: {run_dir}")
    print(tr(f"Backed up: {len(entries)}. Failed: {errors}. Nothing was changed in the tenant.",
             f"Berhasil di-backup: {len(entries)}. Gagal: {errors}. Tidak ada yang diubah di tenant."))
    return 1 if errors else 0


def harden(client, ns_text, mode):
    namespaces = resolve_namespaces(client, ns_text)
    run, apply = run_name(client), mode == "apply"
    run_dir = new_dir(BACKUP_ROOT, run) if apply else None
    if apply:
        print(tr(f"\n[1/3] Fetch and back up all policies to:\n      {run_dir}",
                 f"\n[1/3] Tarik dan backup semua policy ke:\n      {run_dir}"))
    else:
        print(tr("\nReading policies...", "\nMembaca policy..."))

    rows, entries, errors = collect(client, namespaces, run_dir)
    if apply:
        save_summary(run_dir, rows)

    todo = [r for r in rows if r["status"] == "NOT_PROCESSED"]
    done = sum(r["status"] == "ALREADY_HARDENED" for r in rows)
    if apply:
        print(tr(f"\n[2/3] {len(entries)} policies backed up, {done} already hardened, "
                 f"{len(todo)} not hardened yet.",
                 f"\n[2/3] {len(entries)} policy di-backup, {done} sudah hardened, "
                 f"{len(todo)} belum hardened."))
    elif not entries:
        print(tr("No policy to check.", "Tidak ada policy yang bisa dicek."))
    if entries:
        print(tr("\nCurrent posture:", "\nPosture saat ini:"))
        print_posture([(ns, name, e["form"]["spec"]) for (ns, name), e in entries.items()])

    if not apply:
        if rows:
            write_reports(client, run, mode, entries, rows)
        print(tr("Dry-run: nothing was changed.", "Dry-run: tidak ada yang diubah."))
        return 1 if errors else 0

    try:
        if todo:
            ask_start(len(todo))
            print(f"\n[3/3] Hardening (mode: {mode})")
        for n, row in enumerate(todo, 1):
            entry = entries[(row["namespace"], row["policy"])]
            state = analyze(entry["form"]["spec"])
            print("\n" + "=" * 78)
            print(f"[{n}/{len(todo)}] {row['namespace']}/{row['policy']}")
            print(tr(f"  Used by: {row['used_by'] or '(none)'}",
                     f"  Dipakai oleh: {row['used_by'] or '(tidak ada)'}"))
            for key, (label, *target) in ITEMS.items():
                if not state[key][1]:
                    print(f"  [ ] {label:<27} {state[key][0]}  (target: {tr(*target)})")
            if yes(tr("\n  Harden this policy?", "\n  Harden policy ini?")):
                process(client, row, entry, run_dir,
                        lambda: save_summary(run_dir, rows))
            else:
                row["status"] = "SKIPPED"
                entry["left"] = dict.fromkeys(gaps_of(entry["form"]["spec"]), "DECLINED")
            save_summary(run_dir, rows)
    except (Quit, KeyboardInterrupt, EOFError):
        print(tr("\n\nStopped. Policies not processed yet are unchanged.",
                 "\n\nDihentikan. Policy yang belum diproses tidak diubah."))
    finally:
        save_summary(run_dir, rows)

    print("\n" + "=" * 78 + tr("\nSUMMARY", "\nRINGKASAN"))
    for r in rows:
        note = f"  ({r['note']})" if r.get("note") else ""
        print(f"  {r['status']:<18} {r['namespace']}/{r['policy']}{note}")
    for r in rows:  # the report must show the tenant as it is now
        if r["status"] in ("UPDATED", "FAILED", "UNKNOWN", "ROLLED_BACK", "ROLLBACK_FAILED",
                           "CHANGED_BY_OTHERS"):
            entry = entries[(r["namespace"], r["policy"])]
            try:
                entry["form"], _ = fetch_policy(client, r["namespace"], r["policy"])
            except ApiError as e:
                entry["stale"] = tr(f"State after the update could not be read: {e}",
                                    f"Kondisi setelah update tidak bisa dibaca: {e}")
    if rows:
        write_reports(client, run, mode, entries, rows)
    print(tr(f"Backups and _summary.csv: {run_dir}", f"Backup dan _summary.csv: {run_dir}"))
    bad = ("FAILED", "ROLLED_BACK", "ROLLBACK_FAILED", "UNKNOWN")
    return 1 if errors or any(r["status"] in bad for r in rows) else 0


# --------------------------------------------------------------------------- #
# Rollback
# --------------------------------------------------------------------------- #
# Run statuses where the policy in the tenant may differ from its backup.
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
    print(tr("\n  1. One run    : restore every policy updated or backed up in one run"
             "\n  2. Per policy : restore one policy from one backup file",
             "\n  1. Satu run   : kembalikan semua policy yang di-update atau di-backup dalam satu run"
             "\n  2. Per policy : kembalikan satu policy dari satu file backup"))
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
        print(f"\n  {n}. {when(taken)}  -  {len(rows)} policy")
        print(f"       {os.path.basename(path)}")
        if rows[0]["status"] == "BACKUP":  # can be the whole tenant, so only the namespaces
            print("       [BACKUP] namespace: " + ", ".join(dict.fromkeys(r["namespace"] for r in rows)))
            continue
        for r in rows:
            print(f"       {r['namespace']}/{r['policy']}  [{r['status']}]")
    pick = ask(tr("Choose a run number (q to quit): ",
                  "Pilih nomor run (q untuk keluar): "), [str(n) for n in range(1, len(runs) + 1)])
    return runs[int(pick) - 1][1]


def load_run(run_dir):
    """Load the backup of every policy touched in a run. Any bad file stops the rollback."""
    plan = []
    for row in touched_rows(run_dir):
        ns, name = row["namespace"], row["policy"]
        if not (NAME_RE.match(ns) and NAME_RE.match(name)):
            raise ValueError(tr("invalid policy name in _summary.csv",
                                "nama policy di _summary.csv tidak valid"))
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
        raise ValueError(tr("this run has no policy to restore",
                            "tidak ada policy yang bisa dikembalikan dari run ini"))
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
            item["now"], _ = fetch_policy(client, ns, name)
        except ApiError as e:
            item["status"], item["note"] = "READ_FAILED", str(e)
            print(tr(f"    [!] cannot be read, skipped: {e}",
                     f"    [!] tidak bisa dibaca, dilewati: {e}"))
            continue
        if comparable(item["now"]) == comparable(form):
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
            print(f"\nRollback {len(todo)} policy?")
            print(tr("    a = all at once", "    a = semua sekaligus"))
            print(tr("    p = ask per policy", "    p = tanya per policy"))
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
                if not yes(tr("  Restore this policy?", "  Kembalikan policy ini?")):
                    item["status"] = "SKIPPED"
                    continue
            try:
                fresh, raw = fetch_policy(client, ns, name)
                if comparable(fresh) != comparable(item["now"]):
                    item["status"] = "CHANGED_BY_OTHERS"
                    print(tr("  The policy just changed in the tenant, skipped. Run the rollback again.",
                             "  Policy baru saja berubah di tenant, dilewati. Jalankan rollback lagi."))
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
            if not ok and n < len(todo) and not yes(tr("  Continue to the next policy?",
                                                       "  Lanjut ke policy berikutnya?")):
                raise Quit
    except (Quit, KeyboardInterrupt, EOFError):
        print(tr("\nStopped. Policies not processed yet are unchanged.",
                 "\nDihentikan. Policy yang belum diproses tidak diubah."))

    print("\n" + "=" * 78 + tr("\nROLLBACK SUMMARY", "\nRINGKASAN ROLLBACK"))
    lines = [["namespace", "policy", "status", "pre_rollback_file", "note"]]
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
    now, raw = fetch_policy(client, ns, name)
    print(tr(f"\nRollback {ns}/{name} to the backup of {when(backup_time(path))}",
             f"\nRollback {ns}/{name} ke backup {when(backup_time(path))}"))
    if comparable(now) == comparable(form):
        print(tr("The tenant configuration already matches the backup. Nothing was changed.",
                 "Konfigurasi di tenant sudah sama dengan backup. Tidak ada yang diubah."))
        return 0
    show_changes(now["spec"], form["spec"])
    if comparable(now)["metadata"] != comparable(form)["metadata"]:
        print(tr("  Metadata (labels/description/annotations) will also be restored.",
                 "  Metadata (label/description/annotation) juga akan dikembalikan."))
    print(tr("\n    y = restore this policy from the backup\n    n = cancel, nothing is changed",
             "\n    y = kembalikan policy ini ke isi backup\n    n = batal, tidak ada yang diubah"))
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
                   help=tr("run folder (all policies) or *.before.json file (one policy)",
                           "folder run (semua policy) atau file *.before.json (satu policy)"))
    args = p.parse_args()

    print("=== F5 XC App Firewall Hardening ===")
    mode = "rollback" if args.rollback else args.mode
    if not mode:
        print(tr("\n  1. Dry-run  : check and report, no change"
                 "\n  2. Apply    : back up, then harden policy by policy"
                 "\n  3. Rollback : restore a whole run, or a single policy"
                 "\n  4. Backup   : back up every policy, no change",
                 "\n  1. Dry-run  : cek dan buat laporan, tanpa perubahan"
                 "\n  2. Apply    : backup, lalu harden per policy"
                 "\n  3. Rollback : kembalikan satu run sekaligus, atau per policy"
                 "\n  4. Backup   : backup semua policy, tanpa perubahan"))
        mode = {"1": "dry-run", "2": "apply", "3": "rollback", "4": "backup"}[
            ask(tr("Choose a mode [1]: ", "Pilih mode [1]: "), ("1", "2", "3", "4"), "1")]

    data = path = plan = None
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
    ns_text = None
    if mode != "rollback":
        ns_text = args.namespace or input(tr("Namespace (separate with commas, or 'all'): ",
                                             "Namespace (pisahkan dengan koma, atau 'all'): "))
    secret = (os.environ.get("XC_API_TOKEN") or getpass.getpass("API token: ")).strip()
    if not secret:
        raise ValueError(tr("API token is required", "API token wajib diisi"))
    client = Client(base, secret)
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
