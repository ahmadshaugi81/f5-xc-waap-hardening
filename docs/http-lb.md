# HTTP Load Balancer Hardening

[Main page](../README.md) | English | [Bahasa Indonesia](http-lb.id.md)

How to use `xc_http_lb_harden.py`, which checks your HTTP load balancers and helps you fix them one load balancer at a time. The recommendations are based on my field experience, not official F5 best practices.

## What it hardens

| Setting | Changed when | Becomes |
|---|---|---|
| HSTS* | Off | On |
| Path normalization* | Off | On |
| Server header* | Default, append or pass-through | `http/s` |
| Add location header | On | Off |
| IP reputation | Off, or categories missing | All categories except `SPAM_SOURCES`, which often blocks real users |
| L7 DDoS RPS threshold | Default (10,000) | 3x the 7-day peak, at least 500. With no traffic: 1,000 |
| Slow DDoS mitigation* | Default | Headers 10 seconds, whole request 60 seconds (300 with large uploads) |
| User identification | IP, JA3, JA4, IP+JA3, or IP+JA4 without a fallback | IP+JA4, with IP as fallback |
| Malicious user detection | Off | On |
| Malicious user mitigation | No challenge set | Web: XC default. Others: block at High threat level only |
| Rate limit | Off | 30 requests per second per user, burst 5x, answers with HTTP 429 |

\* HTTPS load balancers only.

**RPS threshold and rate limit are different.** The RPS threshold counts all users of a load balancer together. The rate limit counts each user: up to 150 requests at once, then 30 per second.

**The 7-day peak comes from XC metrics and behaves like an average over a few minutes.** Shorter bursts can be higher, and scanner traffic is counted too. If you expect bursts, such as a flash sale, type your own number.

**All settings apply to every domain of a load balancer.** The script lists the domains before asking anything. If they serve very different applications, consider separate load balancers.

**Values you already customized are not changed.** They are listed in the report as notes.

**User identification is not changed if a rule depends on it.** Trusted client, client blocking and service policy rules can match user identifier values, and those values change with the policy. The report names the rules to fix first. Until then, rate limit and malicious user settings are not turned on if one identifier covers many people, for example JA4 or country.

### Checked, but never changed

- TLS level below High, with advice based on the clients seen in the last 7 days
- WAF on the load balancer and on each route, and whether it is blocking
- Service policy, Bot Defense, Client-Side Defense, API discovery and API definition
- Exceptions: trusted clients, WAF exclusions, trusted client IP headers, and service policy rules that skip protections
- A reminder to check login and OTP pages by hand. Malicious user detection counts a failed login only if the application answers HTTP 401, so those paths need their own rate limit.

## Requirements

- macOS or Linux with Python 3.9 or later (check with `python3 --version`). No extra packages.
- An XC API token. Read-only access is enough for dry-run and backup. Apply and rollback need permission to edit HTTP load balancers. Apply also needs permission to create user identification and malicious user mitigation policies.

## Download

It is a single file and you do not need Git:

1. Open [`xc_http_lb_harden.py`](../xc_http_lb_harden.py).
2. Click **Download raw file** (the download icon at the top right of the code).
3. Move the file to a folder, for example `xc-hardening`. Backups and reports are saved there, in `backup-http-lb/` and `report-http-lb/`.

## Usage

Open a terminal in that folder and run:

```bash
python3 xc_http_lb_harden.py
```

| Mode | What it does |
|---|---|
| 1. Dry-run (default) | Checks every load balancer and writes a report. Changes nothing. |
| 2. Apply | Backs up, then hardens each load balancer after you confirm. |
| 3. Rollback | Restores all load balancers from one run, or a single one. |
| 4. Backup | Only backs up every load balancer. Changes nothing. |

### Command-line options

All options are optional.

| Option | Value | If you leave it out |
|---|---|---|
| `--mode` | `dry-run`, `apply`, `rollback` or `backup` | You are asked |
| `--tenant` | Name, hostname or URL | You are asked |
| `-n`, `--namespace` | One, several separated by commas, or `all` | You are asked |
| `--rollback` | Path to a run folder or a `*.before.json` file. You do not need `--mode` with it. | You are asked in rollback mode |
| `--lang` | `en` or `id` | English |
| `-h`, `--help` | Show the built-in help | |

Write values with a space or `=`, for example `--mode apply` or `--mode=apply`.

**API token:** you are always asked for it. It is hidden while you type and is never saved.

```bash
python3 xc_http_lb_harden.py --mode dry-run --tenant mytenant -n app1,app2
python3 xc_http_lb_harden.py --mode apply --tenant mytenant -n all
python3 xc_http_lb_harden.py --mode backup --tenant mytenant -n all
```

### Posture table

```
+---------------+--------------------+---------------------------+------------------------+-----------------------------------------+
| Load balancer | HTTPS              | WAF / IP                  | DDoS                   | User                                    |
+===============+====================+===========================+========================+=========================================+
| api           | HSTS: ON           | WAF: waf-block (BLOCKING) | RPS: 1000              | UID: IP+JA4 > IP (auto-create-uid-ha... |
| ns: app1      | Path norm: ON      | IPI: 11 categories        | Slow: 10s / 60s        | MUD: ON                                 |
| 1 domain      | Server: http/s     | Location: OFF             | Rate: 30/second        | MUM: auto-create-mum-hardening          |
| HARDENED      | TLS: HIGH          |                           |                        |                                         |
| 6 note(s)     |                    |                           |                        |                                         |
+---------------+--------------------+---------------------------+------------------------+-----------------------------------------+
| web-portal    | HSTS: OFF *        | WAF: waf-block (BLOCKING) | RPS: default (10000) * | UID: IP *                               |
| ns: app1      | Path norm: OFF *   | IPI: OFF *                | Slow: default *        | MUD: OFF *                              |
| 1 domain      | Server: volt-adc * | Location: ON *            | Rate: OFF *            | MUM: OFF *                              |
| 11 gap        | TLS: HIGH          |                           |                        |                                         |
| 6 note(s)     |                    |                           |                        |                                         |
+---------------+--------------------+---------------------------+------------------------+-----------------------------------------+
  * = does not meet the recommendation    ! = note, see the report
```

### Questions in apply mode

For each load balancer, choose `a` (all), `p` (pick one by one), `n` (skip) or `q` (quit). You are then asked only what the chosen settings need:

- **Application type:** web, API, mobile, web & API, or not sure. API and mobile clients cannot solve a JavaScript or captcha challenge, so malicious users are only blocked at the High level. Press Enter if you are not sure.
- **Large uploads:** yes, no, or not sure. A request that takes longer than the limit is stopped with HTTP 408.
- **RPS threshold:** press Enter to use the recommended number, or type your own. The screen shows the 7-day peak it is based on.

You see every change before it is sent. If the load balancer was changed by someone else after the backup, the update is cancelled.

### Report

Dry-run and apply write `recommendations.txt` and `recommendations.csv` to `report-http-lb/<tenant>_<time>/`. In apply mode, the backup folder of the same run has the same name. They list what is not hardened yet for each load balancer, why, and what to do next.

### Backup

Backup mode saves every load balancer in the chosen namespaces to `backup-http-lb/<tenant>_<time>_backup/`. If one load balancer cannot be read, the others are still saved. Use it before a manual change, or to keep a copy.

Only the load balancer itself is saved. Objects it refers to, such as origin pools, certificates and service policies, are not included.

### Rollback

```bash
# every load balancer from one run
python3 xc_http_lb_harden.py --rollback backup-http-lb/<run>

# one load balancer
python3 xc_http_lb_harden.py --rollback backup-http-lb/<run>/<namespace>/<lb>.before.json
```

A rollback restores the whole load balancer, so changes made after the backup are lost. The script shows the differences and saves the current state first.

For a run made with backup mode, load balancers that are still the same are skipped, and you are asked about each of the others. Load balancers managed by another object are left out, because they should be changed in that object. A load balancer that was deleted from the tenant cannot be restored, because a rollback only updates load balancers that still exist.

## Before using it in production

1. Start with a dry-run, then try one non-production load balancer.
2. **HSTS cannot be undone right away.** Browsers remember it, even after a rollback. Make sure the domain does not need plain HTTP.
3. IP reputation, rate limit and malicious user mitigation can block real users. Watch the security events after each change.
4. Apply can create two shared objects per namespace: `auto-create-uid-hardening` and `auto-create-mum-hardening`. A rollback does not delete them, because other load balancers may use them.
5. If you manage load balancers with Terraform or a similar tool, update the code there too, or it may undo the changes.
