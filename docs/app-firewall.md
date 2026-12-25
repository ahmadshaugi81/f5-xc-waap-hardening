# App Firewall Hardening

[Main page](../README.md) | English | [Bahasa Indonesia](app-firewall.id.md)

How to use `xc_app_firewall_harden.py`, which checks your App Firewall policies and helps you fix them one policy at a time. The recommendations are the minimum hardening I suggest for a policy, not official F5 best practices.

## How it works

A dry-run checks every policy, shows the posture table and writes a report. Apply mode works like this:

```mermaid
flowchart TD
    A[Enter tenant, namespace and API token] --> B[Back up every policy to JSON]
    B --> C[Show the current posture table]
    C --> D{Continue?}
    D -- no --> Z[Stop, nothing changed]
    D -- yes --> E[Next policy: choose what to harden]
    E --> F[Show before and after]
    F --> G{Send update?}
    G -- no --> H
    G -- yes --> I[Update, then read back to verify]
    I --> H{More policies?}
    H -- yes --> E
    H -- no --> J[Write report]
```

If a policy was changed by someone else after the backup, the update is cancelled. If an update fails and the policy is left in a different state, the script offers a rollback.

## What it checks

| Setting | Recommended |
|---|---|
| High, medium and low accuracy signatures | Block |
| Attack types | All enabled |
| Violations | Minimum, or all (see below) |
| Threat campaigns | Enabled |
| Signature staging | Disabled |
| Automatic signature tuning | Enabled |
| Malicious and suspicious bots | Block |
| Good bots | Report |
| Enhance with AI | Enabled, High & Medium risk |
| Enforcement mode | Blocking |

**Violations:** Six violations are off by default in XC, and enabling them can block legitimate traffic. *Minimum* enables everything that is on by default, plus *Failed to convert character*. The other five are optional.

**Suspicious bots:** Blocking them can sometimes cause false positives, for example with legitimate crawlers or monitoring tools. If that happens, you do not need to loosen the whole policy. Allow the affected bot with a WAF exclusion rule on the load balancer. If the bot is detected as `UNKNOWN`, use a service policy instead that matches the specific User-Agent and bot name `UNKNOWN`, so other unknown bots are still blocked.

## Requirements

- macOS or Linux with Python 3.9 or later (check with `python3 --version`). No extra packages.
- An XC API token. Read-only access is enough for dry-run and backup. Apply and rollback need permission to edit App Firewall policies.

## Download

It is a single file and you do not need Git:

1. Open [`xc_app_firewall_harden.py`](../xc_app_firewall_harden.py).
2. Click **Download raw file** (the download icon at the top right of the code).
3. Move the file to a folder, for example `xc-hardening`. Backups and reports are saved there, in `backup-app-firewall/` and `report-app-firewall/`.

## Usage

Open a terminal in that folder and run:

```bash
python3 xc_app_firewall_harden.py
```

For Indonesian, add `--lang id`.

The script asks for the mode, tenant, namespace and token. The token is hidden while you type and is never saved.

| Mode | What it does |
|---|---|
| 1. Dry-run (default) | Checks every policy and writes a report. Changes nothing. |
| 2. Apply | Backs up, then hardens each policy after you confirm. |
| 3. Rollback | Restores all policies from one run, or a single policy. |
| 4. Backup | Only backs up every policy. Changes nothing. |

Dry-run and apply first show the current posture. `*` marks a setting that does not meet the recommendation:

```
+----------+--------------+---------------+---------------------------+--------------------+----------------------+---------------------+
| Policy   | Mode         | Signature     | Violations / Attack types | Other protection   | Bot                  | AI                  |
+==========+==============+===============+===========================+====================+======================+=====================+
| web-waf  | MONITORING * | High: BLOCK   | Viol: 6 disabled *        | Threat: ENABLED    | Malicious: BLOCK     | NOT SET *           |
| ns: app1 |              | Medium: BLOCK | Attack: all enabled       | Staging: NOT SET * | Suspicious: REPORT * | Risk: - *           |
| 7 gap(s) |              | Low: IGNORE * |                           | Tuning: ENABLED    | Good: REPORT         |                     |
+----------+--------------+---------------+---------------------------+--------------------+----------------------+---------------------+
| api-waf  | BLOCKING     | High: BLOCK   | Viol: all enabled         | Threat: ENABLED    | Malicious: BLOCK     | ENABLED             |
| ns: app1 |              | Medium: BLOCK | Attack: all enabled       | Staging: DISABLED  | Suspicious: BLOCK    | Risk: High & Medium |
| HARDENED |              | Low: BLOCK    |                           | Tuning: ENABLED    | Good: REPORT         |                     |
+----------+--------------+---------------+---------------------------+--------------------+----------------------+---------------------+
  * = does not meet the recommendation
```

In apply mode, you then choose how to harden each policy:

| Key | Meaning |
|---|---|
| `a` | Apply all recommendations |
| `m` | Apply all, but keep the current enforcement mode |
| `p` | Pick one by one |
| `q` | Quit |

### Command-line options

All options are optional. The script asks for anything it needs that you leave out.

| Option | Value | Description |
|---|---|---|
| `--mode` | `dry-run`, `apply`, `rollback` or `backup` | What to do. See the modes above. |
| `--tenant` | Name, hostname or URL | For example `mytenant` |
| `-n`, `--namespace` | One, several separated by commas, or `all` | For example `app1,app2` |
| `--rollback` | Path to a run folder or a `*.before.json` file | What to restore. You do not need `--mode` with it. |
| `--lang` | `en` (default) or `id` | Language |
| `-h`, `--help` | | Show the built-in help |

Write values with a space or `=`, for example `--mode apply` or `--mode=apply`.

```bash
python3 xc_app_firewall_harden.py --mode dry-run --tenant mytenant -n app1,app2
python3 xc_app_firewall_harden.py --mode apply --tenant mytenant -n all
python3 xc_app_firewall_harden.py --mode backup --tenant mytenant -n all
```

Apply still asks you what to harden and to confirm each update.

**API token:** There is no option for the token, so it does not end up in your shell history. To avoid typing it on every run, put it in the `XC_API_TOKEN` variable. This command hides what you paste, and the variable is gone when you close the terminal:

```bash
read -rs XC_API_TOKEN && export XC_API_TOKEN
```

### Report

Dry-run and apply write `recommendations.txt` and `recommendations.csv` to `report-app-firewall/<tenant>_<time>/`. In apply mode, the backup folder of the same run has the same name. They list what is not hardened yet for each policy, why, and what to do next. Settings you declined and updates that failed are marked.

### Backup

Backup mode saves every policy in the chosen namespaces to `backup-app-firewall/<tenant>_<time>_backup/`. If one policy cannot be read, the others are still saved. Use it before a manual change, or to keep a copy.

### Rollback

```bash
# every policy from one run
python3 xc_app_firewall_harden.py --rollback backup-app-firewall/<run>

# one policy
python3 xc_app_firewall_harden.py --rollback backup-app-firewall/<run>/<namespace>/<policy>.before.json
```

A rollback restores the whole policy, so changes made after the backup are lost. The script shows the differences and saves the current state first.

For a run made with backup mode, policies that are still the same are skipped, and you are asked about each of the others. A policy that was deleted from the tenant cannot be restored, because a rollback only updates policies that still exist.

## Before using it in production

1. Start with a dry-run, then try one non-production policy.
2. Policies in the `shared` namespace can affect many applications. The script asks you to type the policy name before updating one.
