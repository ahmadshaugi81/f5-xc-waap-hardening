# F5 XC WAAP Hardening

English | [Bahasa Indonesia](README.id.md)

Two interactive scripts that check the security settings of your F5 Distributed Cloud (XC) web applications, show what is weaker than recommended, and help you fix it step by step.

| Script | What it hardens | Guide |
|---|---|---|
| [`xc_app_firewall_harden.py`](xc_app_firewall_harden.py) | App Firewall policies: signatures, attack types, violations, threat campaigns, bots, AI and enforcement mode | [App Firewall](docs/app-firewall.md) |
| [`xc_http_lb_harden.py`](xc_http_lb_harden.py) | HTTP load balancers: HSTS, path normalization, headers, IP reputation, DDoS, malicious users and rate limit | [HTTP load balancer](docs/http-lb.md) |

> [!NOTE]
> The recommendations here are based on my field experience and are **not official F5 best practices**. Adjust them to fit your applications and requirements.

## Why harden both

An application in XC is protected in two places:

- **The App Firewall policy** decides which attacks are detected, and whether they are blocked or only reported.
- **The HTTP load balancer** decides whether that policy is used at all, and adds protections around it, such as IP reputation, DDoS thresholds and rate limits.

A strong policy does not help if the load balancer does not use it. A well-configured load balancer still lets attacks through if its policy only monitors. That is why this repository covers both.

## How it works

Both scripts have the same four modes:

| Mode | What it does |
|---|---|
| Dry-run (default) | Checks everything and writes a report of what does not meet the recommendation. Asks nothing and changes nothing. |
| Apply | Backs up, lets you choose what to harden, shows the changes, and updates after you confirm. Ends with a report of what is left. |
| Rollback | Restores everything from one run, or a single item. |
| Backup | Only saves the current configuration, so you can restore it later. Changes nothing. |

- Nothing is sent without your confirmation.
- Each update is read back to check that it was saved correctly.
- If someone else changed the configuration after the backup, the update is cancelled.

## Where to start

The scripts work independently, so you can use only one. If you use both, I suggest this order:

1. **[App Firewall](docs/app-firewall.md)**: harden the policies first.
2. **[HTTP load balancer](docs/http-lb.md)**: then harden the load balancers. This script also reports load balancers and routes without an App Firewall, or with one that is not blocking.

For each script, start with a dry-run, then apply to one non-production item before moving on to production.

## Requirements

- macOS or Linux with Python 3.9 or later. No extra packages.
- An XC API token. Read-only access is enough for dry-run and backup. Each guide lists the permissions needed for the other modes.

Each script is a single file, and both can be kept in the same folder.

## Keep the output private

The scripts save their output next to the script file on your computer:

| Folder | Created by | Content |
|---|---|---|
| `backup-app-firewall/` | App Firewall script | Policy backups, used for rollback |
| `report-app-firewall/` | App Firewall script | Findings and recommendations |
| `backup-http-lb/` | HTTP load balancer script | Load balancer backups, used for rollback |
| `report-http-lb/` | HTTP load balancer script | Findings and recommendations |

These folders contain your security configuration, so do not share them or keep them in a synced folder. The API token is never saved.

## Disclaimer

Provided as is, without warranty. Review the changes before applying them to your environment.
