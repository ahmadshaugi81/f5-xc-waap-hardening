# F5 XC WAAP Hardening

English | [Bahasa Indonesia](README.id.md)

AI lets attackers find weaknesses and launch attacks faster, and at a much larger scale. No single control can stop everything, so protection needs several layers that back each other up: **defense in depth**.

F5 Distributed Cloud (XC) already has many of these layers, but some are off or not strict by default. The two interactive scripts here check the security settings of your XC web applications, show what is weaker than recommended, and help you fix it step by step.

| Guide | What it hardens | Script |
|---|---|---|
| **[App Firewall](docs/app-firewall.md)** | App Firewall policies: signatures, attack types, violations, threat campaigns, bots, AI and enforcement mode | [`xc_app_firewall_harden.py`](xc_app_firewall_harden.py) |
| **[HTTP load balancer](docs/http-lb.md)** | HTTP load balancers: HSTS, path normalization, headers, IP reputation, DDoS, malicious users, rate limit and API discovery | [`xc_http_lb_harden.py`](xc_http_lb_harden.py) |

> [!NOTE]
> The recommendations here are based on our field experience and are **not official F5 best practices**. Adjust them to fit your applications and requirements.

> [!IMPORTANT]
> **Try one or two first, then harden them all.** Start with one or two App Firewall policies or load balancers and check that the changes are what you expect. Once you are happy with the result, use the scripts to harden all the others quickly and consistently.

## Why harden both

An application in XC is protected in two places:

- **The App Firewall policy** decides which attacks are detected, and whether they are blocked or only reported.
- **The HTTP load balancer** decides whether that policy is used at all, and holds many other security settings, such as IP reputation, DDoS thresholds, malicious user detection and rate limits.

A strong App Firewall policy is only one layer. It does not help if the load balancer does not use it, and it is not designed to stop everything, such as request floods or clients that keep probing your application. Those need the settings on the load balancer. In the same way, a well-configured load balancer still lets attacks through if its App Firewall policy only monitors.

**Defense in depth means hardening both.** That is why this repository covers both. Some layers still need your own setup, mainly [Bot Defense for transactional applications and API security for APIs and mobile apps](docs/http-lb.md#set-up-by-hand-bot-defense-and-api-security).

## How it works

Both scripts have the same four modes:

| Mode | What it does |
|---|---|
| Dry-run (default) | Checks everything and writes a report of what does not meet the recommendation. Asks no hardening questions and changes nothing. |
| Apply | Backs up, lets you choose what to harden, shows the changes, and updates after you confirm. Ends with a report of what is left. |
| Rollback | Restores everything from one run, or a single item. |
| Backup | Only saves the current configuration, so you can restore it later. Changes nothing. |

- Nothing is sent without your confirmation.
- Each update is read back to check that it was saved correctly.
- If someone else changed the configuration after the backup, the update is cancelled. For example, the script backs up a policy at 10:00, a colleague edits the same policy in the console at 10:05, and you confirm the update at 10:10. The script notices the difference and sends nothing, so your colleague's change is not overwritten.

## Where to start

The scripts work independently. We suggest running them in this order:

1. **[App Firewall](docs/app-firewall.md)**: harden the policies first.
2. **[HTTP load balancer](docs/http-lb.md)**: then harden the load balancers. This script also reports load balancers and routes without an App Firewall, or with one that is not blocking.

For each script, start with a dry-run. Then apply to one or two items, check that the configuration changed as you expected, and run it for all the others.

## Requirements

- macOS or Linux with Python 3.9 or later (check with `python3 --version`). No extra packages.
- An XC API token **with write access**, because hardening changes your configuration:

  | Script | Apply and rollback need permission to |
  |---|---|
  | App Firewall | Edit App Firewall policies |
  | HTTP load balancer | Edit HTTP load balancers. Apply also creates user identification and malicious user mitigation policies. |

  If you only want a dry-run or a backup for now, a read-only token is enough.

To create a token, open the XC Console and go to **Administration** > **Personal Management** > **Credentials** > **Add Credentials**, then choose **API Token**. The token has the same permissions as your user.

## Download

You do not need Git. Download both scripts:

1. Open [`xc_app_firewall_harden.py`](xc_app_firewall_harden.py) and click **Download raw file** (the download icon at the top right of the code).
2. Do the same for [`xc_http_lb_harden.py`](xc_http_lb_harden.py).
3. Move both files to one folder, for example `xc-hardening`.

We suggest keeping both scripts in the same folder, so all backups and reports are in one place. Separate folders also work.

Then follow the guide for each script: [App Firewall](docs/app-firewall.md) and [HTTP load balancer](docs/http-lb.md).

## Keep the output private

The scripts save their output next to the script file on your computer:

| Folder | Created by | Content |
|---|---|---|
| `backup-app-firewall/` | App Firewall script | Policy backups, used for rollback |
| `report-app-firewall/` | App Firewall script | Findings and recommendations |
| `backup-http-lb/` | HTTP load balancer script | Load balancer backups, used for rollback |
| `report-http-lb/` | HTTP load balancer script | Findings and recommendations |

> [!CAUTION]
> **THESE FOLDERS CONTAIN YOUR SECURITY CONFIGURATION.** Anyone who reads them can see where your protection is weak.
>
> - **DO NOT** keep them in a synced folder, such as iCloud Drive, OneDrive, Google Drive or Dropbox. On a Mac, Desktop and Documents may be synced to iCloud.
> - **DO NOT** share them or upload them to a repository.

The API token is never saved.

## Version

| Version | Date | Notes |
|---|---|---|
| **1.1** | December 2026 | Alert improvements |
| **1.0** | December 2026 | First release |

## Disclaimer

Provided as is, without warranty. Review the changes before applying them to your environment.

We recommend trying one or two App Firewall policies or load balancers first. Once you have checked that the configuration changed as you expected, run the scripts for all the others.
