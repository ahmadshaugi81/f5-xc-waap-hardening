# App Firewall Hardening

[Main page](../README.md) | **App Firewall** | [HTTP load balancer](http-lb.md) | English | [Bahasa Indonesia](app-firewall.id.md)

How to use `xc_app_firewall_harden.py`, which checks your App Firewall policies and helps you fix them one policy at a time. The recommendations are the minimum hardening we suggest for a policy, not official F5 best practices.

## How it works

```mermaid
flowchart TD
    A[Enter mode, tenant, namespace and API token] --> M{Mode?}
    M -- dry-run --> P[Read every policy and show the posture table]
    P --> R[Write report]
    M -- apply --> B[Back up every policy and show the posture table]
    B --> D{Start hardening?}
    D -- no --> R
    D -- yes --> E{Harden this policy?}
    E -- no --> H{More policies?}
    E -- yes --> F[Choose what to harden]
    F --> G[Show before and after]
    G --> S{Send update?}
    S -- no --> H
    S -- yes --> U[Update, then read back to verify]
    U --> V{Saved correctly?}
    V -- yes --> H
    V -- no --> W[Offer a rollback if the policy changed]
    W --> H
    H -- yes --> E
    H -- no --> R
```

If a policy was changed by someone else after the backup, the update is cancelled. The script then offers to back up the latest version and ask again.

[Rollback](#rollback) and [backup](#backup) are separate modes, explained below.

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

**Violations:** Six violations are off by default in XC because they can also match legitimate traffic. *Minimum* enables everything that is on by default, plus one of those six: *Failed to convert character*. The other five are optional.

We leave those five off because they can block a lot of legitimate traffic. *Failed to convert character* can cause false positives too, mainly if your application uses a different character encoding ([K7921](https://my.f5.com/manage/s/article/K7921)), but its protection is worth it: badly encoded characters are a common way to hide an attack from the firewall. One example is a pair of PHP vulnerabilities that F5 recommends mitigating with this violation in its other WAF products ([K000164643](https://my.f5.com/manage/s/article/K000164643)).

If it blocks legitimate requests, exclude this violation for the affected domain and path with a WAF exclusion rule, and keep it on for everything else.

**Suspicious bots:** Block them. Many attackers do not use a tool that is easy to recognize. They send their attacks with everyday tools and libraries, or change the User-Agent of their attack tool to look like one:

| Category in XC | Examples | XC default |
|---|---|---|
| Malicious | `sqlmap`, `nikto`, Nmap | Block |
| **Suspicious** | `curl`, `wget`, `python-requests`, `Go-http-client`, `Scrapy`, Headless Chromium | **Report only** |

With the default, an attacker who uses `curl` or a Python script is only logged. That is why we recommend blocking suspicious bots now. The full list is in the [F5 bot signatures reference](https://docs.f5.com/distributed-cloud/reference/bots-signatures/), where suspicious bots are listed as *Untrusted*.

A false positive can be found and allowed in minutes, while an attack that gets through can do lasting damage. So start strict, then allow only what you know is legitimate, such as your own mobile app or a partner's integration:

| Bot name in the security event | How to allow it |
|---|---|
| A specific name, for example `okhttp` or `dart io` | WAF exclusion rule on the load balancer, for that bot name and only the domain and path that need it |
| `UNKNOWN` | Service policy that matches the domain and the exact User-Agent. Do not exclude `UNKNOWN` with a WAF exclusion rule: it cannot match a User-Agent, so it would allow every unknown bot on that domain and path. |

### Allow an UNKNOWN bot with a service policy

> [!TIP]
> **A ready-to-use JSON sample is below.** Click the line to expand it, then use the copy button at the top right of the code. One policy covers all your applications, with one rule per domain.

<details>
<summary><b>Sample JSON: service policy for UNKNOWN bots (click to expand)</b></summary>

```json
{
  "metadata": {
    "name": "allowed-unknown-suspicious-bot",
    "namespace": "default",
    "description": "Allow known clients that are detected as a bot with the name UNKNOWN",
    "disable": false
  },
  "spec": {
    "any_server": {},
    "rule_list": {
      "rules": [
        {
          "metadata": {
            "name": "app1-example-com",
            "description": "UNKNOWN bot allowed on app1.example.com"
          },
          "spec": {
            "action": "NEXT_POLICY",
            "any_client": {},
            "any_ip": {},
            "any_asn": {},
            "domain_matcher": {
              "exact_values": [
                "app1.example.com"
              ]
            },
            "headers": [
              {
                "name": "User-Agent",
                "item": {
                  "exact_values": [
                    "replace-with-user-agent-1"
                  ]
                }
              }
            ],
            "waf_action": {
              "app_firewall_detection_control": {
                "exclude_bot_name_contexts": [
                  {
                    "bot_name": "UNKNOWN"
                  }
                ]
              }
            },
            "bot_action": {
              "none": {}
            },
            "mum_action": {
              "default": {}
            }
          }
        },
        {
          "metadata": {
            "name": "app2-example-com",
            "description": "UNKNOWN bot allowed on app2.example.com"
          },
          "spec": {
            "action": "NEXT_POLICY",
            "any_client": {},
            "any_ip": {},
            "any_asn": {},
            "domain_matcher": {
              "exact_values": [
                "app2.example.com"
              ]
            },
            "headers": [
              {
                "name": "User-Agent",
                "item": {
                  "exact_values": [
                    "replace-with-user-agent-2"
                  ]
                }
              }
            ],
            "waf_action": {
              "app_firewall_detection_control": {
                "exclude_bot_name_contexts": [
                  {
                    "bot_name": "UNKNOWN"
                  }
                ]
              }
            },
            "bot_action": {
              "none": {}
            },
            "mum_action": {
              "default": {}
            }
          }
        },
        {
          "metadata": {
            "name": "next-policy",
            "description": "All other traffic: continue to the next service policy"
          },
          "spec": {
            "action": "NEXT_POLICY",
            "any_client": {},
            "any_ip": {},
            "any_asn": {},
            "waf_action": {
              "none": {}
            },
            "bot_action": {
              "none": {}
            },
            "mum_action": {
              "default": {}
            }
          }
        }
      ]
    }
  }
}
```

</details>

**Change these values first:**

| Field | Change it to |
|---|---|
| `metadata.namespace` | The namespace where you create the policy. `default` is only an example. |
| `domain_matcher.exact_values` | The domain of your application |
| `headers` > `User-Agent` > `exact_values` | The full User-Agent, copied from the security event |
| Rule `name` and `description` | Anything you like. Each rule name must be unique. |

For another application, copy one of the domain rules and place it above `next-policy`. You do not need to enter your tenant name. If you copy JSON from an existing policy that does contain one, you can find yours in **Administration** > **Tenant Settings** > **Tenant Overview**.

A User-Agent is easy to fake. If you know the client's IP address or the path it uses, add it to the rule.

**Create the policy:** In the XC Console, open **Web App & API Protection** and go to **Manage** > **Service Policies** > **Service Policies** > **Add Service Policy**. Switch to **JSON**, replace the content with the sample, and save.

**Attach it to the load balancer:** Edit the HTTP load balancer and go to **Common Security Controls** > **Service Policies** > **Apply Specified Service Policies**. Policies are checked from top to bottom, so the order matters:

| Your load balancer | Order |
|---|---|
| Already has service policies | Put this policy **at the top**, or at least above any policy that allows this client. Leave the others as they are. |
| Has no service policy | 1. This policy<br>2. `ves-io-allow-all`, which is built into XC |

> [!WARNING]
> **Without an allow at the end, all traffic is blocked.** Once a load balancer has a service policy, XC denies every request that no policy allows. If this is your only policy, always add `ves-io-allow-all` below it.

**What the rule does:** it excludes only the `UNKNOWN` bot detection for this client. Attack signatures, violations, threat campaigns and your other service policies still apply, so a malicious request from the same client can still be blocked.

The action is **Next Policy**, not **Allow**. The exclusion stays with the request, and XC continues with the next service policy, which makes the final decision. With **Allow**, the service policies below, such as country or IP blocking, would be skipped for this client. F5 documents the same action for an App Firewall exclusion for file uploads ([K000150789](https://my.f5.com/manage/s/article/K000150789)).

**Test it before you rely on it.** Wait a few minutes after saving, then send these requests and check the result in the security events. The App Firewall must be in blocking mode, with suspicious bots set to Block:

| Request | Expected result |
|---|---|
| Your client, normal request | Allowed |
| Your client, with an attack, for example `?id=<script>alert(1)</script>` | **Blocked** by the App Firewall |
| An unknown bot with another User-Agent | **Blocked** as a suspicious bot |
| Your client, from a country or IP address that another service policy blocks | **Blocked** by that service policy |

```bash
curl -i -A "replace-with-user-agent-1" "https://app1.example.com/"
curl -i -A "replace-with-user-agent-1" "https://app1.example.com/?id=%3Cscript%3Ealert(1)%3C/script%3E"
curl -i -A "some-other-unknown-client" "https://app1.example.com/"
```

A blocked request can also return HTTP 200, with a "Request Rejected" page. Check the page content, not only the status code.

If the first request is still blocked, check that the User-Agent in the rule is exactly the same as in the security event, including upper and lower case.

If the load balancer uses **Apply Namespace Service Policies**, set the order in the namespace's **Active Service Policies** instead. It then applies to every load balancer that uses that list.

## Usage

[Download the script](../README.md#download) first. Then open a terminal in that folder and run:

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
| `m` | Apply all, but stay in monitoring for now. Only offered if the policy is not blocking yet, and the script asks you to confirm. |
| `p` | Pick one by one |
| `q` | Quit |

> [!WARNING]
> **We strongly recommend switching to blocking.** In monitoring, attacks are only logged and still reach your application. If you choose `m`, review the security events and switch to blocking as soon as possible.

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

**API token:** The script asks for it on every run. There is no option for it, so it does not end up in your shell history. To avoid typing it every time, store it in a variable named `XC_API_TOKEN`:

1. Run this command. It waits for your input and shows nothing:

   ```bash
   read -rs XC_API_TOKEN && export XC_API_TOKEN
   ```

2. Paste the token and press Enter. Nothing appears on the screen, which is normal.
3. Check that it is set. This prints `token is set` without showing the token:

   ```bash
   [ -n "$XC_API_TOKEN" ] && echo "token is set"
   ```

4. Run the script in the same terminal. It no longer asks for the token.

The variable is gone when you close the terminal. To remove it earlier, run `unset XC_API_TOKEN`.

### Report

Dry-run and apply write `recommendations.txt` and `recommendations.csv` to `report-app-firewall/<tenant>_<time>/`. In apply mode, the backup folder of the same run has the same name. They list what is not hardened yet for each policy, why, and what to do next. Settings you declined and updates that failed are marked.

### Backup

Backup mode saves every policy in the chosen namespaces to `backup-app-firewall/<tenant>_<time>_backup/`. If one policy cannot be read, the others are still saved. Use it before a manual change, or to keep a copy.

### Rollback

We suggest using the menu, because it lists your backups for you:

1. Run `python3 xc_app_firewall_harden.py` and choose mode `3`.
2. Choose `1` to restore all policies from one run, or `2` to restore a single policy.
3. The script lists the available backups, newest first, with the date and time of each one. Type the number of the one you want.
4. Review the differences, then confirm.

If you already know the path, you can also use options:

```bash
# every policy from one run
python3 xc_app_firewall_harden.py --rollback backup-app-firewall/<run>

# one policy
python3 xc_app_firewall_harden.py --rollback backup-app-firewall/<run>/<namespace>/<policy>.before.json
```

A rollback restores the whole policy, so changes made after the backup are lost. The script shows the differences and saves the current state first.

For a run made with backup mode, policies that are still the same are skipped, and you are asked about each of the others. A policy that was deleted from the tenant cannot be restored, because a rollback only updates policies that still exist.

## Before using it in production

1. Start with a dry-run and read the report.
2. Apply to one or two policies first. Check that the configuration changed as you expected, then continue with the rest in stages.
3. If legitimate traffic is blocked, allow that traffic only. Do not turn the protection off.
4. Policies in the `shared` namespace can affect many applications. The script asks you to type the policy name before updating one.

---

[Main page](../README.md) | **App Firewall** | [HTTP load balancer](http-lb.md) | English | [Bahasa Indonesia](app-firewall.id.md)
