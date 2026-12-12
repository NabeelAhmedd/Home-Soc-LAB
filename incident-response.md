# Incident Report: SSH Brute-Force Attack and Port Scan Reconnaissance

**Prepared by:** Nabeel Ahmed
**Environment:** Home SOC Lab (Splunk Enterprise + Splunk Universal Forwarder)
**Date of Analysis:** December 2026
**Classification:** Lab / Training Exercise — Simulated Attack

---

## 1. Executive Summary

Between December 11–12, 2026, the Home SOC Lab detected two related security events originating from a single internal host, `192.168.56.103` (Kali Linux, designated as the simulated attacker), directed at `192.168.56.101` (Ubuntu Server, designated as the victim host).

| Event | Type | Outcome |
|---|---|---|
| 1 | SSH Brute-Force Attack | **Compromised** — valid credentials obtained |
| 2 | TCP Port Scan | Reconnaissance detected, no additional compromise |

Both events were captured end-to-end by a Splunk Enterprise instance ingesting logs via a Universal Forwarder, and both were mapped to custom SPL detection searches, scheduled alerts, and dashboard panels built as part of this lab.

---

## 2. Environment Overview

| Host | Role | IP Address | OS |
|---|---|---|---|
| splunk-server | SIEM / Log aggregation | 192.168.56.105 | Ubuntu 24.04 Desktop |
| victim-linux | Target / log source | 192.168.56.101 | Ubuntu 24.04 Desktop |
| kali-attacker | Simulated threat actor | 192.168.56.103 | Kali Linux 2026.1 |

All three hosts were isolated on a VirtualBox host-only network (`192.168.56.0/24`) with no production systems involved. All attacks were performed by the analyst against self-owned lab infrastructure only.

**Log pipeline:**
- `victim-linux` → Splunk Universal Forwarder → `splunk-server:9997` → index `linux`
- Sources monitored: `/var/log/auth.log` (sourcetype `linux_secure`), `/var/log/ufw.log` (sourcetype `ufw`)

---

## 3. Incident 1: SSH Brute-Force Attack

### 3.1 Summary
The attacker used Hydra to perform a dictionary-based brute-force attack against the SSH service on `victim-linux`, targeting the account `victim-ubuntu`. The attack resulted in a successful authentication.

### 3.2 Timeline

| Time (IST) | Event |
|---|---|
| 2026-12-11 14:40:26.314 | `Accepted password` for `victim-ubuntu` from `192.168.56.103` — **successful login (initial Hydra run)** |
| 2026-12-11 14:40:26.326 | Authentication failure logged (concurrent Hydra thread) |
| 2026-12-11 14:40:28.275 – 14:40:28.794 | Three additional `Failed password` attempts from `192.168.56.103` (remaining Hydra threads) |
| 2026-12-11 14:40:29.138 | Connection closed |
| 2026-12-11 ~15:00 | Extended Hydra run against `rockyou.txt` wordlist; **249 failed password attempts** recorded from `192.168.56.103` targeting `victim-ubuntu` over several minutes, confined to a single short burst window (confirmed via the `Failed SSH Attempts Over Time` panel) |
| 2026-12-11 22:03:12.452 | `Accepted password` for `victim-ubuntu` from `192.168.56.103` — **second successful login**, same source IP and account |

A second authenticated session from the same attacker IP was identified later the same day. This is consistent with the attacker (analyst, in this simulated exercise) retaining and reusing the compromised credential after the initial brute-force success, rather than a new brute-force attempt — no corresponding spike in failed attempts precedes this second login.

### 3.3 Tooling and Method
- **Attack tool:** Hydra (`hydra -l victim-ubuntu -P rockyou.txt -t 4 ssh://192.168.56.101`)
- **Technique:** SSH password brute-force, 4 parallel threads
- **Root cause of compromise:** The victim account was configured with a weak, fully numeric password (`123456789`), present in common password wordlists. The credential was obtained almost immediately in the initial attack run.

### 3.4 Indicators of Compromise (IOCs)

| Indicator | Value |
|---|---|
| Source IP | 192.168.56.103 |
| Target account | victim-ubuntu |
| Target service | SSH (TCP/22) |
| Log source | `/var/log/auth.log` |
| Failed attempt count | 249 (single extended run) |
| Successful login timestamps | 2026-12-11 14:40:26.314 (initial compromise); 2026-12-11 22:03:12.452 (credential reuse) |

### 3.5 Detection Logic (SPL)

**Failed-attempt threshold detection:**
```spl
index=linux sourcetype="linux_secure" "Failed password"
| rex field=_raw "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count by src_ip
| where count > 10
```

**Successful login visibility:**
```spl
index=linux sourcetype="linux_secure" "Accepted password"
| rex field=_raw "for (?<user>\S+) from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| table _time, user, src_ip
```

Both searches were saved as a scheduled alert (`SSH Brute Force Detection`, cron `*/5 * * * *`, evaluated against the last 15 minutes of data, triggering on any result count greater than zero) and as dashboard panels (`Failed SSH Logins by Source IP`, `Successful SSH Logins`, `Failed SSH Attempts Over Time`).

### 3.6 Impact
Low in this lab context (isolated, disposable VM). In a production environment, this would represent a **full account compromise**, granting the attacker an interactive shell session with the privileges of `victim-ubuntu`.

### 3.7 Recommendations
- Enforce strong password policies; disallow fully numeric or dictionary-matched passwords.
- Disable SSH password authentication in favor of key-based authentication.
- Implement account lockout or rate-limiting (e.g., `fail2ban`) after a defined number of failed attempts.
- Restrict SSH access to known source IP ranges or require VPN access.
- Enable multi-factor authentication for remote administrative access where supported.

---

## 4. Incident 2: TCP Port Scan

### 4.1 Summary
The attacker performed a TCP SYN scan against `victim-linux` using Nmap, probing approximately 1,000 ports. The host's firewall (UFW) blocked and logged the majority of these connection attempts, revealing clear reconnaissance activity.

### 4.2 Timeline

| Time | Event |
|---|---|
| 2026-12-11, initial test | Manual single-port probe (`nc -zv` to port 12345) logged as a baseline test; 21 UFW block events captured, limited by the kernel's default log rate limit (`avg 3/min burst 10`) |
| 2026-12-12 ~04:50–05:15 | Full Nmap SYN scan (`nmap -sS -p 1-1000 -T2 192.168.56.101`) run after the UFW kernel log rate limit was manually raised (`iptables -R ufw-after-logging-input 1 --limit 60/min --limit-burst 100`) |
| 2026-12-12 05:15 | Scan activity peaks at **154 total logged UFW block events**, covering **90 distinct destination ports** from `192.168.56.103` |

### 4.3 Tooling and Method
- **Attack tool:** Nmap (`nmap -sS -p 1-1000 -T2 192.168.56.101`)
- **Technique:** TCP SYN scan ("half-open" scan), polite timing template (T2)
- **Observed result:** Nmap reported port 22/tcp (SSH) as open; all 999 other scanned ports returned no response (filtered), consistent with UFW's default deny-incoming policy.

### 4.4 Indicators of Compromise (IOCs)

| Indicator | Value |
|---|---|
| Source IP | 192.168.56.103 |
| Target IP | 192.168.56.101 |
| Distinct ports probed | 90 (sample run); up to 1,000 attempted |
| Log source | `/var/log/ufw.log` |
| Total blocked connection events | 154 |

### 4.5 Detection Logic (SPL)

**Port scan detection (distinct-port threshold):**
```spl
index=linux sourcetype="ufw" "UFW BLOCK"
| rex field=_raw "SRC=(?<src_ip>\d+\.\d+\.\d+\.\d+).*DPT=(?<dest_port>\d+)"
| stats dc(dest_port) as unique_ports values(dest_port) as ports_scanned by src_ip
| where unique_ports > 20
```

**Blocked connection volume over time:**
```spl
index=linux sourcetype="ufw" "UFW BLOCK"
| timechart span=1m count
```

Both searches were saved as a scheduled alert (`Port Scan Detection`, cron `*/5 * * * *`, evaluated against the last 15 minutes, triggering on any result count greater than zero) and as dashboard panels (`Port Scan Detection by Source IP`, `Blocked Connections Over Time`).

### 4.6 Notable Finding: Logging Gap
During investigation, it was discovered that UFW's default kernel-level log rate limit (`avg 3/min burst 10`, defined in the `ufw-after-logging-input` iptables chain) suppressed the majority of blocked-connection log entries during the initial scan attempt, resulting in only 21 of several hundred blocked packets being recorded. This is a legitimate detection gap: a default logging configuration can silently under-report high-volume scanning activity. The rate limit was identified via `iptables -L ufw-after-logging-input -n -v` and increased to capture a representative sample of the attack.

**This finding is documented as a control gap in its own right:** default UFW logging configuration may not provide sufficient visibility into fast or high-volume port scans without tuning.

### 4.7 Impact
Low direct impact (reconnaissance only, no exploitation occurred as a result of the scan itself). However, port scanning is typically a precursor to further attack activity, identifying this behavior early is a key SOC function.

### 4.8 Recommendations
- Tune firewall logging rate limits to balance log volume against detection visibility, particularly on externally-facing hosts.
- Deploy a dedicated IDS (e.g., Suricata, Zeek) for more complete network-layer visibility independent of host firewall logging limits.
- Alert on distinct-port-count thresholds per source IP within short time windows, as implemented above.
- Consider automated response (e.g., temporary IP blocking) for hosts exceeding scan thresholds.

---

## 5. Correlated Analysis

Both incidents originated from the same source IP (`192.168.56.103`) within a 24-hour window. In a real environment, correlating a port scan followed by a credential attack from the same source would be treated as a single, escalating campaign rather than two isolated events:

```spl
index=linux (sourcetype="linux_secure" OR sourcetype="ufw") src_ip="192.168.56.103"
| sort _time
| table _time, sourcetype, _raw
```

This combined view shows reconnaissance (port scan) followed by targeted exploitation (SSH brute force) against the single open service identified during the scan — a realistic end-to-end attack chain.

---

## 6. Overall Recommendations

1. Treat weak/default credentials as the highest-priority finding in this exercise — it was the direct cause of compromise.
2. Validate firewall and logging configurations proactively; default settings may limit detection capability.
3. Correlate low-and-slow reconnaissance activity with subsequent authentication attempts from the same source.
4. Maintain alerting on both authentication logs and firewall/network logs, as each covers a different stage of the attack lifecycle.

---

## Appendix: Dashboard Reference

All detections described in this report are visualized in the **SOC Home Lab Dashboard** (Splunk, Classic Dashboard), containing the following panels:
1. Failed SSH Logins by Source IP
2. Successful SSH Logins
3. Failed SSH Attempts Over Time
4. Port Scan Detection by Source IP
5. Blocked Connections Over Time

See `dashboard-screenshot.png` in this repository for a visual reference.
