# Home SOC Lab — Log Monitoring & Threat Detection

A self-hosted Security Operations Center (SOC) lab built with Splunk Enterprise, demonstrating end-to-end log ingestion, SPL-based detection engineering, alerting, and incident documentation against simulated SSH brute-force and port-scan attacks.

![Dashboard Screenshot](screenshots/dashboard-screenshot.png)

---

## Overview

This project simulates a small, realistic network environment and walks through the full SOC workflow: generate logs → ingest them into Splunk → write detections → alert on them → visualize them on a dashboard → investigate and document the findings.

**What this demonstrates:**
- Building a multi-VM lab network (attacker, victim, SIEM) from scratch
- Installing and configuring Splunk Enterprise and the Splunk Universal Forwarder
- Writing custom SPL (Search Processing Language) detections for two distinct attack types
- Creating scheduled Splunk alerts
- Building a multi-panel SOC dashboard
- Investigating and documenting findings in a formal incident report
- Diagnosing and resolving a real logging/visibility gap (firewall log rate limiting)

---

## Lab Architecture

| Host | Role | IP Address | OS |
|---|---|---|---|
| `splunk-server` | SIEM — Splunk Enterprise | 192.168.56.105 | Ubuntu 24.04 Desktop |
| `victim-linux` | Target host / log source | 192.168.56.101 | Ubuntu 24.04 Desktop |
| `kali-attacker` | Simulated attacker | 192.168.56.103 | Kali Linux 2026.1 |

All three hosts run as VirtualBox VMs on an isolated host-only network (`192.168.56.0/24`), with no production systems involved.

**Log pipeline:**
```
victim-linux (auth.log, ufw.log)
      │
      ▼
Splunk Universal Forwarder
      │
      ▼  (TCP 9997)
splunk-server (index: linux)
      │
      ▼
SPL searches → Alerts → Dashboard
```

---

## Detections Implemented

### 1. SSH Brute-Force Detection
Detects high-volume failed SSH authentication attempts from a single source IP, and surfaces any resulting successful login.

```spl
index=linux sourcetype="linux_secure" "Failed password"
| rex field=_raw "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count by src_ip
| where count > 10
```

**Result:** Identified 249 failed login attempts from `192.168.56.103` against account `victim-ubuntu`, and confirmed two successful logins from the same source following the brute-force run. Full details in [`incident-report.md`](incident-report.md).

### 2. Port Scan Detection
Detects a single source IP touching an abnormally high number of distinct destination ports in a short window, using firewall (UFW) block logs.

```spl
index=linux sourcetype="ufw" "UFW BLOCK"
| rex field=_raw "SRC=(?<src_ip>\d+\.\d+\.\d+\.\d+).*DPT=(?<dest_port>\d+)"
| stats dc(dest_port) as unique_ports values(dest_port) as ports_scanned by src_ip
| where unique_ports > 20
```

**Result:** Identified `192.168.56.103` probing 90 distinct ports via an Nmap SYN scan. Full details in [`incident-report.md`](incident-report.md).

Both queries are also available as standalone files in [`spl-queries/`](spl-queries/).

---

## Alerts

Both detections are saved as scheduled Splunk alerts:

| Alert | Schedule | Trigger Condition |
|---|---|---|
| SSH Brute Force Detection | Every 5 minutes (cron `*/5 * * * *`) | Results > 0 (last 15 min) |
| Port Scan Detection | Every 5 minutes (cron `*/5 * * * *`) | Results > 0 (last 15 min) |

---

## Dashboard

The `SOC Home Lab Dashboard` consolidates all detections into five panels:

1. **Failed SSH Logins by Source IP** — statistics table
2. **Successful SSH Logins** — statistics table
3. **Failed SSH Attempts Over Time** — line chart
4. **Port Scan Detection by Source IP** — statistics table
5. **Blocked Connections Over Time** — line chart

See [`screenshots/dashboard-screenshot.png`](screenshots/dashboard-screenshot.png).

---

## Notable Finding: Firewall Logging Gap

While investigating the port scan, UFW's default kernel-level log rate limit (`avg 3/min burst 10`) was found to suppress the majority of blocked-connection log entries, resulting in significant under-logging of the scan. This was identified via `iptables -L ufw-after-logging-input -n -v` and corrected by raising the rate limit, after which full scan visibility was restored.

This is documented as a control gap in its own right: default firewall logging configurations may not provide adequate visibility into high-volume network scanning without tuning. See Section 4.6 of the [incident report](incident-report.md) for full details.

---

## Repository Contents

```
├── README.md                              ← this file
├── incident-report.md                     ← full written incident report
├── screenshots/
│   └── dashboard-screenshot.png           ← final Splunk dashboard
└── spl-queries/
    ├── ssh-bruteforce-detection.spl
    └── port-scan-detection.spl
```

---

## Tools Used

- **Splunk Enterprise 10.6.2.5** (SIEM)
- **Splunk Universal Forwarder** (log shipping)
- **VirtualBox** (lab virtualization)
- **Hydra** (SSH brute-force simulation)
- **Nmap** (port scan simulation)
- **UFW / iptables** (host firewall and logging)

---

## Skills Demonstrated

Splunk, SPL, SIEM, log analysis, threat detection, incident response, firewall log analysis, network fundamentals, Linux administration.
