# IR-003: Port scanning and service discovery from non-inventoried host 10.10.10.6

| Field | Value |
|---|---|
| Dates (UTC) | 2026-11-24 (round 1) and 2026-11-26 (round 2) |
| Detection | DET-01 (KQL on Suricata flows) |
| Source | 10.10.10.6 (not in asset inventory) |
| Target | 10.10.10.10 |
| MITRE | T1046 Network Service Discovery |
| Verdict | **True positive, reconnaissance** |
| Severity | Low on its own; part of a multi-stage attack (see IR-001 and IR-002) |

## Summary
The same non-inventoried host scanned the lab server twice: a scan of the most common ports with service and OS detection, and a full scan of all TCP ports. Signatures only showed fragments of the activity; the flow-based KQL detection showed the full scope.

## Scope (DET-01, based on connection start time)

| Round | Time (UTC) | Distinct ports | Flows | Duration |
|---|---|---|---|---|
| 1 | 2026-11-24 03:21:49 onward | 1,001 | 11,448 | 316 s (window includes the later web scan and brute force) |
| 2 | 2026-11-26 18:08:00 to 18:09:59 | ~65,821 (estimate; max possible is 65,535) | 71,702 | 119 s |

## What the signatures saw
- Port-specific alerts only: suspicious inbound to MSSQL (1433), Oracle (1521), MySQL (3306), PostgreSQL (5432), VNC (5800-5820) and a potential SSH scan.
- Nmap OS detection probes and related protocol anomalies (unusual ICMP codes, TCP window scale over maximum).
- 2,218 alerts for the Nmap Scripting Engine user agent: the "loud" part of round 1.
- No signature described the full-range scan of round 2; only the flows showed that ~65k ports were touched in two minutes.

## Services exposed to the attacker (attacker-side scan result)

| Port | Service |
|---|---|
| 22 | OpenSSH 10.2p1 |
| 5432 | PostgreSQL |
| 8000 | Splunk Web |
| 8080 | Python SimpleHTTP server |
| 8089 | Splunk management API (TLS) |

## Analysis
- Service and OS detection gave the attacker exact software versions, which is the input for choosing exploits.
- The scan was the first step of a sequence from the same source: port scan, then web vulnerability scan (IR-002), then SSH brute force (IR-001).
- Three of the five exposed services (PostgreSQL, Splunk Web, Splunk API) were not in the asset inventory.

## Recommendations
1. Correlate DET-01, DET-02 and DET-03 by source so that the whole sequence becomes one incident.
2. Reduce exposure: restrict PostgreSQL and the Splunk interfaces to localhost or administrator hosts with a host firewall.
3. Update the asset inventory with the real listening services.
4. Treat any internal non-inventoried host that scans the network as a priority investigation.

## Lessons learned
- Signature-based detection is noisy for loud tools (2,218 NSE alerts) and nearly blind to plain SYN scans; flow analysis covers both.
- dcount() is an estimate; use count_distinct() when an exact number matters.
