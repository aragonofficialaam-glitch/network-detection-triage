# IR-002: Web vulnerability scanning from non-inventoried host 10.10.10.6

| Field | Value |
|---|---|
| Dates (UTC) | 2026-11-24 (round 1) and 2026-11-26 (round 2) |
| Detection | DET-03 (KQL on Suricata alerts) |
| Source | 10.10.10.6 (not in asset inventory) |
| Target | 10.10.10.10 ports 8080 (Python static web server) and 8000 (Splunk Web) |
| MITRE | T1595.002 Vulnerability Scanning |
| Verdict | **True positive, no impact** |
| Severity | Low (no successful exploitation), plus one exposure finding |

## Summary
A non-inventoried host scanned the lab server with Nikto and nmap HTTP scripts, producing thousands of web attack alerts (LFI, RFI, XSS, SQL injection, command injection, and exploits for Citrix, Fortinet, F5 and Cisco). HTTP response analysis shows that no request succeeded. The investigation also found that Splunk Web was reachable from the lab network and that the asset inventory was incomplete.

## HTTP responses to the attacker (Suricata alerts with HTTP data)

| Status | Method | Alerts | Meaning |
|---|---|---|---|
| 404 | GET / HEAD | 9,962 | Requested paths do not exist (failed attempts) |
| 200 | GET | 23 | Static index page returned (see below) |
| 501 | POST / TRACE | 11 | Method not supported by the server (rejected) |
| 303 | GET | 4 | Splunk Web on port 8000 redirecting to its login page |
| 301 | GET | 3 | Python server redirecting malformed URLs |
| none | GET / TRACE | 7 | Alert raised before a response was seen |

## Analysis
- **All 23 "200 OK" responses were for "/" or "/?..."**: the static server ignores the query string and returns its index page. XSS payloads were not reflected, PHP probes found no PHP, and the sqlmap probe had no database behind it. No impact.
- **Exploits for Citrix, Fortinet, F5 and Cisco ASA** target products that do not exist in this environment. They are true positives (malicious intent) with no possible impact.
- **501 responses** to POST and TRACE show that dangerous HTTP methods are not enabled on the web server.
- **303 responses on port 8000** came from Splunk Web: the nmap scripts reached the Splunk login page. No authentication activity was observed, but a management console was exposed to the lab network.
- The same source had already port-scanned the host and later ran an SSH brute force (see IR-001), so the host should be treated as hostile.

## Findings
1. **Exposed management interface:** Splunk Web (8000) and the Splunk management API (8089) are reachable from any host on the lab network.
2. **Incomplete asset inventory:** the inventory listed only SSH and the Python web server, but the host also exposes Splunk (8000, 8089) and PostgreSQL (5432). The same inventory was used as context for the LLM triage, so its accuracy directly affects triage quality.

## Recommendations
1. Block or isolate 10.10.10.6 (see IR-001).
2. Restrict Splunk Web and the Splunk API to administrator hosts (host firewall), or bind them to localhost when not needed remotely.
3. Restrict PostgreSQL to localhost unless remote access is required.
4. Update the asset inventory and keep it in sync with real listening services.
5. Keep DET-03 active and correlate it with DET-01 and DET-02 by source.

## Lessons learned
- A "200 OK" in an attack alert is not proof of success: check what was actually returned.
- An HTTP status analysis turns thousands of alerts into a short, defensible conclusion.
- Asset inventory quality matters for both human and AI-assisted triage.
