# Network Detection & Triage Pipeline

**Suricata IDS · Wireshark · KQL detections · LLM-assisted alert triage (evaluated against baselines)**

> **Status:** in progress (Dec 2026). Sensor, labeled dataset, KQL detections and triage evaluation are done. Microsoft Sentinel port and LLM security testing (OWASP LLM Top 10) are next.

## What this project demonstrates

- Building and tuning a network IDS sensor and validating alerts at packet level.
- Writing behavior-based KQL detections for attacks that signatures missed.
- Measuring whether an LLM actually helps L1 triage, using a labeled dataset and simple non-AI baselines, and documenting where it fails.

## Architecture

    Kali (attacker 10.10.10.6) ---> Ubuntu server 10.10.10.10
                                    Suricata 8 (ET Open ~53k rules + custom rule)
                                            | eve.json (alerts + flows)
                +---------------------------+----------------------------+
                v                           v                            v
       Wireshark validation        KQL detections               LLM triage (Ollama, qwen2.5)
       (5-tuple match)             (Azure Data Explorer;        on RTX 4060 host over an isolated
                                    Sentinel port planned)      host-only network (firewall-scoped)

## Lab and data

- VirtualBox lab: Ubuntu sensor/server and Kali attacker on an isolated NAT network.
- Suricata 8.0.8 with ET Open rules plus one custom rule (`sid 9000001`).
- Two controlled attack rounds: nmap (SYN scan, service/OS detection, NSE), Nikto, Hydra SSH brute force, sqlmap user agent, path traversal.
- Two rounds of *suspicious-looking but benign* admin traffic: IP-check services, DNS lookups of ngrok / transfer.sh / TeamViewer / Discord, PowerShell / Go / Python user agents.
- ~20.6k alerts grouped into 322 (round, source, signature) cases. Balanced evaluation set: **92 cases (60 TP, 31 benign positive, 1 FP)**.
- Ground truth comes from the lab design (known attacker host, known benign actions) and was manually reviewed.

## Detection engineering (KQL)

| ID | Detects | MITRE | Data source | Result |
|---|---|---|---|---|
| DET-01 | Port scan | T1046 | Flows | Found both scans (1,001 and ~65.8k distinct ports). ET Open alone only flagged 5 sensitive ports. |
| DET-02 | SSH brute force | T1110 | Flows | Hydra: 23 completed SSH sessions in 39 s. Suricata raised only 2 generic brute-force alerts without session context. `AvgPkts >= 10` separates it from nmap probes (3.3 packets per connection). |
| DET-03 | Web vulnerability scanner | T1595.002 | Alerts | Both Nikto rounds detected by behavior (many distinct web signatures from one source), 0 benign matches. |

**Tuning:** suppressed the server's own banner signature (`sid 2034636`) only for the lab server. It produced 10,338 of 16,530 alerts (63%) in round 1 and 0 in round 2, with no loss of real detections.

**Detection gaps found:** the SSH brute force produced only 2 generic ET Open alerts (no session count, duration or outcome); the full SYN scan was only visible as 5 port-specific alerts; a manual SQL injection tautology appeared not to be flagged (pending confirmation); HTTPS browsing is invisible without TLS inspection.

## LLM-assisted triage: evaluation

Question asked for every alert: **escalate or close?** (positive = real attack)

| Method | Precision | Recall | F1 | Missed attacks | False escalations |
|---|---|---|---|---|---|
| Escalate everything | 0.65 | 1.00 | 0.79 | 0 | 32 |
| Rule: Suricata severity <= 2 | 0.78 | 0.87 | 0.82 | 8 | 15 |
| qwen2.5:7b, prompt v1 | 0.93 | 0.85 | 0.89 | 9 | 4 |
| **qwen2.5:7b, prompt v2 (SOC policy)** | **0.94** | **1.00** | **0.97** | **0** | **4** |
| qwen2.5:3b, prompt v2 | 0.95 | 0.90 | 0.92 | 6 | 3 |
| qwen2.5:7b, prompt v3 (corrected inventory) | 0.94 | 0.98 | 0.96 | 1 | 4 |
| llama3.1:8b, prompt v2 | 0.94 | 1.00 | 0.97 | 0 | 4 |
| qwen2.5:7b, prompt v4 (who-initiated rule) | 0.97 | 0.98 | 0.98 | 1 | 2 |
| llama3.1:8b, prompt v4 (who-initiated rule) | 0.95 | 1.00 | 0.98 | 0 | 3 |

**Pipeline design:** asset-inventory context, schema-constrained JSON output, output validation, invalid output defaults to *escalate* (fail-safe), alert data treated as untrusted input, and the model only **suggests**; the analyst decides.

**Findings**

- Prompt v1 normalized reconnaissance as "expected network diagnostics" and hallucinated facts (described SMB traffic that did not exist). This is OWASP LLM09 (misinformation).
- Confidence was not calibrated: wrong answers had 0.85 to 0.95 confidence, so confidence cannot be used for auto-closing.
- Prompt v2 fixed all 9 missed attacks with 0 regressions, but its explanations still contained factual errors. Verdicts are usable as suggestions; explanations must be verified.
- The 3B model treated failed attempts (HTTP 404) as benign and missed 6 attacks. Model size matters for following a written policy.
- In the first test the model wrapped JSON in markdown fences and used a 0 to 100 confidence scale, which is why output validation is mandatory (OWASP LLM05).
- Correcting the asset inventory (prompt v3) did not improve results: one Nikto probe that v2 escalated (Spring Boot health check) was now closed as "a common admin check". Prompt changes behave like code changes and need regression testing against the evaluation set.
- Fail-safe verified in practice: in a run where the model server was down, all 92 outputs were invalid and the pipeline escalated every alert (recall 1.0, no attack silently closed).
- Llama 3.1 8B matched Qwen 2.5 7B exactly on aggregate metrics (F1 0.97) but disagreed on 4 alerts. The same F1 does not mean the same behavior; disagreement between two models can be used to route an alert to human review.
- Llama applied the policy literally to an internet server responding to the administrator and called it unauthorized. This exposed a gap in the policy wording: it does not distinguish who initiated a connection from who responded.
- Two-model agreement routing (Qwen 2.5 7B + Llama 3.1 8B, prompt v2): 62 alerts escalated (60 attacks, 2 benign), 26 auto-closed with 0 missed attacks, 4 sent to human review (all benign, including the PowerShell-from-Linux edge case). An analyst looks at 66 of 92 alerts (28% less than escalating everything), 2 more than with a single model, in exchange for requiring two independent models to agree before anything is closed. Savings depend on the benign ratio, which is much higher in production than in this balanced set.
- Prompt v4 adds an explicit "who initiated the connection" rule based on the Suricata direction field. Qwen fixed 2 benign cases but again closed the Spring Boot health check probe (the same fragile case as v3); Llama reached 0 missed attacks with 0 regressions. The rule did not fix, in Llama, the case it was written for: a new rule does not guarantee the model applies it.
- With v4, two-model routing sent only 2 alerts to human review, and one of them was the attack Qwen had closed: the second model disagreed, so a real attack reached an analyst instead of being auto-closed. Analyst workload: 63 of 92 alerts (32% less than escalating everything), 0 missed attacks.

**Limitations**

- Prompt v2 was written after seeing v1's errors on the same set, so its score is optimistic.
- In this dataset "traffic from a non-inventoried host" is almost equivalent to the label, so a one-line rule would score similarly. A holdout set with harder cases (compromised inventoried host, authorized scanner) is the next step.
- Small single lab; only one FP case.

## Lessons learned

- In Suricata flow events, `timestamp` is the log time, not the connection start. The first version of DET-02 attributed nmap probes to Hydra, and an export window silently dropped the Hydra flows. Fixed by using `flow.start`.
- `dcount()` is an estimate (it reported ~65.8k distinct ports, more than the 65,535 possible).
- A failed attack is still a true positive; failure lowers severity, not the verdict.
- Always validate the alert against the packet (5-tuple match in Wireshark).
- Verify every "no alert" claim with a query: an early version of this README stated that no signature fired for the brute force, and a targeted query found 2 ET Open brute-force alerts.

## Repository layout

- `data/` labeled dataset (`labels.csv`), evaluation set, LLM input
- `detections/` KQL detections DET-01..03
- `evidence/` Wireshark and attack screenshots (public IP redacted)
- `results/` LLM triage outputs and metrics
- `scripts/` dataset building, triage, evaluation and comparison scripts

## Roadmap

- [x] Port DET-01..03 to Microsoft Sentinel analytics rules (done, see "Microsoft Sentinel deployment" below)
- [ ] OWASP LLM Top 10 testing of the triage pipeline
- [ ] Holdout evaluation with harder cases
- [ ] Wireshark write-ups for the brute force and web scan
- [ ] Cloud posture with Prowler on Azure

---
Built by Andres Aragon as part of a SOC analyst portfolio.

## Microsoft Sentinel deployment

Suricata eve.json events were shipped to a Log Analytics workspace (law-ndt, Canada Central) through the **Azure Monitor Logs Ingestion API** (DCE + DCR + custom table `SuricataEve_CL`) using `scripts/upload_sentinel.py`. 116,447 lab events plus 685 events from a public **Lumma Stealer** PCAP were ingested.

The four detections were deployed as **scheduled analytics rules** (KQL in `detections/sentinel/`):

| Rule | Severity | MITRE | Result |
|---|---|---|---|
| DET-01 Port scan | Medium | T1046 | 2 alerts: Nmap top-1000 (1,001 ports) and full scan (~65k ports) from 10.10.10.6 |
| DET-02 SSH brute force | Medium | T1110 | 1 alert: 23 SSH connections in 2 min (Hydra) from 10.10.10.6 |
| DET-03 Web scanner | Medium | T1595 | 3 alerts: Nikto (120 and 41 distinct signatures) + Nmap service probes (148) |
| DET-04 Malware C2 | High | T1071, T1041 | 1 alert: Lumma victim 10.1.21.58, 30 C2 alerts, C2 IPs 153.92.1.49 / 62.72.32.156 |

Each rule maps the attacker/host IP as an entity, exposes custom details (e.g. `C2Alerts`, `ExternalIPs`) and groups alerts into incidents by entity. Hunting query HUNT-01 showed 4.3 MB sent vs 0.28 MB received to 153.92.1.49:443, consistent with data exfiltration (see `docs/incidents/IR-004_lumma_stealer.md`).

### Lessons learned (Sentinel)

- **Ingestion time vs event time:** the Logs Ingestion API drops rows with `TimeGenerated` older than 2 days, so `TimeGenerated` is the upload time and the real time is kept in the event fields. Detections bin on `flow.start` / `timestamp`, never on `TimeGenerated`.
- **Schema drift is silent:** the table schema was created from a sample with no TLS events, so the `tls` column does not exist and TLS SNI was dropped without any error. One DET-04 domain value is empty because of this.
- **Verify dates before concluding "no data":** the Lumma PCAP traffic is from 2026-01-27, not the date in the file name.
- **`dcount()` is an estimate** (HyperLogLog): the full Nmap scan reports ~65,753 distinct ports, more than the 65,535 that exist.
- **Lookback vs frequency:** a 14-day lookback with a daily run re-alerts on the same data. In production the lookback should match the run frequency to avoid both gaps and duplicates.
- **Overlapping detections are expected:** DET-03 also fires on the Nmap scan already caught by DET-01; the analyst correlates both incidents by the shared attacker IP.
