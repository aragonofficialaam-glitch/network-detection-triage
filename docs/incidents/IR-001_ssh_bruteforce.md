# IR-001: SSH brute force from non-inventoried host 10.10.10.6

| Field | Value |
|---|---|
| Date (UTC) | 2026-11-24 |
| Detection | DET-02 (KQL on Suricata flows) |
| Source | 10.10.10.6 (not in asset inventory) |
| Target | 10.10.10.10:22 (Ubuntu server, OpenSSH) |
| MITRE | T1110 Brute Force; preceded by T1046 and T1595.002 |
| Verdict | **True positive, attack failed, no compromise** |
| Severity | Medium (active attacker inside the network; no successful access) |

## Summary
A non-inventoried internal host ran a password brute force against SSH on the lab server. Network evidence (Suricata flows) and host evidence (sshd logs) agree: every attempt failed, the targeted user does not exist, and OpenSSH applied per-source penalties that cut the attack short.

## Timeline (UTC)
- 03:21:49 - Port scan from 10.10.10.6, including service and OS detection (DET-01).
- 03:22 to 03:24 - Web vulnerability scan against port 8080 (DET-03).
- 03:26:26 - First SSH connection; sshd logs "Invalid user admin".
- 03:26:28 - First "Failed password".
- 03:26:43 - sshd starts closing sessions with "maximum authentication attempts exceeded".
- 03:26:46 - OpenSSH activates a per-source penalty for 10.10.10.6 (failed authentication).
- 03:27:05 - Last SSH connection; the final sessions are much smaller (server cutting them early).

## Evidence
**Network (Suricata flows, DET-02 and pivot query):**
- 23 completed SSH sessions in 39 seconds from one source.
- Most sessions were identical in size (39 packets, 6,275 bytes): repeated failed attempts until the server limit.
- Final sessions shrank to 22 and then 11 packets, consistent with the server rejecting the source.
- No session was unusually long or large, so there was no sign of an interactive login.

**Host (sshd journal, 03:25 to 03:30):**

    Accepted:            0
    Failed password:     48
    Invalid user:        74
    Penalty activations: 8

    sshd: error: maximum authentication attempts exceeded for invalid user admin from 10.10.10.6 ... [preauth]
    sshd: srclimit_penalise: 10.10.10.6/32: activating ipv4 penalty of 18 seconds for penalty: failed authentication

## Analysis
- Network and host evidence correlate to the second (first connection at 03:26:26 in both sources).
- No successful authentication: zero "Accepted" entries, and the user "admin" does not exist.
- The brute force was the last stage of a sequence from the same host (scan, then web scan, then credential attack), so the host should be treated as hostile.
- Suricata ET Open raised only 2 generic brute-force alerts (LibSSH frequent connections) plus 18 SSH protocol anomalies right after the server penalty; the KQL detection added the context needed to triage it (23 sessions, size, duration and outcome).

## Recommendations
1. Block or isolate 10.10.10.6 and identify who owns it (it is not in the inventory).
2. Disable SSH password authentication and use keys only.
3. Keep OpenSSH per-source penalties enabled; they limited the attack.
4. Keep DET-02 active, and correlate DET-01, DET-02 and DET-03 by source so that one attacker produces one incident.

## Lessons learned
- An early version of the detection used the flow log time instead of the connection start time and attributed nmap probes to Hydra. Using flow.start fixed it.
- Correlating network and host evidence turned a hypothesis ("the server blocked the attacker") into a confirmed fact.
