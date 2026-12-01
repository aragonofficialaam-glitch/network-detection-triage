# Playbook PB-DET-01: Port scan (MITRE T1046)

**Trigger:** DET-01 (one source touched 100+ distinct ports on one host within 10 minutes).
**Default severity:** Low (internet-facing host) / Medium (internal source).

## Triage steps
1. Identify the source: is it in the asset inventory? Is it an authorized vulnerability scanner with an approved window?
2. Measure scope: how many hosts and ports were touched, and over what time.
3. Check whether the scan found open services and whether the source connected to them afterwards (next step of an attack).
4. Look for other alerts from the same source (exploit attempts, brute force) in the following hours.

## Pivot query (replace SRC_IP)

    SuricataEve
    | where src_ip == "SRC_IP" or dest_ip == "SRC_IP"
    | extend t = todatetime(coalesce(tostring(flow.start), tostring(timestamp)))
    | summarize Events = count(), Ports = dcount(tolong(dest_port)),
                Sigs = make_set(tostring(alert.signature), 10) by event_type, bin(t, 10m)
    | order by t asc

## Decision
- **Close as Benign Positive:** authorized scanner within its approved window.
- **Escalate:** unknown internal source, or scan followed by exploit attempts or logins.

## Response
Block or isolate the source if unauthorized, notify the asset owner, and keep the related flows as evidence.
