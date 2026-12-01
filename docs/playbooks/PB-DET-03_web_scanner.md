# Playbook PB-DET-03: Web vulnerability scanner (MITRE T1595.002)

**Trigger:** DET-03 (20+ distinct web attack signatures from one source within 10 minutes).
**Default severity:** Low. **High** if any request may have succeeded.

## Triage steps
1. Identify the source and whether it is an authorized scanner.
2. Compare the targeted technologies with the asset inventory: exploits for software that is not installed have no impact.
3. Check HTTP status codes: 404 means a failed attempt; 200 on a sensitive path needs investigation.
4. Validate any suspicious request in Wireshark or in the web server logs.

## Pivot query: requests that did NOT fail (replace SRC_IP)

    SuricataEve
    | where event_type == "alert" and src_ip == "SRC_IP" and isnotempty(http)
    | extend Status = tolong(http.status), Url = tostring(http.url), Sig = tostring(alert.signature)
    | where isnull(Status) or Status < 400
    | project todatetime(timestamp), dest_ip, Status, Url, Sig

## Decision
- **Escalate (High):** 2xx responses on sensitive paths or exploit payloads.
- **Escalate (Low):** only failed attempts against technology that is not installed (still a true positive).
- **Close as Benign Positive:** authorized scanner within its approved window.

## Response
Block the source at the perimeter or WAF, confirm the web server has no exposed sensitive files, and keep the alerts and packets as evidence.
