# Playbook PB-DET-02: SSH brute force (MITRE T1110)

**Trigger:** DET-02 (10+ completed SSH sessions from one source within 5 minutes).
**Default severity:** Medium. **High** if any login may have succeeded.

## Triage steps
1. Identify the source and whether it should reach SSH at all.
2. Look for a session that is much longer or larger than the rest: that can mean a successful login.
3. Check the target host authentication log for successful logins from the source (on Linux, "Accepted password" or "Accepted publickey" in the auth log).
4. Check whether the server already blocked the source (for example OpenSSH per-source penalties).

## Pivot query: unusually long or large SSH sessions (replace SRC_IP)

    SuricataEve
    | where event_type == "flow" and tolong(dest_port) == 22 and src_ip == "SRC_IP"
    | extend Start = todatetime(flow.start), Pkts = tolong(flow.pkts_toserver) + tolong(flow.pkts_toclient),
             Bytes = tolong(flow.bytes_toserver) + tolong(flow.bytes_toclient), Age = tolong(flow.age)
    | project Start, dest_ip, Pkts, Bytes, Age, State = tostring(flow.state)
    | order by Pkts desc

## Decision
- **Escalate (High):** any evidence of a successful login.
- **Escalate (Medium):** repeated attempts, no success; the source is still active.
- **Close as Benign Positive:** documented admin automation or a configuration-management tool.

## Response
Block the source, review the targeted accounts, rotate credentials if any success is suspected, and prefer key-based authentication.
