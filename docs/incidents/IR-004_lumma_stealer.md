# IR-004: Lumma Stealer infection with C2 communication and probable data exfiltration

| Field | Value |
|---|---|
| Data source | Public training PCAP from malware-traffic-analysis.net ("2026-01-31 - Lumma in the Room-ah"), replayed through Suricata 8 and ingested into Microsoft Sentinel |
| Traffic date (UTC) | 2026-01-27 (the exercise was published on 2026-01-31) |
| Detection | DET-04 (KQL correlation of C2 alerts by host) + HUNT-01 (C2 data volume) |
| Infected host | 10.1.21.58 |
| C2 infrastructure | whitepepper.su -> 153.92.1.49; whooptm.cyou -> 62.72.32.156 |
| MITRE | T1071 Application Layer Protocol (C2), T1041 Exfiltration Over C2 Channel, T1082 System Information Discovery (victim fingerprinting) |
| Verdict | **True positive, active infection** |
| Severity | **High** (infostealer: credentials and browser data must be assumed stolen) |

## Summary
An internal host contacted two domains associated with the Lumma Stealer infostealer, was fingerprinted by the C2 server, and sent about 4.3 MB to it over TLS in under 30 seconds. The data content is encrypted, so the response assumes the worst case: credential theft.

## Detection
- 55 Suricata alerts in total; DET-04 correlated the 30 C2 and malware alerts into one row for host 10.1.21.58.
- Signals: DNS lookups of the C2 domains, TLS connections to them (SNI), a ".su" TLD lookup and HTTP request, and a "Lumma Stealer Victim Fingerprinting Activity" alert.
- All C2 alerts happened between 23:05:34 and 23:06:06 UTC (32 seconds).

## Timeline (UTC, 2026-01-27)
- 23:05:34 - First TLS connection to 62.72.32.156 (whooptm.cyou).
- 23:05:36 - TLS connections to 153.92.1.49 (whitepepper.su) start.
- 23:05:38 to 23:05:47 - HTTP traffic to 153.92.1.49 including victim fingerprinting.
- 23:06:05 - Last TLS connection to 153.92.1.49.

## Data volume to C2 (HUNT-01, Suricata flows)

| Destination | Flows | Bytes out (victim to C2) | Bytes in (C2 to victim) |
|---|---|---|---|
| 153.92.1.49:443 | 36 | 4,347,150 | 281,966 |
| 153.92.1.49:80 | 12 | 44,088 | 18,222 |
| 62.72.32.156:443 | 2 | 10,060 | 14,902 |

About 4.3 MB left the host toward the C2 server, around 15 times more than it received, in roughly 30 seconds. This is consistent with an infostealer uploading stolen data. Because the traffic is encrypted, the content cannot be confirmed from network data alone.

## Recommendations
1. Isolate 10.1.21.58 from the network and reimage it; do not trust cleanup of an infostealer infection.
2. Reset every password used on that host (browser-saved passwords included) and revoke active sessions and tokens for its users.
3. Block whitepepper.su, whooptm.cyou, 153.92.1.49 and 62.72.32.156 at DNS, proxy and firewall, and search for other hosts that contacted them.
4. Review how the malware arrived (email, download, malvertising) to stop reinfection.

## Lessons learned
- **Schema gap found during this investigation:** the custom table was created from a sample without TLS events, so the ingestion rule silently dropped the TLS fields. The C2 domain is missing for the TLS SNI alerts (the empty value in DET-04). Validate the table schema against every event type before trusting ingestion.
- The exercise publication date (Jan 31) is not the traffic date (Jan 27): verify dates in the data.
- Field names that match KQL keywords (e.g. "queries") need bracket notation in Log Analytics.
