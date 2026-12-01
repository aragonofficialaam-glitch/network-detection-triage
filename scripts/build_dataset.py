import json, csv, os
from collections import OrderedDict, Counter

D = os.path.expanduser("~/ndt/data")
SOURCES = [
    ("tests_20261124.json", "r0_tests"),
    ("attack_window_20261124.json", "r1_attack"),
    ("round2_20261126.json", "r2_attack"),
    ("benign_20261126.json", "r3_benign"),
    ("benign2_20261126.json", "r4_benign"),
]
KALI = "10.10.10.6"
SENSOR = "10.10.10.10"
BP_SIDS = {
    9000001: "Lab test rule (own User-Agent)",
    2100498: "Lab test via httpbin echo, no command executed",
    2013504: "Own apt package management",
    2034636: "Own Python web server banner (later suppressed)",
}

def ctx(a):
    parts = []
    h = a.get("http") or {}
    if h:
        parts.append('http {} {}{} ua="{}" status={}'.format(
            h.get("http_method", ""), h.get("hostname", ""), h.get("url", ""),
            h.get("http_user_agent", ""), h.get("status", "")))
    d = a.get("dns") or {}
    if d:
        q = d.get("queries") or []
        rr = q[0].get("rrname") if q else d.get("rrname")
        if rr:
            parts.append("dns " + str(rr))
    t = a.get("tls") or {}
    if t.get("sni"):
        parts.append("tls sni=" + t["sni"])
    return " | ".join(parts)[:300]

def label(a):
    sid = a["alert"]["signature_id"]
    src, dst = a.get("src_ip"), a.get("dest_ip")
    if sid in BP_SIDS:
        return "BP", BP_SIDS[sid]
    if KALI in (src, dst):
        return "TP", "Traffic from/to attacker host (Kali) during attack window"
    if SENSOR in (src, dst):
        if 2200000 <= sid < 2300000:
            return "FP", "Protocol anomaly on legitimate traffic"
        return "BP", "Legitimate user/admin activity generated in lab"
    return "REVIEW", "Needs manual review"

groups = OrderedDict()
for fname, rnd in SOURCES:
    p = os.path.join(D, fname)
    if not os.path.exists(p):
        print("MISSING:", p)
        continue
    for line in open(p):
        try:
            a = json.loads(line)
        except Exception:
            continue
        if a.get("event_type") != "alert":
            continue
        k = (rnd, a.get("src_ip"), a["alert"]["signature_id"])
        if k in groups:
            groups[k]["count"] += 1
        else:
            groups[k] = {"count": 1, "sample": a, "round": rnd}

rows = []
with open(os.path.join(D, "dataset.jsonl"), "w") as fj:
    for i, (k, g) in enumerate(groups.items(), 1):
        a = g["sample"]
        al = a["alert"]
        lab, why = label(a)
        aid = "A{:03d}".format(i)
        rows.append({
            "id": aid, "round": g["round"], "first_ts": a.get("timestamp"),
            "count": g["count"], "src_ip": a.get("src_ip"), "dest_ip": a.get("dest_ip"),
            "dest_port": a.get("dest_port"), "sid": al["signature_id"],
            "signature": al["signature"], "category": al.get("category", ""),
            "severity": al.get("severity", ""), "context": ctx(a),
            "label": lab, "label_reason": why,
        })
        fj.write(json.dumps({"id": aid, "count": g["count"], "alert": a}) + "\n")

with open(os.path.join(D, "labels.csv"), "w", newline="") as fc:
    w = csv.DictWriter(fc, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)

print("Total rows:", len(rows))
print("By label:", dict(Counter(r["label"] for r in rows)))
print("By round:", dict(Counter(r["round"] for r in rows)))
print("\nNon-TP rows:")
for r in rows:
    if r["label"] != "TP":
        print(r["id"], r["label"], r["sid"], r["signature"][:70])
