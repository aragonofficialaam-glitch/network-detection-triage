import csv, json, os, random
from collections import defaultdict, Counter

D = os.path.expanduser("~/ndt/data")
random.seed(42)
rows = list(csv.DictReader(open(os.path.join(D, "labels.csv"))))
EDGE = {"2071744", "2033355"}

non_tp = [r for r in rows if r["label"] != "TP"]
seen, tp_unique = set(), []
for r in rows:
    if r["label"] == "TP" and r["sid"] not in seen:
        seen.add(r["sid"])
        tp_unique.append(r)

def fam(sig):
    p = sig.split()
    return p[0] if p[0] == "SURICATA" else " ".join(p[:2])

by = defaultdict(list)
for r in tp_unique:
    by[fam(r["signature"])].append(r)
for k in by:
    random.shuffle(by[k])

TARGET = 60
tp_sel = []
fams = sorted(by, key=lambda k: -len(by[k]))
while len(tp_sel) < TARGET and any(by[k] for k in fams):
    for k in fams:
        if by[k] and len(tp_sel) < TARGET:
            tp_sel.append(by[k].pop())

ev = non_tp + tp_sel
for r in ev:
    r["edge_case"] = "yes" if r["sid"] in EDGE else ""
ev.sort(key=lambda r: r["id"])

with open(os.path.join(D, "eval_set.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(ev[0].keys()))
    w.writeheader()
    w.writerows(ev)

ids = {r["id"] for r in ev}
with open(os.path.join(D, "dataset.jsonl")) as fi, open(os.path.join(D, "eval_dataset.jsonl"), "w") as fo:
    for line in fi:
        if json.loads(line)["id"] in ids:
            fo.write(line)

print("Eval set:", len(ev), "rows")
print("By label:", dict(Counter(r["label"] for r in ev)))
print("TP families:", dict(Counter(fam(r["signature"]) for r in tp_sel)))

sample = random.sample(tp_sel, 5) + random.sample(non_tp, 5)
random.shuffle(sample)
key = []
print("\n===== QUIZ: classify each alert as TP / BP / FP =====")
for i, r in enumerate(sample, 1):
    print("\n{}) {} -> {}:{}  [{}]".format(i, r["src_ip"], r["dest_ip"], r["dest_port"], r["category"]))
    print("   SIG: " + r["signature"][:90])
    if r["context"]:
        print("   CTX: " + r["context"][:110])
    key.append("{}) {} {} - {}".format(i, r["id"], r["label"], r["label_reason"]))
open(os.path.join(D, "review_key.txt"), "w").write("\n".join(key) + "\n")
