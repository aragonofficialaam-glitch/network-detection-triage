import csv, json, os, sys, statistics
from collections import Counter

D = os.path.expanduser("~/ndt")
res_file = sys.argv[1] if len(sys.argv) > 1 else os.path.join(D, "results", "triage_qwen2.5_7b_v1.jsonl")
truth = {r["id"]: r for r in csv.DictReader(open(os.path.join(D, "data", "eval_set.csv")))}
preds = {}
for l in open(res_file):
    o = json.loads(l)
    preds[o["id"]] = o

ids = [i for i in truth if i in preds]
missing = [i for i in truth if i not in preds]

def binm(pairs):
    tp = sum(1 for t, p in pairs if t and p)
    fp = sum(1 for t, p in pairs if not t and p)
    fn = sum(1 for t, p in pairs if t and not p)
    tn = sum(1 for t, p in pairs if not t and not p)
    prec = tp / (tp + fp) if tp + fp else 0
    rec = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(prec, 3), "recall": round(rec, 3), "f1": round(f1, 3),
            "accuracy": round((tp + tn) / len(pairs), 3) if pairs else 0,
            "false_positive_rate": round(fp / (fp + tn), 3) if fp + tn else 0}

def is_tp(i):
    return truth[i]["label"] == "TP"

def llm_esc(i):
    p = preds[i]
    return bool(p["output"].get("escalate")) if p["valid"] else True

def sev_esc(i):
    s = truth[i]["severity"]
    return s.isdigit() and int(s) <= 2

llm = binm([(is_tp(i), llm_esc(i)) for i in ids])
base_all = binm([(is_tp(i), True) for i in ids])
base_sev = binm([(is_tp(i), sev_esc(i)) for i in ids])

print("Results file:", os.path.basename(res_file))
print("Evaluated: {} / {} | missing: {} | invalid outputs: {}".format(
    len(ids), len(truth), len(missing), sum(1 for i in ids if not preds[i]["valid"])))
print("\n=== ESCALATE vs CLOSE (positive = real attack) ===")
print("{:<26}{:>6}{:>6}{:>6}{:>6}{:>10}{:>8}{:>7}{:>7}".format("Method", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1", "FPR"))
for name, m in [("LLM triage", llm), ("Baseline: escalate all", base_all), ("Baseline: rule sev<=2", base_sev)]:
    print("{:<26}{:>6}{:>6}{:>6}{:>6}{:>10}{:>8}{:>7}{:>7}".format(
        name, m["tp"], m["fp"], m["fn"], m["tn"], m["precision"], m["recall"], m["f1"], m["false_positive_rate"]))

print("\n=== 3-CLASS CONFUSION (rows = truth, cols = LLM verdict) ===")
cols = ["TP", "BP", "FP", "INVALID"]
cm = Counter((truth[i]["label"], preds[i]["output"].get("verdict", "INVALID") if preds[i]["valid"] else "INVALID") for i in ids)
print("{:<8}".format("") + "".join("{:>9}".format(c) for c in cols))
for t in ["TP", "BP", "FP"]:
    print("{:<8}".format(t) + "".join("{:>9}".format(cm.get((t, c), 0)) for c in cols))

def show(title, cond):
    rows = [i for i in ids if cond(i)]
    print("\n=== {} ({}) ===".format(title, len(rows)))
    for i in rows:
        r, o = truth[i], preds[i]["output"]
        print("{} [{}] {} | {}".format(i, r["label"], r["sid"], r["signature"][:60]))
        print("     LLM: {} esc={} conf={} | {}".format(o.get("verdict"), o.get("escalate"), o.get("confidence"), str(o.get("reasoning", ""))[:140]))

show("MISSED ATTACKS - false negatives", lambda i: is_tp(i) and not llm_esc(i))
show("OVER-ESCALATIONS - false positives", lambda i: (not is_tp(i)) and llm_esc(i))
show("EDGE CASES", lambda i: truth[i].get("edge_case") == "yes")

secs = [preds[i]["seconds"] for i in ids]
flags = Counter(f for i in ids for f in preds[i].get("flags", []))
print("\nMedian seconds per alert: {} | Flags: {}".format(statistics.median(secs) if secs else 0, dict(flags)))

out = os.path.join(D, "results", "metrics_" + os.path.basename(res_file).replace(".jsonl", ".json"))
json.dump({"llm": llm, "baseline_escalate_all": base_all, "baseline_rule_severity": base_sev,
           "confusion_3class": {"{}->{}".format(k[0], k[1]): v for k, v in cm.items()},
           "evaluated": len(ids), "missing": missing}, open(out, "w"), indent=2)
print("Saved:", out)
