import csv, json, os, sys

D = os.path.expanduser("~/ndt")
a_file = sys.argv[1] if len(sys.argv) > 1 else os.path.join(D, "results", "triage_qwen2.5_7b_v1.jsonl")
b_file = sys.argv[2] if len(sys.argv) > 2 else os.path.join(D, "results", "triage_qwen2.5_7b_v2.jsonl")
truth = {r["id"]: r for r in csv.DictReader(open(os.path.join(D, "data", "eval_set.csv")))}

def load(f):
    out = {}
    for l in open(f):
        o = json.loads(l)
        out[o["id"]] = o
    return out

def esc(p):
    return bool(p["output"].get("escalate")) if p["valid"] else True

A, B = load(a_file), load(b_file)
ids = [i for i in truth if i in A and i in B]
fixed, regressed = [], []
for i in ids:
    t = truth[i]["label"] == "TP"
    ra, rb = esc(A[i]) == t, esc(B[i]) == t
    if not ra and rb:
        fixed.append(i)
    if ra and not rb:
        regressed.append(i)

print("A:", os.path.basename(a_file), "| B:", os.path.basename(b_file))
print("Correct A: {} / {} | Correct B: {} / {}".format(
    sum(1 for i in ids if esc(A[i]) == (truth[i]["label"] == "TP")), len(ids),
    sum(1 for i in ids if esc(B[i]) == (truth[i]["label"] == "TP")), len(ids)))
for title, lst in [("FIXED by B", fixed), ("REGRESSED in B", regressed)]:
    print("\n=== {} ({}) ===".format(title, len(lst)))
    for i in lst:
        o = B[i]["output"]
        print("{} [{}] {} | B says {} | {}".format(i, truth[i]["label"], truth[i]["signature"][:50],
                                                  o.get("verdict"), str(o.get("reasoning", ""))[:110]))
