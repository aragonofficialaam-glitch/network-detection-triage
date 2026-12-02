import csv, json, os, sys

D = os.path.expanduser("~/ndt")
a_file = sys.argv[1] if len(sys.argv) > 1 else os.path.join(D, "results", "triage_qwen2.5_7b_v2.jsonl")
b_file = sys.argv[2] if len(sys.argv) > 2 else os.path.join(D, "results", "triage_llama3.1_8b_v2.jsonl")
truth = {r["id"]: r for r in csv.DictReader(open(os.path.join(D, "data", "eval_set.csv")))}

def load(f):
    out = {}
    for l in open(f):
        o = json.loads(l)
        out[o["id"]] = o
    return out

def esc(p):
    return bool(p["output"].get("escalate")) if p["valid"] else True

def is_tp(i):
    return truth[i]["label"] == "TP"

A, B = load(a_file), load(b_file)
ids = [i for i in truth if i in A and i in B]
auto_esc = [i for i in ids if esc(A[i]) and esc(B[i])]
auto_close = [i for i in ids if not esc(A[i]) and not esc(B[i])]
review = [i for i in ids if esc(A[i]) != esc(B[i])]
human = len(auto_esc) + len(review)

print("Model A:", os.path.basename(a_file), "| Model B:", os.path.basename(b_file))
print("Total alerts:", len(ids))
print("Both escalate  -> escalated:     {:>3}  (real attacks: {}, benign: {})".format(
    len(auto_esc), sum(1 for i in auto_esc if is_tp(i)), sum(1 for i in auto_esc if not is_tp(i))))
print("Both close     -> auto-closed:   {:>3}  (MISSED ATTACKS: {})".format(
    len(auto_close), sum(1 for i in auto_close if is_tp(i))))
print("Disagreement   -> human review:  {:>3}  (real attacks: {}, benign: {})".format(
    len(review), sum(1 for i in review if is_tp(i)), sum(1 for i in review if not is_tp(i))))
print("Alerts a human must look at: {} of {} ({:.0%} less work than escalating everything)".format(
    human, len(ids), 1 - human / len(ids)))
print("\n=== Sent to human review ===")
for i in review:
    print("{} [{}] {} | A: {} | B: {}".format(i, truth[i]["label"], truth[i]["signature"][:55],
                                              A[i]["output"].get("verdict"), B[i]["output"].get("verdict")))
