import json, os, sys, time
from azure.identity import DeviceCodeCredential, InteractiveBrowserCredential
from azure.monitor.ingestion import LogsIngestionClient

ENDPOINT = "https://dce-ndt-k7cb.canadacentral-1.ingest.monitor.azure.com"
RULE_ID = "dcr-33aaaa833ed14afdadba372de9bd5b88"
STREAM = "Custom-SuricataEve_CL"
TENANT = "53c2e497-4777-481b-8736-a1a176df5c02"
KEEP = ["timestamp", "event_type", "src_ip", "src_port", "dest_ip", "dest_port", "proto",
        "app_proto", "direction", "flow_id", "alert", "flow", "http", "dns", "tls"]
D = os.path.expanduser("~/ndt/export")
FILES = os.environ.get("FILES", "suricata_eve.json,suricata_patch_r1.json").split(",")

rows = []
for f in FILES:
    for line in open(os.path.join(D, f)):
        try:
            e = json.loads(line)
        except Exception:
            continue
        if e.get("event_type") in ("alert", "flow"):
            rows.append({k: e[k] for k in KEEP if k in e})
print("Rows available:", len(rows), flush=True)
skip = int(os.environ.get("SKIP", "0"))
rows = rows[skip:]
print("Skipping first:", skip, flush=True)

limit = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 0
if limit:
    rows = rows[:limit]
print("Rows to upload now:", len(rows), flush=True)

if "--browser" in sys.argv:
    cred = InteractiveBrowserCredential(tenant_id=TENANT)
else:
    cred = DeviceCodeCredential(tenant_id=TENANT)
client = LogsIngestionClient(endpoint=ENDPOINT, credential=cred, logging_enable=False)

failed = {"n": 0}
def on_error(err):
    failed["n"] += len(err.failed_logs)
    print("Batch error:", str(err.error)[:300], flush=True)

t0 = time.time()
client.upload(rule_id=RULE_ID, stream_name=STREAM, logs=rows, on_error=on_error)
print("Done in {}s | sent: {} | failed: {}".format(round(time.time() - t0), len(rows), failed["n"]), flush=True)
