import json, subprocess, sys, urllib.error, urllib.parse, urllib.request
import os
P, R, C = os.environ["SECOPS_PROJECT"], os.environ["SECOPS_REGION"], os.environ["SECOPS_CUSTOMER_ID"]
BASE = f"https://{R}-chronicle.googleapis.com/v1alpha"
INST = f"projects/{P}/locations/{R}/instances/{C}"
dry = "--dry" in sys.argv
d = json.load(open([a for a in sys.argv[1:] if a != "--dry"][0]))["dashboards"][0]
dash, charts, queries = d["dashboard"], {c["name"]: c for c in d["dashboardCharts"]}, {q["name"]: q for q in d["dashboardQueries"]}
tok = "" if dry else subprocess.run(["gcloud", "auth", "print-access-token"], capture_output=True, text=True, check=True).stdout.strip()
def call(path, body):
    if dry:
        print("POST", path); print(json.dumps(body)[:400]); return 200, {"name": INST + "/nativeDashboards/DRY"}
    req = urllib.request.Request(f"{BASE}/{path}", data=json.dumps(body).encode(), method="POST", headers={
        "Authorization": "Bearer " + tok, "Content-Type": "application/json", "x-app-name": "VAREK", "User-Agent": "VAREK varek-secops"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r: return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        t = e.read().decode()
        try: return e.code, json.loads(t)
        except ValueError: return e.code, {"raw": t[:2000]}
flt = [{k: v for k, v in f.items() if k != "chartIds"} for f in dash["definition"]["filters"]]
st, res = call(f"{INST}/nativeDashboards", {"displayName": dash["displayName"], "description": dash["description"],
    "access": dash["access"], "type": dash["type"], "definition": {"filters": flt}})
print("create: HTTP", st, res.get("name") or json.dumps(res)[:2000])
if st != 200: sys.exit(1)
name = res["name"] if res["name"].startswith("projects/") else f"{INST}/nativeDashboards/{res['name']}"
bad = 0
for lay in dash["definition"]["charts"]:
    c = charts[lay["dashboardChart"]]; q = queries[c["chartDatasource"]["dashboardQuery"]]
    st, res = call(f"{name}:addChart", {
        "dashboardChart": {"displayName": c["displayName"], "description": c["description"], "tileType": c["tileType"],
                           "chartDatasource": {"dataSources": c["chartDatasource"]["dataSources"]}, "visualization": c["visualization"]},
        "chartLayout": lay["chartLayout"], "dashboardQuery": {"query": q["query"], "input": q["input"]}})
    ok = st == 200
    bad += not ok
    print(f"chart {c['displayName']!r}: HTTP {st}" + ("" if ok else " " + json.dumps(res)[:1500]))
print("varek-dash-create:", "PASS" if not bad else f"{bad} chart(s) refused")
