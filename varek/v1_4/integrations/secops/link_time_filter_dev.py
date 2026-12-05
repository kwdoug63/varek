import json, os, subprocess, sys, urllib.error, urllib.request
# Links a dashboard's global time filter to every chart on it (filter chartIds, chart filtersIds), as an export
# of one of Google's own dashboards has them: added through addChart, the charts were left out, so the
# dashboard's time range didn't reach them. Reads the dashboard first; changes it only with --apply.
P, R, C = os.environ["SECOPS_PROJECT"], os.environ["SECOPS_REGION"], os.environ["SECOPS_CUSTOMER_ID"]
DASH = sys.argv[1]
apply = "--apply" in sys.argv
URL = f"https://{R}-chronicle.googleapis.com/v1alpha/projects/{P}/locations/{R}/instances/{C}/nativeDashboards/{DASH}"
tok = subprocess.run(["gcloud", "auth", "print-access-token"], capture_output=True, text=True, check=True).stdout.strip()
def call(method, url, body=None):
    req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(), method=method, headers={
        "Authorization": "Bearer " + tok, "Content-Type": "application/json", "x-app-name": "VAREK", "User-Agent": "VAREK varek-secops"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r: return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        t = e.read().decode()
        try: return e.code, json.loads(t)
        except ValueError: return e.code, {"raw": t[:2000]}
st, d = call("GET", URL + "?view=NATIVE_DASHBOARD_VIEW_FULL")
print("get: HTTP", st, d.get("displayName") if st == 200 else json.dumps(d)[:2000])
if st != 200: sys.exit(1)
defn = d.get("definition", {})
charts, filters = defn.get("charts", []), defn.get("filters", [])
ids = [c["dashboardChart"].split("/")[-1] for c in charts]
print("charts:", len(charts), "| filters:", [(f.get("id"), len(f.get("chartIds", []))) for f in filters],
      "| charts' filtersIds:", sorted({tuple(c.get("filtersIds", [])) for c in charts}))
time = [f for f in filters if f.get("id") == "GlobalTimeFilter"]
if len(time) != 1 or len(charts) != 8: print("link-time-filter: NOT the expected dashboard; nothing changed"); sys.exit(1)
time[0]["chartIds"] = ids
for c in charts:
    c["filtersIds"] = sorted(set(c.get("filtersIds", [])) | {"GlobalTimeFilter"})
body = {"definition": {"filters": filters, "charts": charts}, "etag": d.get("etag", "")}
if not apply:
    print("planned: GlobalTimeFilter chartIds ->", len(ids), "charts; each chart's filtersIds -> GlobalTimeFilter")
    print("link-time-filter: DRY (nothing sent; add --apply to change it)"); sys.exit(0)
st, res = call("PATCH", URL + "?updateMask=definition.filters,definition.charts", body)
print("patch: HTTP", st, "" if st == 200 else json.dumps(res)[:2000])
if st != 200: sys.exit(1)
st, d = call("GET", URL + "?view=NATIVE_DASHBOARD_VIEW_FULL")
defn = d.get("definition", {})
print("after: filters:", [(f.get("id"), len(f.get("chartIds", []))) for f in defn.get("filters", [])],
      "| charts' filtersIds:", sorted({tuple(c.get("filtersIds", [])) for c in defn.get("charts", [])}))
print("link-time-filter: PASS")
