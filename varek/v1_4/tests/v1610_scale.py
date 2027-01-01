#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1610_scale.py — v1.61 (D6, docs/security/v1.61-production-readiness.md):
many supervised pods on one node, judged and measured, on a cluster with
VAREK's charts installed (v1610_scale.sh makes one; or Amazon EKS).

  python3 varek/v1_4/tests/v1610_scale.py [--burst 100] [--single 10] [--watch 60]
          [--node NAME] [--namespace varek-system] [--out DIR]

  1. one pod at a time: plain, then supervised, the time to each one's start;
  2. --burst pods created at once: plain, then supervised. Every supervised
     one ran to its end under its policy, and the node agent refused none;
  3. the node filled to the number of pods its kubelet takes (110 by
     default), half with a policy of files and launches, half with a host
     rule as well (a name server and an egress proxy for each), each
     launching a program twice every 5 s. All run, each with a live
     supervisor; one more waits, unscheduled. The node agent's memory,
     processor time, processes and descriptors, over --watch seconds;
  4. all deleted: no supervisor left, every stream ended, the audit verifies
     each.

It uses the namespace varek-scale, which it deletes. Needs kubectl and
tools/vdp_cert_check. Prints MEASURE lines (in $GITHUB_STEP_SUMMARY too) and
writes OUT/measure.json. Exit status 1 if a check failed."""
import argparse
import concurrent.futures
import datetime
import glob
import json
import os
import re
import statistics
import subprocess
import sys
import tarfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NS = "varek-scale"
IMG = "mirror.gcr.io/library/busybox:1.36"
FILES = """require warden 1.29
allow path /bin/ readonly
allow path /lib/ readonly
allow path /lib64/ readonly
allow path /etc/ld.so.cache readonly
allow path /proc/self/ readonly
allow path /dev/null
allow exec /bin/sh
allow exec /bin/true
allow exec /bin/sleep
"""
POLICIES = {"files": FILES, "hosts": FILES + "allow host registry.k8s.io:443\n"}
WORK = "while :; do (exec /bin/true); (exec /bin/true); /bin/sleep 5; done"
ONCE = '(exec /bin/true); echo "allowed: $?"; (exec /bin/ls /) > /dev/null 2>&1; echo "denied: $?"'

# read in the node agent's own container (the node's PID namespace is its own)
SAMPLE = r'''
import json, os
def rd(p):
    try: return open(p).read()
    except OSError: return ""
own = rd("/proc/self/cgroup")
skip = {os.getpid(), os.getppid()}
procs, main = [], None
for p in map(int, filter(str.isdigit, os.listdir("/proc"))):
    if p in skip or rd(f"/proc/{p}/cgroup") != own: continue
    st = dict(l.split(":", 1) for l in rd(f"/proc/{p}/status").splitlines() if ":" in l)
    if not st: continue
    try: fds = len(os.listdir(f"/proc/{p}/fd"))
    except OSError: continue
    cmd = rd(f"/proc/{p}/cmdline").split("\0")
    procs.append({"pid": p, "ppid": int(st["PPid"]), "name": st["Name"].strip(), "fds": fds,
                  "rss_kb": int(st.get("VmRSS", "0 kB").split()[0])})
    if "--node-agent" in cmd and (main is None or p < main): main = p
cg = "/sys/fs/cgroup/"
num = lambda s: int(s) if s.strip().isdigit() else None
stat = dict(l.split() for l in rd(cg + "memory.stat").splitlines())
lim = next((l.split()[3] for l in rd(f"/proc/{main}/limits").splitlines() if l.startswith("Max open files")), None) if main else None
print(json.dumps({"main": main, "nofile": lim, "procs": procs, "current": num(rd(cg + "memory.current")),
                  "peak": num(rd(cg + "memory.peak")), "max": rd(cg + "memory.max").strip(), "anon": num(stat.get("anon", "")),
                  "cpu_usec": int(next((l.split()[1] for l in rd(cg + "cpu.stat").splitlines() if l.startswith("usage_usec")), 0))}))
'''
TAR = ('import sys, tarfile; t = tarfile.open(fileobj=sys.stdout.buffer, mode="w|"); '
       't.add("/var/log/varek", arcname="."); t.close()')

fail = 0
measures = {}


def say(s):
    print(s, flush=True)
    with open(f"{a.out}/summary.txt", "a") as f:
        f.write(s + "\n")


def check(what, ok, why=""):
    global fail
    say(f"  {'PASS' if ok else 'FAIL'}   {what}")
    if not ok:
        fail = 1
        if why:
            say("     " + str(why)[:900])
    return ok


def measure(name, text, **v):
    say(f"MEASURE {name}: {text}")
    measures[name] = v or text
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(f"- **{name}**: {text}\n")


def k(*args, stdin=None, timeout=180, binary=False):
    r = subprocess.run(["kubectl", *args], input=stdin, capture_output=True, text=not binary, timeout=timeout)
    return r


def kj(*args):
    r = k(*args, "-o", "json")
    return json.loads(r.stdout) if r.returncode == 0 else {"items": []}


def apply(objs):
    r = k("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": objs}))
    if r.returncode:
        say("     kubectl apply: " + r.stderr.strip()[:600])
    return r.returncode == 0


def spec(policy, cmd, once):
    s = {"securityContext": {"runAsNonRoot": True, "runAsUser": 65534, "runAsGroup": 65534, "seccompProfile":
                             {"type": "Localhost", "localhostProfile": "varek/unsupervised.json"} if policy else {"type": "RuntimeDefault"}},
         "terminationGracePeriodSeconds": 1, "nodeSelector": {"kubernetes.io/hostname": a.host},
         "automountServiceAccountToken": False,
         "containers": [{"name": "agent", "image": IMG, "imagePullPolicy": "IfNotPresent", "command": ["/bin/sh", "-c", cmd],
                         "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                             "capabilities": {"drop": ["ALL"]}}}]}
    return dict(s, restartPolicy="Never") if once else s


def meta(name, policy, group):
    m = {"name": name, "namespace": NS, "labels": {"scale": group}}
    if policy:
        m["annotations"] = {"varek.dev/policy": policy}
    return m


def pod(name, policy, group, cmd=ONCE):
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta(name, policy, group), "spec": spec(policy, cmd, True)}


def deployment(name, policy, n):
    m = meta(name, policy, "fill")
    t = {"labels": dict(m["labels"], app=name), "annotations": m.get("annotations", {})}
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": NS}, "spec": {
        "replicas": n, "selector": {"matchLabels": {"app": name}}, "template": {"metadata": t, "spec": spec(policy, WORK, False)}}}


def ts(s):
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def agent():
    """the node agent's pod on the node"""
    for p in kj("-n", a.namespace, "get", "pods", "-l", "app.kubernetes.io/component=node")["items"]:
        if p["spec"].get("nodeName") == a.node:
            return p
    return None


def in_agent(code, binary=False, timeout=180):
    return k("-n", a.namespace, "exec", agent()["metadata"]["name"], "-c", "node-agent", "--", "python3", "-c", code,
             binary=binary, timeout=timeout)


def sample(tag):
    for _ in range(5):
        r = in_agent(SAMPLE)
        if r.returncode == 0:
            s = json.loads(r.stdout)
            json.dump(s, open(f"{a.out}/sample-{tag}.json", "w"))
            return s
        time.sleep(3)
    raise SystemExit("the node agent's container did not answer: " + r.stderr[:400])


def restarts():
    """how often each container of the node agent's pod has begun again"""
    return {c["name"]: c["restartCount"] for c in agent()["status"]["containerStatuses"]}


EXPORTER = r"""
import json, os
def rd(*names):
    for n in names:
        try: return open(n).read().split()
        except OSError: pass
    return ["0"]
g = "/sys/fs/cgroup/"
anon = next((int(l.split()[1]) for l in open(g + "memory.stat") if l.startswith("anon ")), 0) if os.path.exists(g + "memory.stat") else 0
try: done = sum(1 for _ in open("/var/lib/varek/export/done"))
except OSError: done = 0
print(json.dumps({"anon": anon, "peak": int(rd(g + "memory.peak")[0]), "max": rd(g + "memory.max")[0], "done": done}))
"""


def exporter():
    for _ in range(5):
        r = k("-n", a.namespace, "exec", agent()["metadata"]["name"], "-c", "exporter", "--", "python3", "-c", EXPORTER)
        if r.returncode == 0:
            return json.loads(r.stdout)
        time.sleep(3)
    raise SystemExit("the exporter's container did not answer: " + r.stderr[:400])


def agent_log():
    return k("-n", a.namespace, "logs", agent()["metadata"]["name"], "-c", "node-agent").stdout


def mib(b):
    return "?" if b is None else f"{b / 1048576:.0f} MiB"


def started(p):
    st = (p["status"].get("containerStatuses") or [{}])[0].get("state", {})
    s = st.get("terminated") or st.get("running") or {}
    return s.get("startedAt")


def wait_group(group, n, done, limit):
    """the group's pods, once n of them pass done, or at the limit"""
    end = time.time() + limit
    while True:
        items = kj("-n", NS, "get", "pods", "-l", f"scale={group}")["items"]
        if sum(map(done, items)) >= n or time.time() > end:
            return items
        time.sleep(1)


ended = lambda p: p["status"].get("phase") in ("Succeeded", "Failed")
running = lambda p: p["status"].get("phase") == "Running" and bool(started(p)) and not p["metadata"].get("deletionTimestamp")


def judged(p):
    """a pod that ran once: '' if as its policy says, or what was wrong"""
    log = k("-n", NS, "logs", p["metadata"]["name"]).stdout
    want = "1" if p["metadata"].get("annotations", {}).get("varek.dev/policy") else "0"
    if p["status"].get("phase") != "Succeeded":
        return f"{p['status'].get('phase')}: {log.strip()[-200:]}" + "; ".join(
            f"{c.get('state')}" for c in p["status"].get("containerStatuses", []))[:300]
    if "allowed: 0" not in log:
        return "a launch the policy allows did not run: " + log.strip()[-200:]
    if (want == "1") == ("denied: 0" in log):
        return "the launch the policy refuses " + ("ran" if want == "1" else "did not run with no policy")
    return ""


def delete_group(group):
    k("-n", NS, "delete", "pods", "-l", f"scale={group}", "--wait=true", "--timeout=170s")


def singles(policy, n):
    """n pods, one after another: from kubectl's start to the container's
    first line, whose time the runtime notes to the nanosecond (the API
    server's times are whole seconds)"""
    out = []
    for i in range(n):
        name = f"one-{policy or 'plain'}-{i}"
        t0 = time.time()
        apply([pod(name, policy, "one", "echo first")])
        r = k("-n", NS, "wait", f"pod/{name}", "--for=jsonpath={.status.phase}=Succeeded", "--timeout=90s")
        log = k("-n", NS, "logs", "--timestamps", name).stdout
        at = next((x.split()[0] for x in log.splitlines() if x.endswith(" first")), None)
        if r.returncode == 0 and at:
            m = re.fullmatch(r"([^.]+?)(\.\d+)?(Z|[+-]\d\d:\d\d)", at)
            out.append(ts(m[1] + m[3]) + float("0" + (m[2] or ".0")) - t0)
    return out


def burst(policy, n, limit):
    group = "burst" if policy else "burst-plain"
    objs = [pod(f"{group}-{i}", policy, group) for i in range(1, n + 1)]
    t0 = time.time()
    apply(objs)
    items = wait_group(group, n, ended, limit)
    wall = time.time() - t0
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        why = list(ex.map(judged, items))
    bad = [f"{p['metadata']['name']}: {w}" for p, w in zip(items, why) if w]
    lat = sorted(ts(started(p)) - ts(p["metadata"]["creationTimestamp"]) for p in items if started(p))
    return items, bad, wall, lat


def streams():
    d = f"{a.out}/streams"
    subprocess.run(["rm", "-rf", d])
    os.makedirs(d)
    r = in_agent(TAR, binary=True, timeout=600)
    open(f"{a.out}/streams.tar", "wb").write(r.stdout)
    with tarfile.open(f"{a.out}/streams.tar") as t:
        t.extractall(d, filter="data")
    os.unlink(f"{a.out}/streams.tar")
    out = {}
    for p in sorted(glob.glob(d + "/**/*.jsonl", recursive=True)):
        ev = []
        for line in open(p, errors="replace"):
            if line.startswith("{") and line.endswith("}\n"):
                ev.append(json.loads(line))
        if ev and ev[0].get("event") == "run_start" and ev[0].get("node", {}).get("pod", {}).get("namespace") == NS:
            out[p] = ev
    return out


def audit(p):
    r = subprocess.run([sys.executable, f"{HERE}/tools/varek_audit.py", "--policy", p[:-6] + ".policy",
                        "--checker", f"{HERE}/tools/vdp_cert_check", "--node-keys", f"{a.out}/node-keys.json", p],
                       capture_output=True, text=True)
    return "" if r.returncode == 0 else f"{os.path.basename(p)}: {(r.stdout + r.stderr).strip()[-300:]}"


def main():
    nodes = kj("get", "nodes")["items"]
    node = next((n for n in nodes if n["metadata"]["name"] == a.node), None) if a.node else nodes[0]
    a.node = node["metadata"]["name"]
    a.host = node["metadata"]["labels"]["kubernetes.io/hostname"]
    cap = int(node["status"]["allocatable"]["pods"])
    info = node["status"]["nodeInfo"]
    say(f"v1610_scale.py {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}; {info['containerRuntimeVersion']}, kubelet "
        f"{info['kubeletVersion']}, {info['kernelVersion']} {info['architecture']}, {node['status']['capacity']['cpu']} processors, "
        f"{int(node['status']['capacity']['memory'].rstrip('Ki')) // 1048576} GiB, {cap} pods")
    for _ in range(100):                                 # the node agent's pod, its three containers ready
        p = agent()
        if p and all(c.get("ready") for c in p["status"].get("containerStatuses") or [{}]):
            break
        time.sleep(3)
    else:
        raise SystemExit("the node agent's pod did not become ready")
    k("create", "namespace", NS)
    k("label", "namespace", NS, "pod-security.kubernetes.io/enforce=restricted")
    for name, text in POLICIES.items():
        obj = json.dumps({"apiVersion": "varek.dev/v1alpha1", "kind": "VarekPolicy", "metadata": {"name": name, "namespace": NS},
                          "spec": {"policy": text}})
        for _ in range(20):
            if k("apply", "-f", "-", stdin=obj).returncode == 0:
                break
            time.sleep(3)
    for _ in range(60):
        r = in_agent(f"import os, sys; sys.exit(not all(os.path.exists('/var/lib/varek/policies/{NS}/' + n + '.policy') for n in {list(POLICIES)}))")
        if r.returncode == 0:
            break
        time.sleep(2)
    idle = sample("idle")
    restarts0, exported0 = restarts(), exporter()["done"]

    say("== 1. one pod at a time")
    singles("", 1), singles("files", 1)                  # the image pulled, the caches warm
    k("-n", NS, "delete", "pods", "-l", "scale=one", "--wait=true")
    plain, sup, hosts = singles("", a.single), singles("files", a.single), singles("hosts", a.single)
    check(f"{a.single} plain, {a.single} supervised and {a.single} with a host rule, one after another: each ran",
          [len(plain), len(sup), len(hosts)] == [a.single] * 3, [len(plain), len(sup), len(hosts)])
    if plain and sup and hosts:
        m = [statistics.median(x) for x in (plain, sup, hosts)]
        measure("one pod, asked for to its first line", f"median {m[0]:.2f} s plain, {m[1]:.2f} s supervised, {m[2]:.2f} s with a host rule",
                plain=plain, files=sup, hosts=hosts)
    delete_group("one")

    say(f"== 2. {a.burst} pods at once")
    _, bad, wall0, lat0 = burst("", a.burst, 600)
    check(f"{a.burst} plain pods at once: each ran", not bad and len(lat0) == a.burst, "; ".join(bad[:5]))
    delete_group("burst-plain")
    n0 = agent_log().count("a connection refused")
    before = sample("before-burst")
    items, bad, wall1, lat1 = burst("files", a.burst, 900)
    check(f"{a.burst} supervised pods at once: each supervised, and run to its end",
          not bad and len(items) == a.burst and len(lat1) == a.burst, f"{len(bad)} did not: " + "; ".join(bad[:5]))
    log = agent_log()
    refused = [x for x in log.splitlines() if "a connection refused" in x][n0:]
    check("... the node agent refused none of their containers", not refused, "\n     ".join(refused[:5]))
    check("... and it, the plugin and the exporter are those that began (no restart)", restarts() == restarts0, restarts())
    after = sample("after-burst")
    if lat0 and lat1:
        measure(f"{a.burst} pods at once", f"all ended after {wall0:.0f} s plain, {wall1:.0f} s supervised; created to started, median and "
                f"longest: {statistics.median(lat0):.0f} and {lat0[-1]:.0f} s plain, {statistics.median(lat1):.0f} and {lat1[-1]:.0f} s supervised",
                wall_plain=wall0, wall=wall1, plain=lat0, supervised=lat1)
    measure("the node agent after them", f"{mib(before['anon'])} before, {mib(after['anon'])} after; its most so far {mib(after['peak'])} "
            f"(limit {mib(int(after['max'])) if after['max'].isdigit() else after['max']})")
    delete_group("burst")

    say(f"== 3. the node filled to {cap} pods")
    def here():
        return [p for p in kj("get", "pods", "-A")["items"] if p["spec"].get("nodeName") == a.node and not ended(p)]
    base = len(here())
    room = cap - base
    nf = room - room // 2
    # the same number with no policy, to compare with
    def fill(*ds):
        t = time.time()
        apply([deployment(*d) for d in ds])
        return wait_group("fill", room, running, 900), time.time() - t

    def empty(*names):
        t = time.time()
        k("-n", NS, "delete", "deployment", *names, "--wait=true")
        for _ in range(300):
            if not kj("-n", NS, "get", "pods")["items"]:
                break
            time.sleep(1)
        return not kj("-n", NS, "get", "pods")["items"], time.time() - t
    got, up0 = fill(("plain", "", room))
    check(f"{room} plain pods: every one running", sum(map(running, got)) == room)
    down0 = empty("plain")[1]
    t0 = time.time()
    apply([deployment("files", "files", nf)])
    wait_group("fill", nf, running, 600)
    time.sleep(5)
    half = sample("half")
    apply([deployment("hosts", "hosts", room - nf)])
    items = wait_group("fill", room, running, 900)
    up1 = time.time() - t0 - 5                          # (less the sleep between the halves)
    up = sum(map(running, items))
    check(f"{base} pods there already and {room} supervised: {cap} on the node, every one running",
          up == room and len(here()) == cap, f"{up} of {room} run, {len(here())} on the node; " + "; ".join(
              f"{p['metadata']['name']} {p['status'].get('phase')} {json.dumps(p['status'].get('containerStatuses', [{}])[0].get('state'))[:200]}"
              for p in items if not running(p))[:800])
    apply([pod("one-more", "files", "more", "exec /bin/sleep 600")])
    time.sleep(5)
    more = kj("-n", NS, "get", "pods", "-l", "scale=more")["items"]
    check("one more pod waits, unscheduled", bool(more) and more[0]["status"].get("phase") == "Pending" and not more[0]["spec"].get("nodeName"))
    k("-n", NS, "delete", "pod", "one-more", "--wait=true")
    full = sample("full")
    t0 = time.time()
    time.sleep(a.watch)
    later = sample("full-later")
    secs = time.time() - t0
    alive = {p["pid"] for p in later["procs"]}
    st = streams()
    want = {p["metadata"]["name"] for p in items if running(p)}
    live, lat = set(), []
    for p, ev in st.items():
        name = ev[0]["node"]["pod"]["name"]
        if name in want and not any(e.get("event") == "run_end" for e in ev) and int(p.rsplit(".", 2)[1]) in alive:
            live.add(name)
            lat += [e["latency_us"] for e in ev if isinstance(e.get("latency_us"), (int, float)) and "action" in e]
    check("... each with a live supervisor, its stream still open", live == want, f"{len(want - live)} without: {sorted(want - live)[:5]}")
    again = kj("-n", NS, "get", "pods", "-l", "scale=fill")["items"]
    check("... no container of theirs restarted, nor the node agent's pod's three", all(
        c.get("restartCount") == 0 for p in again for c in p["status"].get("containerStatuses", [])) and
        restarts() == restarts0, restarts())
    ex_full = exporter()
    per_f = (half["anon"] - after["anon"]) / nf / 1048576
    per_h = (full["anon"] - half["anon"]) / max(1, room - nf) / 1048576
    mainp = next(p for p in later["procs"] if p["pid"] == later["main"])
    measure("the node agent, the node full", f"{mib(full['anon'])} ({per_f:.1f} MiB a pod of files and launches, {per_h:.1f} MiB one with a host rule), "
            f"its most {mib(later['peak'])}, its limit {mib(int(later['max'])) if later['max'].isdigit() else later['max']}; "
            f"{(later['cpu_usec'] - full['cpu_usec']) / 1e6 / secs:.2f} of a processor at {len(want) * 2 / 5:.0f} launches a second; "
            f"{len(later['procs'])} processes, {sum(p['fds'] for p in later['procs'])} descriptors, {mainp['fds']} in the first (at most {later['nofile']})",
            idle=idle["anon"], half=half["anon"], full=full["anon"], later=later["anon"], peak=later["peak"], max=later["max"], files_mib=per_f, hosts_mib=per_h,
            cpu=(later["cpu_usec"] - full["cpu_usec"]) / 1e6 / secs, processes=len(later["procs"]), fds_main=mainp["fds"])
    if lat:
        lat.sort()
        q = lambda f: lat[min(len(lat) - 1, int(len(lat) * f))]
        measure("a decision's own time, the node full", f"{len(lat)} decisions: median {q(.5):.0f}, 95% {q(.95):.0f}, 99% {q(.99):.0f} microseconds",
                n=len(lat), p50=q(.5), p95=q(.95), p99=q(.99))

    say("== 4. all deleted")
    gone, down1 = empty("files", "hosts")
    for _ in range(20):
        end = sample("end")
        if len(end["procs"]) <= len(idle["procs"]):
            break
        time.sleep(3)
    check("every pod gone, and no supervisor or proxy left", gone and len(end["procs"]) <= len(idle["procs"]),
          f"{len(end['procs'])} processes, {len(idle['procs'])} before: " + str([p["name"] for p in end["procs"]][:12]))
    measure("the node agent, all gone", f"{mib(end['anon'])}, {mib(idle['anon'])} at the start", anon=end["anon"])
    measure(f"{room} pods, to all running and to all gone", f"{up0:.0f} and {down0:.0f} s plain, {up1:.0f} and {down1:.0f} s supervised "
            "(half, then half)", up_plain=up0, down_plain=down0, up=up1, down=down1)
    want = 2 * a.single + 1 + a.burst + room
    for _ in range(120):
        ex_end = exporter()
        if ex_end["done"] - exported0 >= want:
            break
        time.sleep(3)
    check(f"the exporter has given {want} streams or more, each audited at its end, and did not restart",
          ex_end["done"] - exported0 >= want and restarts() == restarts0, f"{ex_end['done'] - exported0}; {restarts()}")
    measure("the exporter", f"{mib(ex_full['anon'])} with the node full, each pod's stream followed; its most "
            f"{mib(ex_end['peak']) if ex_end['peak'] else '?'}, with the audits, its limit "
            f"{mib(int(ex_end['max'])) if ex_end['max'].isdigit() else ex_end['max']}", full=ex_full["anon"], peak=ex_end["peak"])
    st = streams()
    json.dump(kj("get", "vareknodekeys"), open(f"{a.out}/node-keys.json", "w"))
    open_ = [os.path.basename(p) for p, ev in st.items() if not any(e.get("event") == "run_end" for e in ev)]
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count() or 2) as ex:
        bad = [w for w in ex.map(audit, st) if w]
    check(f"{len(st)} streams (at least {want}), every one ended, and the audit verifies each", len(st) >= want and not open_ and not bad,
          f"{len(open_)} open {open_[:3]}; {len(bad)} refused {bad[:2]}")
    k("delete", "namespace", NS, "--wait=true", "--timeout=120s")       # one node after another: gone before the next
    json.dump(measures, open(f"{a.out}/measure.json", "w"), indent=1)
    say("v1610_scale.py: " + ("FAIL" if fail else "PASS"))
    return fail


ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--burst", type=int, default=100)
ap.add_argument("--single", type=int, default=10)
ap.add_argument("--watch", type=int, default=60)
ap.add_argument("--node", default="")
ap.add_argument("--namespace", default="varek-system")
ap.add_argument("--out", default="/var/tmp/varek-scale")
a = ap.parse_args()
os.makedirs(a.out, exist_ok=True)
sys.exit(main())
