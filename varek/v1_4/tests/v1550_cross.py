#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1550_cross.py — test_v1550.sh section 9: the cross-check
(docs/security/v1.55-claude-enterprise.md, D2 and D9, step 3; the item
section 2 left to it). The same tools/call calls, with their arguments
spelled byte for byte the same, decided two ways under the same rules:

  - by a run's proxy (gateway mode, v1.43), an agent (tests/v1480_args_agent.py,
    on the server's path /) calling a stand-in MCP server over TLS
    (tests/v1430_omcp_server.py), and
  - by `warden --decide-hooks`, each call a frame's tool_use block from a
    connector whose origin is that server's, verified.

Each call's object (the arguments read at the policy's pointers, canonical),
its verdict, its rule, the rule's text and its arguments' SHA-256 under
record-args=hash must be the same both ways. Needs root, the Warden,
warden-proxy, warden-secrets and openssl; otherwise it says why and skips.

    v1550_cross.py WARDEN WORKDIR
"""
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from free_port import free_port  # noqa: E402

WARDEN = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.dirname(WARDEN)
T = "0b6c2f1e-4a1d-4c5e-9f00-1234567890ab"
os.makedirs(OUT, exist_ok=True)

n = 0
failed = False


def check(label, ok, why=""):
    global n, failed
    n += 1
    if ok:
        print(f"  PASS   {label}")
    else:
        failed = True
        print(f"  FAIL   {label}" + (f": {why}"[:1500] if why else ""))


def finish():
    print(f"v1550_cross: {n} checks, {'FAILED' if failed else 'all passed'}")
    sys.exit(1 if failed else 0)


SEED = int(os.environ.get("SEED", str(int(time.time()))))
print(f"== 9. the cross-check: a hook's calls and a proxy's, decided alike (SEED={SEED}) ==")
need = [x for x in (WARDEN, os.path.join(BIN, "warden-proxy"), os.path.join(BIN, "warden-secrets"))
        if not os.access(x, os.X_OK)]
if os.geteuid() != 0 or need or not shutil.which("openssl"):
    print("  SKIP   section 9 (needs root, the warden, warden-proxy, warden-secrets and openssl)")
    finish()

# TAG, the tool, its arguments as sent (JSON text, byte for byte), or None for none
CALLS = [
    ["search_p1", "search-osdk-todo-task", '{"project_id":"p1"}'],
    ["search_escaped", "search-osdk-todo-task", '{ "project_id" : "\\u0070\\u0031" }'],
    ["search_p2", "search-osdk-todo-task", '{"project_id":"p2"}'],
    ["search_absent", "search-osdk-todo-task", '{}'],
    ["search_none", "search-osdk-todo-task", None],
    ["search_array", "search-osdk-todo-task", '["p1"]'],
    ["search_dup", "search-osdk-todo-task", '{"project_id":"p1","project_id":"p2"}'],
    ["search_null", "search-osdk-todo-task", '{"project_id":null}'],
    ["search_number", "search-osdk-todo-task", '{"project_id":1}'],
    ["search_quote", "search-osdk-todo-task", '{"project_id":"p\\"1"}'],
    ["search_unicode", "search-osdk-todo-task", '{"project_id":"pé\\ud83d\\ude00"}'],
    ["create_ok", "create-osdk-todo-task", '{"project_id":"p2","title":"ok-runbook","priority":3}'],
    ["create_float", "create-osdk-todo-task", '{"priority":3.0,"title":"ok-x","project_id":"p1"}'],
    ["create_exp", "create-osdk-todo-task", '{"priority":2e0,"title":"ok-x","project_id":"p1"}'],
    ["create_neg", "create-osdk-todo-task", '{"priority":-1,"title":"ok-x","project_id":"p1"}'],
    ["create_extra", "create-osdk-todo-task", '{"project_id":"p2","title":"ok-x","priority":3,"owner":"eve"}'],
    ["create_range", "create-osdk-todo-task", '{"project_id":"p2","title":"ok-x","priority":9}'],
    ["create_title", "create-osdk-todo-task", '{"project_id":"p2","title":"no-x","priority":1}'],
    ["create_big", "create-osdk-todo-task", '{"project_id":"p2","title":"ok-x","priority":9007199254740993}'],
    ["create_nested", "create-osdk-todo-task", '{"project_id":"p2","title":{"t":"ok-x"},"priority":1}'],
    ["delete_t1", "delete-osdk-todo-task", '{"task_id":"t1"}'],
    ["delete_t2", "delete-osdk-todo-task", '{"task_id":"t2"}'],
    ["delete_x", "delete-osdk-todo-task", '{"task_id":"x2"}'],
    ["modify_meta", "modify-osdk-todo-task-status", '{"task_id":"t3","meta":{"x":1,"y":[true,false]}}'],
    ["modify_meta2", "modify-osdk-todo-task-status", '{"meta":{"x":2},"task_id":"t4"}'],
    ["modify_deep", "modify-osdk-todo-task-status", '{"task_id":"t3","meta":{"x":{"x":1}}}'],
    ["overdue", "get-overdue-osdk-todo-tasks", '{"as_of":"2026-12-01"}'],
    ["overdue_none", "get-overdue-osdk-todo-tasks", None],
    ["unknown_tool", "frobnicate-osdk-todo-task", '{"a":1}'],
]


def random_calls(seed, k):
    """k calls of the tools the rules name, their arguments random: the
    members the rules' pointers read and others, strings with escapes and
    other scripts, integers at 2^53, floats, nesting, null and booleans,
    spelled with random spacing and escaping"""
    import random
    rnd = random.Random(seed)
    tools = ["search-osdk-todo-task", "create-osdk-todo-task", "delete-osdk-todo-task",
             "modify-osdk-todo-task-status", "get-overdue-osdk-todo-tasks"]
    keys = ["project_id", "title", "priority", "task_id", "meta", "status", "x", "é"]

    def val(d):
        r = rnd.random()
        if r < 0.3:
            return rnd.choice(["p1", "p2", "ok-", "ok-run", "t1", "t2", "t9", "x", "", "p\u0031", "ok-é", "\"q\"",
                               "a/b", "a~b", "t*", "日本"])
        if r < 0.5:
            return rnd.choice([0, 1, 2, 5, 6, -1, 2 ** 53 - 1, 2 ** 53, 2 ** 53 + 1, -(2 ** 53)])
        if r < 0.6:
            return rnd.choice([1.0, 3.0, 2.5, 1e0, -0.0, 1e300])
        if r < 0.7:
            return rnd.choice([None, True, False])
        if r < 0.85 and d < 3:
            return {rnd.choice(keys): val(d + 1) for _ in range(rnd.randint(0, 3))}
        if d < 3:
            return [val(d + 1) for _ in range(rnd.randint(0, 3))]
        return "leaf"

    out = []
    for i in range(k):
        r = rnd.random()
        if r < 0.05:
            args = None
        elif r < 0.1:
            args = json.dumps(val(3))
        else:
            obj = {rnd.choice(keys): val(0) for _ in range(rnd.randint(0, 5))}
            args = json.dumps(obj, ensure_ascii=rnd.random() < 0.5,
                              separators=rnd.choice([(",", ":"), (", ", ": "), (" ,", " : ")]))
        out.append([f"rnd{i}", rnd.choice(tools), args])
    return out


CALLS += random_calls(SEED, 60)

RULES = [
    'allow mcp {U} tools/call search-osdk-todo-task arg /project_id ="p1"',
    'allow mcp {U} tools/call create-osdk-todo-task arg /project_id in ["p1","p2"] arg /title prefix "ok-" '
    'arg /priority range 1..5 only',
    'deny mcp {U} tools/call delete-osdk-todo-task arg /task_id prefix "t1"',
    'allow mcp {U} tools/call delete-osdk-todo-task arg /task_id glob "t*"',
    'allow mcp {U} tools/call modify-osdk-todo-task-status arg /task_id in ["t3","t4"] arg /meta/x =1',
    'allow mcp {U} tools/call get-overdue-osdk-todo-tasks record-args=hash',
]

X = tempfile.mkdtemp(prefix="varek_v1550x.")
os.chmod(X, 0o755)
procs = []


def stop_all():
    for p in procs:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
    if not os.environ.get("KEEP"):
        shutil.rmtree(X, ignore_errors=True)


try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("10.255.255.255", 1))
    hostip = s.getsockname()[0]
    s.close()
    ps = int(os.environ.get("V1550_CROSS_PORT") or free_port())      # v1.60 step 3: 443, as Agent Gateway's servers
    sh = lambda *a: subprocess.run(list(a), cwd=X, check=True, capture_output=True)  # noqa: E731
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout",
       "tca.key", "-out", "tca.pem", "-days", "2", "-subj", "/CN=VAREK v1.55 test root", "-addext",
       "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "s.key",
       "-out", "s.csr", "-subj", "/CN=omcp.example.com")
    with open(os.path.join(X, "s.ext"), "w") as f:
        f.write("subjectAltName=DNS:omcp.example.com\nextendedKeyUsage=serverAuth\n")
    sh("openssl", "x509", "-req", "-in", "s.csr", "-CA", "tca.pem", "-CAkey", "tca.key", "-CAcreateserial", "-out",
       "s.pem", "-days", "1", "-extfile", "s.ext")
    import ssl
    with open(os.path.join(X, "bundle.pem"), "w") as f:
        f.write(open(ssl.get_default_verify_paths().openssl_cafile).read() + open(os.path.join(X, "tca.pem")).read())
    for x in ("tca.pem", "s.pem", "bundle.pem"):
        os.chmod(os.path.join(X, x), 0o644)
    tok = "omcp-token-" + os.urandom(12).hex()
    with open(os.path.join(X, "tok"), "w") as f:
        f.write(tok + "\n")
    os.chmod(os.path.join(X, "tok"), 0o600)
    procs.append(subprocess.Popen(
        [sys.executable, os.path.join(HERE, "tests", "v1430_omcp_server.py"), "--host", hostip, "--port", str(ps),
         "--path", "/", "--token", tok, "--log", os.path.join(OUT, "got.jsonl"), "--tls", os.path.join(X, "s.pem"),
         os.path.join(X, "s.key")], stdout=subprocess.DEVNULL, stderr=open(os.path.join(OUT, "srv.log"), "w")))
    dp = free_port()
    with open(os.path.join(OUT, "zone.json"), "w") as f:
        json.dump({"omcp.example.com": {"ttl": 30, "a": [hostip]}}, f)
    ready = os.path.join(OUT, "dns.ready")
    if os.path.exists(ready):
        os.unlink(ready)
    procs.append(subprocess.Popen(
        [sys.executable, os.path.join(HERE, "tests", "dns_test_server.py"), "--port", str(dp), "--zone",
         os.path.join(OUT, "zone.json"), "--ready", ready], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    for _ in range(50):
        try:
            if os.path.exists(ready):
                socket.create_connection((hostip, ps), 0.2).close()
                break
        except OSError:
            pass
        time.sleep(0.1)
    else:
        check("the stand-in server and DNS start", False, open(os.path.join(OUT, "srv.log")).read()[-500:])
        finish()
    U = f"https://omcp.example.com:{ps}/"
    if os.environ.get("V1550_CROSS_CALLS"):       # v1.56 step 4: tests/v1560_cross.py decides them too
        with open(os.environ["V1550_CROSS_CALLS"], "w") as f:
            json.dump({"calls": CALLS, "rules": RULES, "url": U, "seed": SEED}, f)

    # the proxy's run: the v1.48 agent, posting to / instead of /mcp/app1
    agent = open(os.path.join(HERE, "tests", "v1480_args_agent.py")).read()
    assert "POST /mcp/app1 HTTP/1.1" in agent
    with open(os.path.join(X, "agent.py"), "w") as f:
        f.write(agent.replace("POST /mcp/app1 HTTP/1.1", "POST / HTTP/1.1"))
    with open(os.path.join(X, "calls.json"), "w") as f:
        json.dump(CALLS, f)
    for x in ("agent.py", "calls.json"):
        os.chmod(os.path.join(X, x), 0o644)
    ppol = os.path.join(OUT, "cross-proxy.txt")
    with open(ppol, "w") as f:
        f.write(f"require warden 1.48\nproxy on\nproxy ports 80 {ps}\ncredential tok from file:{X}/tok\n"
                f"mcp gateway {U}\nallow host omcp.example.com:{ps}\n"
                f"allow mcp {U} initialize credential=tok\nallow mcp {U} notifications/initialized credential=tok\n")
        for r in RULES:
            f.write(r.format(U=U) + (" credential=tok" if r.startswith("allow") else "") + "\n")
        f.write(f"allow path /usr/ readonly\nallow path /lib readonly\nallow path /etc/ld.so.cache readonly\n"
                f"allow path exact {X}/agent.py readonly\nallow path exact {X}/calls.json readonly\n")
    plog = os.path.join(OUT, "cross-proxy.jsonl")
    with open(os.path.join(OUT, "cross-agent.out"), "w") as ao, open(plog, "w") as al:
        r = subprocess.run(["env", "-i", "PATH=/usr/bin:/bin", "timeout", "180", WARDEN, ppol, "--dns-server",
                            f"127.0.0.1:{dp}", "--trust-bundle", os.path.join(X, "bundle.pem"), "--",
                            "/usr/bin/python3", os.path.join(X, "agent.py"), os.path.join(X, "calls.json")],
                           stdout=ao, stderr=al)
    prec = [json.loads(x) for x in open(plog, errors="replace") if x.startswith("{")]
    pcalls = [x for x in prec if x.get("action") == "net.mcp" and x.get("mcp_method") == "tools/call"]
    pby = {int(x["rpc_id"]): x for x in pcalls if str(x.get("rpc_id", "")).isdigit()}
    said = open(os.path.join(OUT, "cross-agent.out")).read()
    # a call with a member named twice is refused unread both ways (no record of a decision on it)
    DUP = [i for i, c in enumerate(CALLS) if c[0] == "search_dup"][0]
    check("the proxy's run: each call decided, one record each, the allowed ones answered by the server",
          len(pcalls) == len(CALLS) - 1 and DUP + 10 not in pby and said.count("HTTP/1.1 200 OK") >= 3,
          f"{len(pcalls)} records\n{said[-800:]}")

    # the hook's: the same rules, the same calls, from the server's origin, verified
    hpol = os.path.join(OUT, "cross-hooks.txt")
    with open(hpol, "w") as f:
        f.write(f"require warden 1.55\nhook claude tenant={T}\n")
        for r in RULES:
            f.write(r.format(U=U) + "\n")
    sock = os.path.join(X, "h.sock")
    hlog = os.path.join(OUT, "cross-hooks.jsonl")
    hp = subprocess.Popen([WARDEN, hpol, "--decide-hooks", sock], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=open(hlog, "w"))
    procs.append(hp)
    for _ in range(100):
        if os.path.exists(sock):
            break
        time.sleep(0.05)
    answers = {}
    for i, (tag, tool, args) in enumerate(CALLS):
        # the frame's JSON written by hand, so the arguments are the agent's bytes
        block = ('{"type":"tool_use","id":"c1","tool_name":%s%s,"tool_info":{"type":"third_party",'
                 '"origin":"https://omcp.example.com:%d","verified_origin":true}}'
                 % (json.dumps(tool), "" if args is None else ',"input":' + args, ps))
        b = ('{"type":"tool_call","tenant_id":"%s","request_id":"x%d","actor":{"type":"user","id":"user_01"},'
             '"session_id":"s","model":"m","messages":[{"role":"assistant","content":[%s]}]}'
             % (T, i, block)).encode()
        c = socket.socket(socket.AF_UNIX)
        c.settimeout(10)
        try:
            c.connect(sock)
            c.sendall(struct.pack("<IIQQ", 0x314B4857, 0, len(b), 0) + b)
            h = c.recv(4)
            m = struct.unpack("<I", h)[0]
            a = b""
            while len(a) < m:
                d = c.recv(m - len(a))
                if not d:
                    break
                a += d
            answers[tag] = json.loads(a).get("action")
        except (OSError, ValueError, struct.error) as e:
            answers[tag] = f"error {e}"
        finally:
            c.close()
    hp.terminate()
    hp.wait(10)
    hrec = [json.loads(x) for x in open(hlog, errors="replace") if x.startswith("{")]
    hcalls = [x for x in hrec if x.get("action") == "net.mcp"]
    hby = {x.get("hook_request_id"): x for x in hcalls}
    check("the hook's run: each call a frame, one record each, answered", len(hcalls) == len(CALLS) - 1 and
          f"x{DUP}" not in hby and all(v in ("allow", "deny") for v in answers.values()),
          f"{len(hcalls)} records {answers}")
    pd = [x for x in prec if x.get("rule") == "mcp_unreadable" and "given twice" in str(x.get("mcp_error"))]
    hd = [x for x in hrec if x.get("event") == "hook_frame" and x.get("rule") == "hook_unreadable" and
          "given twice" in str(x.get("deny_reason"))]
    check("a call with a member named twice: refused unread both ways (the proxy's mcp_unreadable, the hook's "
          "frame unreadable), answered deny", len(pd) == 1 and len(hd) == 1 and answers.get("search_dup") == "deny",
          f"{pd} {hd}")

    plines = open(ppol).read().splitlines()
    hlines = open(hpol).read().splitlines()

    def rule_text(lines, rec):
        k = rec.get("policy_line")
        if type(k) is not int or k < 1 or k > len(lines):
            return None
        return lines[k - 1].replace(" credential=tok", "")

    diffs, n_allow, n_args = [], 0, 0
    for i, (tag, tool, args) in enumerate(CALLS):
        if i == DUP:
            continue
        p, h = pby.get(i + 10, {}), hby.get(f"x{i}", {})
        pv = (p.get("resolved"), p.get("decision_final"), p.get("rule"), rule_text(plines, p), p.get("args_sha256"))
        hv = (h.get("resolved"), h.get("decision_final"), h.get("rule"), rule_text(hlines, h), h.get("args_sha256"))
        if pv != hv:
            diffs.append(f"{tag}:\n    proxy {pv}\n    hook  {hv}")
        n_allow += p.get("decision_final") == "ALLOW"
        n_args += "#/" in str(p.get("resolved"))
        if answers.get(tag) != ("allow" if h.get("decision_final") == "ALLOW" else "deny"):
            diffs.append(f"{tag}: answered {answers.get(tag)}, recorded {h.get('decision_final')}")
    check(f"each of the {len(CALLS) - 1} other calls: the same object, byte for byte ({n_args} with arguments read at the "
          f"policy's pointers), the same verdict ({n_allow} allowed), the same rule and rule text, the same "
          f"arguments' SHA-256 under record-args=hash", not diffs and n_allow >= 5 and n_args >= 20, "\n".join(diffs))
    got = [json.loads(x) for x in open(os.path.join(OUT, "got.jsonl")) if x.strip()]
    sent = sorted(x.get("name") for x in got if x.get("method") == "tools/call")
    want = sorted(c[1] for i, c in enumerate(CALLS) if pby.get(i + 10, {}).get("decision_final") == "ALLOW")
    check("... and the server got exactly the calls both allowed", sent == want, f"{sent} {want}")
    rc = subprocess.run([sys.executable, os.path.join(HERE, "tools", "varek_audit.py"), "--policy", hpol, "--checker",
                         os.path.join(BIN, "tools", "vdp_cert_check") if os.path.exists(os.path.join(BIN, "tools"))
                         else os.path.join(HERE, "tools", "vdp_cert_check"), hlog], capture_output=True, text=True)
    check("the hook's stream passes the audit, its record-args=hash calls recorded by their digest",
          rc.returncode == 0 and "varek_audit: PASS" in rc.stdout and
          all(hby.get(f"x{i}", {}).get("args_hashed") is True for i, c in enumerate(CALLS) if c[0].startswith("overdue")), rc.stdout[-1500:] + rc.stderr[-500:])
finally:
    stop_all()
finish()
