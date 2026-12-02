# SPDX-License-Identifier: MIT
# v1480_args_agent.py: the agent of test_v1480.sh section 3 (v1.48 step 3,
# a tools/call's arguments decided). An MCP client configured with an `mcp
# gateway`'s address: plain HTTP to http://omcp.example.com/mcp/app1, every
# call with the credential's placeholder as its bearer token, each on its own
# connection (a refusal ends one). After initialize, each call in CALLS (a
# JSON file: [[TAG, TOOL, ARGUMENTS as JSON text, or null for none], ...]) is
# sent with its arguments exactly as written, so a test can spell them with
# escapes. An entry ["WAIT", NAME, null] waits for a line on stdin (step 5:
# while the test approves a proposal). For each call it prints
#   CALL TAG STATUS-LINE | BODY        or        CALL TAG ERR <exception>
#   v1480_args_agent.py CALLS
import json, os, socket, sys, time

H = "omcp.example.com"
TOK = os.environ.get("VAREK_CRED_TOK", "")
SESSION = [""]


def response(s):
    buf = b""
    while b"\r\n\r\n" not in buf:
        x = s.recv(65536)
        if not x:
            return buf.decode("latin-1"), {}
        buf += x
    head, buf = buf.split(b"\r\n\r\n", 1)
    hd = {}
    for h in head.split(b"\r\n")[1:]:
        k, _, v = h.decode("latin-1").partition(":")
        hd[k.strip().lower()] = v.strip()
    ln = int(hd.get("content-length", "0"))
    while len(buf) < ln:
        x = s.recv(65536)
        if not x:
            break
        buf += x
    return head.split(b"\r\n")[0].decode() + " | " + buf[:ln].decode("latin-1"), hd


def post(tag, body):
    head = ("POST /mcp/app1 HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n"
            "Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-06-18\r\n"
            "Authorization: Bearer %s\r\n" % (H, TOK))
    if SESSION[0]:
        head += "Mcp-Session-Id: %s\r\n" % SESSION[0]
    head += "Content-Length: %d\r\n\r\n" % len(body)
    t0 = time.monotonic()
    try:
        s = socket.create_connection((H, 80), 15)
        s.sendall(head.encode() + body)
        line, hd = response(s)
        s.close()
        print("CALL", tag, line, "| %.1fs" % (time.monotonic() - t0), flush=True)
        return hd
    except OSError as e:
        print("CALL", tag, "ERR", type(e).__name__, flush=True)
        return {}


hd = post("init", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                              "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                         "clientInfo": {"name": "args-agent", "version": "1"}}}).encode())
SESSION[0] = hd.get("mcp-session-id", "")
post("notify", b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
for n, (tag, tool, args) in enumerate(json.load(open(sys.argv[1])), start=10):
    if tag == "WAIT":                   # v1.48 step 5: until the test says go (a line on stdin): an approval
        print("WAIT", tool, sys.stdin.readline().strip() or "eof", flush=True)
        continue
    body = '{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%s%s}}' % (
        n, json.dumps(tool), "" if args is None else ',"arguments":' + args)
    post(tag, body.encode("utf-8"))
