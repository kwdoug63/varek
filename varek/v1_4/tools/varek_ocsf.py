#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
varek_ocsf.py — v1.31 (docs/security/v1.31-standards.md, section 1): export a
VAREK Warden verdict stream as OCSF 1.9.0 events, one JSON object per line.

OCSF: the Open Cybersecurity Schema Framework, an LF Projects series whose
schema is licensed under the Apache License 2.0. VAREK and Sober Agentic
Infrastructure, Inc. are not affiliated with, endorsed by, or certified by
the OCSF project; the name describes interoperability with the openly
published schema. See the NOTICE file and schemas/ocsf-1.9.0/.

Each event declares OCSF 1.9.0 and the profiles security_control,
ai_operation and host, and carries:
  * the class and activity of its record (the design's table): File System
    Activity, Process Activity, Network Activity, HTTP Activity, DNS
    Activity, API Activity (an MCP call), Application Lifecycle (the run's
    start and end, a revocation, the user's token's expiry, each signed
    checkpoint, and the audit's verdict);
  * the decision (security_control): action_id Allowed or Denied,
    disposition_id Allowed, Blocked, or Detected for a dry run's would-be
    refusal (never Blocked); status from the kernel's outcome; the policy
    (its file, SHA-256, grammar, the deciding line's text);
  * who (ai_operation, host): the calling process and its Unix user, the
    agent (or the sub-agent, or the MCP server) in ai_agent, and with a
    verified user (v1.28.1) actor.user, actor.idp and the delegation;
  * the link back, in unmapped.varek: the record's report id, seq and chain
    value, the three-state verdict (SATISFIED, UNSATISFIED, UNKNOWN; OCSF
    has no UNKNOWN), and the record itself.

Records with no OCSF counterpart are folded into the event they belong to
(an exec_result into its launch, a request_body into its request, a
rename's second half into its first, v1.35: each plan_step into its plan
gate's event) or not exported. v1.36 step 12: a connection the egress
proxy could not read (proxy_unreadable) is a Network Activity event of its
own, Refuse, Denied and Blocked, to where its hand-off went. v1.35 step 7: the plan gate's verdict is an
Application Lifecycle event of its own (activity Other, unmapped.varek.event
"plan_gate"): Allowed when the plan is authorized, Denied and Blocked when it
is refused (the agent not started), with the plan's path, SHA-256 and size,
and each step not SATISFIED with its reason and the policy line's text; a
call refused as outside a held run's plan names the plan it is held to.

v1.46 step 6 (docs/security/v1.46-data-flow.md): each decision of a policy
with labels carries the set it was decided with (unmapped.varek.labels, as
the record names them: "phi,pci", "" for none, with label_seq), and a send
(a connect, a proxied connection, a request, an MCP call) says so
(unmapped.varek.egress); a `label` record is an Application Lifecycle event
of its own (activity Other, unmapped.varek.event "label"), naming the labels
the run now holds, the policy line and the object that conferred them; a
proposal names the labels its approval would release (labels, label_seqs).

v1.48 step 6 (docs/security/v1.48-mcp-arguments.md): an MCP call decided on
its arguments carries them in api.request.data, as its object holds them
(D4, D7). That is each pointer the policy names with its value (decoded),
"absent" or "present", and "other_members"; with record-args=hash, only
"arguments_sha256". A call its rule narrowed (D5) also carries the
narrowed form ("narrowed", or "narrowed_sha256"), and its mcp_body is
folded in as "sent" (the body's length and SHA-256). If the proxy could
not narrow it, "sent" holds the refusal, and the status is Failure.

Usage:
    varek_ocsf.py --log STREAM --policy POLICY --checker vdp_cert_check
        [--pubkey KEY [--key-chain DIR]] [--anchor FILE] [--allow-incomplete] [--device NAME]
        [--output EVENTS]
        The stream is audited first (tools/varek_audit.py); a stream the
        audit refuses is not exported.
    varek_ocsf.py --follow STREAM --policy POLICY --checker vdp_cert_check
        [--idle SECONDS] ...
        Tail a live stream: each record's event is written as the record is
        chained (checked one by one); at run_end (or when the stream stops
        growing for --idle seconds) the whole-stream audit runs, and the last
        event says whether it passed.
    varek_ocsf.py --verify EVENTS --log STREAM --policy POLICY
        Check that EVENTS are exactly the events this exporter writes from
        STREAM (none edited, removed, added or reordered), and that the
        stream is intact.
    --from-position N (v1.40; with --log or --follow): the rest of an export
        that failed partway. The stream is audited whole, as ever, but the
        events are written from the first whose record is at position N or
        later (unmapped.varek.position; a sender that fails names the
        position its unsent events begin at); the audit's verdict event is
        always written. Events come out in their records' order, so none
        from N on is left out (some sent before may be sent again).
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import varek_cyclonedx as cdx      # noqa: E402  the stream's parser and chain check

OCSF_VERSION = "1.9.0"
PROFILES = ["security_control", "ai_operation", "host"]
VENDOR = "Sober Agentic Infrastructure, Inc."
# v1.57 step 4 (v1.58 step 4): the platforms whose calls the Warden forwards, by
# run_start's platform: (its records' prefix, its name, its AI provider)
GPT_PLATFORMS = {"chatgpt": ("chatgpt_", "ChatGPT", "OpenAI"), "gemini": ("gemini_", "Gemini", "Google")}
HOLD = 64                          # records an event waits at most for what folds into it

# class: (class_uid, category_uid, class_name, category_name)
FILE = (1001, 1, "File System Activity", "System Activity")
PROC = (1007, 1, "Process Activity", "System Activity")
NET = (4001, 4, "Network Activity", "Network Activity")
HTTP = (4002, 4, "HTTP Activity", "Network Activity")
DNS = (4003, 4, "DNS Activity", "Network Activity")
LIFE = (6002, 6, "Application Lifecycle", "Application Activity")
API = (6003, 6, "API Activity", "Application Activity")

ACTIVITY = {
    FILE: {1: "Create", 2: "Read", 3: "Update", 4: "Delete", 5: "Rename", 6: "Set Attributes",
           8: "Get Attributes", 14: "Open", 99: "Other"},
    PROC: {1: "Launch", 99: "Other"},
    NET: {1: "Open", 5: "Refuse", 7: "Listen", 99: "Other"},
    HTTP: {1: "Connect", 2: "Delete", 3: "Get", 4: "Head", 5: "Options", 6: "Post", 7: "Put", 8: "Trace",
           9: "Patch", 99: "Other"},
    DNS: {1: "Query"},
    LIFE: {3: "Start", 4: "Stop", 7: "Disable", 99: "Other"},
    API: {2: "Read", 99: "Other"},
}
HTTP_METHODS = {"CONNECT": 1, "DELETE": 2, "GET": 3, "HEAD": 4, "OPTIONS": 5, "POST": 6, "PUT": 7, "TRACE": 8,
                "PATCH": 9}
FILE_ACT = {"file.open": 14, "file.readlink": 2, "file.access": 8, "file.stat": 8, "file.mkdir": 1,
            "file.unlink": 4, "file.rmdir": 4, "file.rename_from": 5, "file.rename_to": 5,
            "file.chmod": 6, "file.utime": 6, "file.truncate": 3, "file.chdir": 99}
DIR_ACTIONS = ("file.mkdir", "file.rmdir", "file.chdir")
VERDICT = {"ALLOW": "SATISFIED", "DENY": "UNSATISFIED", "UNKNOWN": "UNKNOWN"}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
             65: "HTTPS"}
O_CREAT = 0o100
# v1.42 step 8: the records of approvals, deferrals, the freeze and the
# approvers' webhook, each an Application Lifecycle event of its own
V142_EVENTS = ("step_up", "step_up_end", "grant", "defer", "defer_end", "run_frozen", "run_thawed",
               "plan_extended", "notify")
V147_EVENTS = ("grant_end",)           # v1.47 step 6: a grant revoked (step 4, D7)
V151_EVENTS = ("grant_skipped",)       # v1.51 step 4: a standing grant skipped for its until (D9)
EGRESS = ("net.connect", "net.proxy", "net.request", "net.mcp")    # v1.46 step 6: sends


class ExportError(Exception):
    pass


def policy_caps(checker, policy):
    """v1.51 step 4 (D6): each capped line's cap, as the checker reads the
    policy (its approvers mode's rule-cap and unknown-cap lines): {LINE: N,
    or "single_use"}; {} for a policy with none"""
    q = subprocess.run([checker, policy, "approvers"], capture_output=True, text=True)
    if q.returncode != 0:
        raise ExportError(f"the checker cannot read the policy's caps: {q.stderr.strip()}")
    caps = {}
    for ln in q.stdout.splitlines():
        f = ln.split()
        if len(f) == 3 and f[0] in ("rule-cap", "unknown-cap") and f[1].isdigit():
            caps[int(f[1])] = "single_use" if f[2] == "single_use" else int(f[2])
    return caps


def _grant_line_count(text):
    """v1.51 step 4: a grant's text's step_up line and count (None where it names none)"""
    line = count = None
    for ln in str(text or "").splitlines():
        w = ln.split()
        if len(w) == 3 and w[0] == "step_up" and w[1] == "line" and w[2].lstrip("-").isdigit():
            line = int(w[2])
        elif len(w) == 2 and w[0] == "count" and w[1].isdigit():
            count = int(w[1])
    return line, count


def _seg_part(t):
    """an object segment's part, %XX decoded (as the Warden writes it); None if malformed"""
    out, i, b = bytearray(), 0, t.encode("latin-1", "replace")
    while i < len(b):
        if b[i] == 0x25:
            h = b[i + 1:i + 3].decode("latin-1")
            if not re.fullmatch(r"[0-9A-F]{2}", h):
                return None
            out.append(int(h, 16))
            i += 3
        else:
            out.append(b[i])
            i += 1
    return out.decode("utf-8", "replace")


def mcp_arguments(obj):
    """v1.48 step 6 (docs/security/v1.48-mcp-arguments.md): an MCP call's
    arguments as its object holds them (D4), for api.request.data: a list,
    in the object's order, of {"pointer", "value"} (the value decoded from
    its canonical JSON), {"pointer", "absent": true} or {"pointer",
    "present": true} (an object or an array, not written), and
    "other_members", how many top-level members no pointer names. None when
    the object carries no arguments part (v1.31's object, or a call whose
    arguments are recorded by their digest)."""
    parts = str(obj or "").split("#", 3)
    if len(parts) != 4 or not parts[3]:
        return None
    pieces = parts[3].split("&")
    out = []
    for sg in pieces[:-1]:
        if "=" in sg:
            k, val = sg.split("=", 1)
            raw = _seg_part(val)
            try:
                v = json.loads(raw) if raw is not None else None
            except ValueError:
                v = raw
            out.append({"pointer": _seg_part(k), "value": v})
        elif sg.endswith("?"):
            out.append({"pointer": _seg_part(sg[:-1]), "present": True})
        else:
            out.append({"pointer": _seg_part(sg), "absent": True})
    m = re.fullmatch(r"\+(\d{1,7})", pieces[-1])
    return {"arguments": out, "other_members": int(m.group(1)) if m else None}


def _endpoint(s):
    """name:port, [v6]:port, addr:port or unix:PATH, as an OCSF network endpoint"""
    s = str(s or "")
    ep = {"name": s or "unknown"}
    m = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\]:(\d{1,5})", s) or re.fullmatch(r"([^:\[\]]+):(\d{1,5})", s)
    if m and int(m.group(2)) <= 65535:
        host, port = m.group(1), int(m.group(2))
        ep["port"] = port
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) or ":" in host:
            ep["ip"] = host
        else:
            ep["hostname"] = host
    return ep


def _file(path, dirop=False):
    path = str(path or "")
    name = os.path.basename(path.rstrip("/")) or path or "unknown"
    return {"name": name, "path": path, "type_id": 2 if dirop else 0,
            "type": "Folder" if dirop else "Unknown"}


def _no_webhook_url(text):
    """v1.42 step 8: a policy line's text, its notify= webhook's URL cut to
    its scheme and host (a webhook's URL can be its secret, as Slack's is; the
    Warden records only its host and SHA-256)"""
    return re.sub(r"(?<!\S)notify=(https?://[^/\s?#]*)\S*", lambda m: f"notify={m.group(1)}/...", text)


def _policy_grammar(lines, warden):
    for ln in lines:
        m = re.match(r"\s*require\s+warden\s+(\d+\.\d+)", ln)
        if m:
            return m.group(1)
    m = re.match(r"(\d+\.\d+)", str(warden or ""))
    return m.group(1) if m else "unknown"


class Exporter:
    """Feed it a run's records in stream order (each with its chain value);
    it returns the events ready to write, in record order. Batch, follow and
    --verify all use it, so each writes the same events from the same
    stream."""

    def __init__(self, policy_path, device, caps=None):
        self.policy_path = policy_path
        self.caps = caps or {}         # v1.51 step 4: a capped line's cap (policy_caps)
        with open(policy_path, "rb") as fh:
            data = fh.read()
        self.policy_sha = hashlib.sha256(data).hexdigest()
        self.policy_lines = data.decode("utf-8", errors="replace").split("\n")
        self.device = {"type_id": 0, "type": "Unknown", "name": device}
        self.rs = None
        self.agent = None
        self.subagents = {}            # "NAME#n" -> True if an MCP server
        self.handoffs = {}             # v1.36 step 12: proxy_conn -> the connect handed to the proxy, until decided
        self.plan_steps = []           # v1.35 step 7: plan_step records, folded into their gate's event
        self.plan_step_n = {}
        # v1.42 step 8: the call each proposal or deferral is about, by its id
        # (its obo, process and object, from the call's own records)
        self.calls = {}                # ("step_up" | "defer", id) -> the call's context
        self.idp_of = {}               # v1.47 step 6: proposal -> its grant's approver_idp (the token's details)
        self.grant_prop = {}           # grant id -> its proposal
        self.pid_obo = {}              # agent_pid -> the obo of its last decision
        self.conn_obo = {}             # proxy_conn -> the obo of its connection's decisions
        self.gpt = {}                  # v1.57 step 4: PLATFORM_request number -> its record (the token's claims)
        self.gpt_conn = {}             # v1.57 step 4: proxy_conn -> its forwarded request's number
        self.queue = []                # [event, waiting-for key or None, records left to wait]
        self.n = 0                     # chained records seen
        self.last_ts = 0

    # ---- the parts every event has ----

    def _base(self, cls, act, rec, ts_ns, uid):
        rs = self.rs or {}
        ev = {
            "class_uid": cls[0], "class_name": cls[2], "category_uid": cls[1], "category_name": cls[3],
            "activity_id": act, "activity_name": ACTIVITY[cls][act], "type_uid": cls[0] * 100 + act,
            "type_name": f"{cls[2]}: {ACTIVITY[cls][act]}",
            "time": int(ts_ns // 1000000) if isinstance(ts_ns, int) else 0,
            "severity_id": 1, "severity": "Informational",
            "metadata": {"version": OCSF_VERSION, "profiles": list(PROFILES), "uid": uid,
                         "correlation_uid": rs.get("run", ""), "log_name": "VAREK verdict stream",
                         "product": {"name": "VAREK Warden", "vendor_name": VENDOR,
                                     "version": str(rs.get("warden", ""))}},
            "device": dict(self.device),
            "unmapped": {"varek": {"chain": rec.get("chain"), "position": self.n,
                                   "record": {k: v for k, v in rec.items() if k != "chain"}}},
        }
        return ev

    def _who(self, ev, rec):
        """actor, ai_agent and the delegation, for a decision record"""
        rs = self.rs or {}
        oa = rs.get("open_as") if isinstance(rs.get("open_as"), dict) else {}
        proc = {"pid": rec.get("agent_pid") if isinstance(rec.get("agent_pid"), int) else 0,
                "uid": f"{rs.get('run', '')}/{rec.get('agent_pid')}"}
        if isinstance(oa.get("uid"), int):
            proc["user"] = {"uid": str(oa["uid"]), "type_id": 1, "type": "User"}
        actor = {"process": proc}
        user = (rs.get("on_behalf_of") or {}).get("user") if isinstance(rs.get("on_behalf_of"), dict) else None
        if isinstance(user, dict) and user.get("subject"):
            actor["user"] = {"uid": str(user["subject"]), "name": str(user["subject"])}
            if user.get("issuer"):
                actor["idp"] = {"uid": str(user["issuer"]), "name": str(user["issuer"])}
            d = {"uid": str(user.get("token_sha256", ""))}
            if user.get("issuer"):
                d["issuer_uid"] = str(user["issuer"])
            ev["delegation"] = d
        ev["actor"] = actor
        obo = rec.get("obo") if isinstance(rec.get("obo"), list) else []
        last = obo[-1] if obo else "agent"
        m = re.fullmatch(r"subagent:([a-z][a-z0-9_]{0,31})#(\d+)", str(last))
        if m:
            tag = f"{m.group(1)}#{m.group(2)}"
            ev["ai_agent"] = {"name": m.group(1), "instance_uid": f"{rs.get('run', '')}/{tag}", "type_id": 99,
                              "type": "mcp_server" if self.subagents.get(tag) else "sub_agent"}
        else:
            ev["ai_agent"] = dict(self.agent or {"name": "agent"})
        ev["unmapped"]["varek"]["obo"] = obo

    def _outcome(self, ev, rec):
        """the decision's outcome (security_control, status, severity)"""
        allowed = rec.get("decision_final") == "ALLOW"
        dry = rec.get("enforced") is False
        ev["action_id"], ev["action"] = (1, "Allowed") if allowed else (2, "Denied")
        ev["disposition_id"], ev["disposition"] = (1, "Allowed") if allowed else \
            ((15, "Detected") if dry else (2, "Blocked"))
        kv = rec.get("kernel_verdict")
        if dry and rec.get("errno") == 0:
            kv = "ALLOW"                   # review: a dry run let it through; the call was carried out
        ev["status_id"], ev["status"] = (1, "Success") if kv == "ALLOW" else (2, "Failure")
        if kv != "ALLOW":
            ev["status_detail"] = str(kv)
        ev["status_code"] = str(rec.get("errno", 0))
        ev["severity_id"], ev["severity"] = (1, "Informational") if allowed else (3, "Medium")

    def _decision(self, ev, rec):
        """security_control and the link back, for a decision record"""
        self._outcome(ev, rec)
        dry = rec.get("enforced") is False
        line = rec.get("policy_line")
        ev["policy"] = self._policy_obj(line)
        v = ev["unmapped"]["varek"]
        v.update({"report_id": rec.get("report_id"), "seq": rec.get("seq"),
                  "decision": VERDICT.get(rec.get("decision_raw"), "UNKNOWN"),
                  "decision_raw": rec.get("decision_raw"), "decision_final": rec.get("decision_final"),
                  "rule": rec.get("rule"), "policy_line": line})
        if "cert_rule" in rec:
            v["certificate"] = {"rule": rec.get("cert_rule"), "witness": rec.get("cert_witness"),
                                "check": rec.get("check"), "subject": rec.get("cert_subject", 0)}
        if dry:
            v["mode"] = "dry_run"
        # v1.46 step 6: the labels it was decided with, and whether it sends
        if isinstance(rec.get("labels"), str):
            v["labels"] = rec["labels"]
            v["label_seq"] = rec.get("label_seq")
            if "cert_labels" in rec and isinstance(v.get("certificate"), dict):
                v["certificate"]["labels"] = rec["cert_labels"]
        if rec.get("action") in EGRESS:
            v["egress"] = True
        # v1.42 step 8: the proposal or deferral the call is under, and the
        # grant or marker it is allowed by (its certificate's other half)
        for k in ("step_up", "held", "unheld", "defer", "defer_why", "defer_marker"):
            if k in rec:
                v[k] = rec[k]
        if rec.get("cert_grant"):
            v["grant"] = rec["cert_grant"]
            for k in ("use", "count"):                     # v1.51 step 4 (D6): this use, of the grant's count
                if type(rec.get("cert_grant_" + k)) is int:
                    v["grant_" + k] = rec["cert_grant_" + k]
            v.setdefault("certificate", {})["grant"] = {"id": rec.get("cert_grant"), "rule": rec.get("cert_grant_rule"),
                                                        "witness": rec.get("cert_grant_witness")}
        if rec.get("cert_defer") is True:
            v.setdefault("certificate", {})["defer"] = True
        hold = (self.rs or {}).get("hold")
        if rec.get("rule") == "outside_plan" and isinstance(hold, dict):      # v1.35 step 7
            v["plan"] = {"plan": hold.get("plan"), "plan_sha256": hold.get("plan_sha256"), "held": True}
        ev["metadata"]["sequence"] = rec.get("seq") if isinstance(rec.get("seq"), int) else 0

    # ---- each kind ----

    def _decision_event(self, rec):
        a = rec.get("action")
        obj = rec.get("resolved") or rec.get("target")
        uid = str(rec.get("report_id"))
        if a in FILE_ACT:
            act = FILE_ACT[a]
            fl = rec.get("open_flags")
            if a == "file.open" and isinstance(fl, str) and fl.startswith("0x") and int(fl, 16) & O_CREAT:
                act = 1
            ev = self._base(FILE, act, rec, rec.get("timestamp_ns"), uid)
            ev["file"] = _file(obj, a in DIR_ACTIONS)
        elif a == "process.exec":
            ev = self._base(PROC, 1, rec, rec.get("timestamp_ns"), uid)
            p = _file(obj)
            ev["process"] = {"pid": rec.get("agent_pid") if isinstance(rec.get("agent_pid"), int) else 0,
                             "name": p["name"], "file": p}
            if rec.get("subagent"):
                ev["unmapped"]["varek"]["subagent"] = rec.get("subagent")
        elif a in ("net.connect", "net.send", "net.proxy", "net.bind"):
            refused = rec.get("decision_final") != "ALLOW"
            ev = self._base(NET, 7 if a == "net.bind" else (5 if refused else 1), rec, rec.get("timestamp_ns"), uid)
            ep = _endpoint(obj)
            if a == "net.bind":
                ev["src_endpoint"] = ep
            else:
                ev["dst_endpoint"] = ep
                ev["src_endpoint"] = {"name": self.device["name"]}
        elif a == "net.request":
            m = re.fullmatch(r"([A-Z]{1,20}) (\S+)", str(obj))
            meth, url = (m.group(1), m.group(2)) if m else ("", str(obj))
            ev = self._base(HTTP, HTTP_METHODS.get(meth, 99), rec, rec.get("timestamp_ns"), uid)
            u = re.fullmatch(r"(https?)://([^/:]+):(\d+)(/[^?]*)(?:\?(.*))?", url)
            uo = {"url_string": url}
            if u:
                uo.update({"scheme": u.group(1), "hostname": u.group(2), "port": int(u.group(3)),
                           "path": u.group(4)})
                if u.group(5) is not None:
                    uo["query_string"] = u.group(5)
            ev["http_request"] = {"http_method": meth or "UNKNOWN", "url": uo}
            ev["dst_endpoint"] = _endpoint(f"{u.group(2)}:{u.group(3)}" if u else url)
            ev["src_endpoint"] = {"name": self.device["name"]}
        elif a == "net.mcp" and rec.get("hook") == "claude":           # v1.55 step 3 (D9): a hook's call
            ev = self._hook_call(rec, obj, uid)
        elif a == "net.mcp" and rec.get("hook") == "copilot":          # v1.56 step 4 (D9): Copilot Studio's
            ev = self._copilot_call(rec, obj, uid)
        elif a == "net.mcp":
            meth = str(rec.get("mcp_method") or "")
            act = 2 if (meth.endswith("/list") or meth in ("resources/read", "prompts/get")) else 99
            ev = self._base(API, act, rec, rec.get("timestamp_ns"), uid)
            api = {"operation": meth or "unreadable", "service": {"name": str(rec.get("mcp_url") or "")}}
            if rec.get("rpc_id") is not None:
                api["request"] = {"uid": str(rec.get("rpc_id"))}
            # v1.48 step 6: the arguments the call was decided on (D4, D7): as its
            # object holds them, and as its rule narrowed them (D5); or, recorded by
            # their digest (record-args=hash), the digest alone
            data = {}
            args = mcp_arguments(obj)
            if args is not None:
                data.update(args)
            if rec.get("args_hashed") is True:
                data["arguments_sha256"] = rec.get("args_sha256")
            nar = mcp_arguments(rec.get("narrowed")) if rec.get("narrowed") else None
            if nar is not None:
                data["narrowed"] = nar
            if rec.get("narrowed_sha256"):
                data["narrowed_sha256"] = rec.get("narrowed_sha256")
            if data:
                api.setdefault("request", {})["data"] = data
            ev["api"] = api
            if rec.get("mcp_name") is not None:
                kind = "tool" if meth == "tools/call" else "resource" if meth.startswith("resources/") else \
                    "prompt" if meth.startswith("prompts/") else "name"
                ev["resources"] = [{"name": str(rec["mcp_name"]), "type": kind}]
            u = re.fullmatch(r"https?://([^/:]+):(\d+)/.*", str(rec.get("mcp_url") or ""))
            ev["dst_endpoint"] = _endpoint(f"{u.group(1)}:{u.group(2)}" if u else rec.get("mcp_url"))
            ev["src_endpoint"] = {"name": self.device["name"]}
        else:                          # a system call the baseline filter decided (v1.29), or another
            ev = self._base(PROC, 99, rec, rec.get("timestamp_ns"), uid)
            ev["process"] = {"pid": rec.get("agent_pid") if isinstance(rec.get("agent_pid"), int) else 0,
                             "uid": f"{(self.rs or {}).get('run', '')}/{rec.get('agent_pid')}"}
            ev["unmapped"]["varek"]["syscall"] = rec.get("target")
        self._who(ev, rec)
        if rec.get("hook") == "claude":
            self._hook_who(ev, rec)
        elif rec.get("hook") == "copilot":
            self._copilot_who(ev, rec)
        elif (self.rs or {}).get("platform") in (*GPT_PLATFORMS,):      # v1.57 step 4 (D10), v1.58 step 4
            self._gpt_who(ev, rec)
        elif rec.get("hook") == "agent-gateway":                       # v1.60 step 3 (D12)
            self._agw_who(ev, rec)
        self._decision(ev, rec)
        if rec.get("hook") in ("claude", "copilot") and rec.get("hook_why") and rec.get("decision_final") != "ALLOW":
            ev["status_detail"] = str(rec["hook_why"])
        return ev

    # ---- v1.60 step 3 (D12): the calls Google's Agent Gateway asks about ----

    AGW_FIELDS = ("agent_gateway_request", "agent", "agent_unverified", "agent_header_sha256", "trace_id",
                  "mcp_session_id", "answer", "status", "rule", "method", "authority", "path", "mcp_gateway",
                  "decision", "why", "dry_run")

    def _agw_who(self, ev, rec):
        """the agent the gateway's signed header names, once verified (D9):
        an agent on Google Cloud, not a process here and not a user; without
        one, the gateway alone, and why under unmapped.varek"""
        gw = str((self.rs or {}).get("gateway") or "agent-gateway")
        ev["actor"] = {"app_name": "Agent Gateway", "app_uid": gw}
        if rec.get("mcp_session_id"):
            ev["actor"]["session"] = {"uid": str(rec["mcp_session_id"])}
        ag = {"name": str(rec.get("agent") or "unverified"), "type_id": 99, "type": "Other"}   # its model isn't named
        if rec.get("agent"):
            ag["uid"] = str(rec["agent"])
        ev["ai_agent"] = ag
        ev["src_endpoint"] = {"name": "Agent Gateway", "svc_name": "agent-gateway"}
        ev["unmapped"]["varek"]["agent_gateway"] = {"gateway": gw,
                                                    **{k: rec[k] for k in self.AGW_FIELDS if k in rec}}

    def _agw_request_event(self, rec):
        """a request as the Warden answered it (D11, D12): let go on, which is
        not that the server got it (the gateway makes the call), or refused;
        in a dry run, what it would have been"""
        ev = self._life(99, rec, "agent_gateway_request")
        dry = rec.get("dry_run") is True and rec.get("answer") == "allowed"
        ok = rec.get("answer") == "allowed" and rec.get("rule") == "mcp_allowed"
        ev["action_id"], ev["action"] = (1, "Allowed") if ok else (2, "Denied")
        self._set(ev, 1 if ok else None if dry else 2, 1 if ok else 2,
                  None if ok else (rec.get("why") or rec.get("rule")), 1 if ok else 3)
        if dry and not ok:
            ev["disposition_id"], ev["disposition"] = 15, "Detected"
        ev["policy"] = self._policy_obj(None)
        self._agw_who(ev, rec)
        ev.pop("src_endpoint")                                          # not of this class
        ev["unmapped"]["varek"]["decision"] = "ALLOW" if ok else "DENY"
        ev["message"] = (f"Agent Gateway request {rec.get('agent_gateway_request')} ({rec.get('method')} "
                         f"{rec.get('authority')}{rec.get('path')}): " +
                         ("allowed" if ok else f"{'would have been ' if dry else ''}refused, {rec.get('rule')}"
                          f"{f': ' + str(rec['why']) if rec.get('why') else ''}") +
                         (" (dry run: let go on)" if dry and not ok else ""))
        return ev

    # ---- v1.57 step 4 (D10): ChatGPT's calls (v1.58 step 4: and Gemini's) ----

    def _gpt_plat(self):
        """the run's platform: its records' prefix, its name in a sentence,
        its AI provider (v1.58, D10: a gemini run's gemini_* are a chatgpt
        run's chatgpt_*)"""
        return GPT_PLATFORMS.get(str((self.rs or {}).get("platform"))) or GPT_PLATFORMS["chatgpt"]

    def _gpt_actor(self, q):
        """the user the request's token names (its issuer's sub, and email),
        with ChatGPT (or Gemini), as the token's client, the application
        acting for them"""
        p, who, _ = self._gpt_plat()
        actor = {"app_name": who}
        if q.get(p + "client"):
            actor["app_uid"] = str(q[p + "client"])
        if q.get(p + "sub"):
            user = {"type_id": 1, "type": "User", "uid": str(q[p + "sub"])}
            if q.get(p + "email"):
                user["email_addr"] = str(q[p + "email"])
                user["name"] = str(q[p + "email"])
            actor["user"] = user
        if q.get(p + "iss"):
            actor["idp"] = {"uid": str(q[p + "iss"]), "name": str(q[p + "iss"])}
        if q.get("mcp_session_id"):
            actor["session"] = {"uid": str(q["mcp_session_id"])}
        return actor

    def _gpt_who(self, ev, rec):
        """a decision on a ChatGPT call's connection: the actor is the user
        its request's token names, the client ChatGPT (src_endpoint, and the
        agent, OpenAI its provider), the destination the upstream server; the
        delegation is the user's token, by its SHA-256 (never the token).
        v1.58: Gemini and Google in their place in a gemini run"""
        p, who, maker = self._gpt_plat()
        n = rec.get(p + "request")
        if type(n) is not int:
            n = self.gpt_conn.get(rec.get("proxy_conn"))
        q = self.gpt.get(n) or {}
        ev["actor"] = self._gpt_actor(q)
        if q.get(p + "token_sha256"):
            d = {"uid": str(q[p + "token_sha256"])}
            if q.get(p + "iss"):
                d["issuer_uid"] = str(q[p + "iss"])
            ev["delegation"] = d
        ev["src_endpoint"] = {"name": who, "svc_name": p[:-1]}
        ag = {"name": p[:-1], "type_id": 99, "type": "Other", "ai_model": {"name": p[:-1], "ai_provider": maker}}
        if rec.get("openai_session"):
            ag["instance_uid"] = str(rec["openai_session"])
        ev["ai_agent"] = ag
        v = ev["unmapped"]["varek"]
        v[p[:-1]] = {k[len(p):]: q[k] for k in q if k.startswith(p)}
        v[p[:-1]].update({k: rec[k] for k in (p + "request", p + "sub", "openai_subject", "openai_session")
                          if k in rec})
        if q.get("mcp_session_id"):
            v[p[:-1]]["mcp_session_id"] = q["mcp_session_id"]

    def _gpt_request_event(self, rec):
        """a ChatGPT request as the Warden answered it (D3, D12): forwarded on
        a connection of its own, or refused before anything of it was read:
        its token (401), no route (404), or unavailable (503)"""
        p, who, _ = self._gpt_plat()
        n = rec.get(p + "request")
        if type(n) is int:
            self.gpt[n] = rec
            if rec.get("answer") == "forwarded" and type(rec.get("proxy_conn")) is int:
                self.gpt_conn[rec["proxy_conn"]] = n
        ev = self._life(99, rec, p + "request")
        ans = rec.get("answer")
        ok = ans == "forwarded" and rec.get("rule") == p + "forwarded"
        ev["action_id"], ev["action"] = (1, "Allowed") if ok else (2, "Denied")
        self._set(ev, 1 if ok else 2, 1 if ok else 2, None if ok else (rec.get("why") or rec.get("rule")),
                  1 if ok else 3 if ans == "unauthorized" else 2)
        ev["policy"] = self._policy_obj(None)
        ev["actor"] = self._gpt_actor(rec)
        v = ev["unmapped"]["varek"]
        v[p[:-1]] = {k[len(p):]: rec[k] for k in rec if k.startswith(p)}
        v[p[:-1]].update({k: rec[k] for k in ("answer", "rule", "mcp_gateway", "proxy_conn", "mcp_session_id",
                                              "why", "dry_run") if k in rec})
        v["decision"] = "ALLOW" if ok else "DENY"
        ev["message"] = (f"{who} request {n} on {rec.get(p + 'route')}: " +
                         (f"forwarded for {rec.get(p + 'sub')} on connection {rec.get('proxy_conn')}" if ok else
                          {"unauthorized": "refused for its token (401)", "not_found": "on no route (404)",
                           "refused": "unavailable (503)"}.get(ans, f"answered {ans}") +
                          (f": {rec['why']}" if rec.get("why") else "")))
        return ev

    # ---- v1.55 step 3 (D9): Claude Enterprise's hooks ----

    def _hook_call(self, rec, obj, uid):
        """a call of a hook frame: API Activity, tools/call of the tool named,
        at the address the Warden decided it on (D2, D3); a call refused
        before it had one (hook_tenant, hook_unmapped) has none"""
        ev = self._base(API, 99, rec, rec.get("timestamp_ns"), uid)
        m = re.fullmatch(r"(.*)#tools/call#(.*)", str(rec.get("target") or ""), re.S)
        addr = m.group(1) if m and m.group(1) != "-" else ""
        name = str(rec.get("hook_tool_name") or (m.group(2) if m else ""))
        api = {"operation": "tools/call", "service": {"name": addr or str(rec.get("hook_tool_info_type") or "unknown")},
               "request": {"uid": f"{rec.get('hook_request_id')}#{rec.get('hook_call')}"}}
        data = {}
        args = mcp_arguments(obj) if obj else None
        if args is not None:
            data.update(args)
        if rec.get("args_hashed") is True:
            data["arguments_sha256"] = rec.get("args_sha256")
        if data:
            api["request"]["data"] = data
        ev["api"] = api
        ev["resources"] = [{"name": name, "type": "tool"}]
        u = re.fullmatch(r"https?://([^/:]+):(\d+)/", addr)
        if u:
            ev["dst_endpoint"] = _endpoint(f"{u.group(1)}:{u.group(2)}")
        ev["src_endpoint"] = {"name": self.device["name"]}
        return ev

    def _hook_who(self, ev, rec):
        """the person the platform names, their session and application, and
        the model: the agent is Claude's, not a process here (agent_pid 0)"""
        actor = {}
        if rec.get("hook_actor_id") or rec.get("hook_actor_email"):
            user = {"type_id": 1, "type": "User"} if rec.get("hook_actor_type") == "user" else \
                {"type_id": 99, "type": str(rec.get("hook_actor_type") or "unknown")}
            if rec.get("hook_actor_id"):
                user["uid"] = str(rec["hook_actor_id"])
            if rec.get("hook_actor_email"):
                user["email_addr"] = str(rec["hook_actor_email"])
                user["name"] = str(rec["hook_actor_email"])
            actor["user"] = user
        if rec.get("hook_session_id"):
            actor["session"] = {"uid": str(rec["hook_session_id"])}
        if rec.get("hook_application"):
            actor["app_name"] = str(rec["hook_application"])
        if not actor:
            actor["app_name"] = "claude-enterprise"
        ev["actor"] = actor
        ag = {"name": "claude-enterprise", "type_id": 99, "type": "Other"}
        if rec.get("hook_session_id"):
            ag["instance_uid"] = str(rec["hook_session_id"])
        if rec.get("hook_model"):
            ag["ai_model"] = {"name": str(rec["hook_model"]), "ai_provider": "Anthropic"}
        ev["ai_agent"] = ag
        v = ev["unmapped"]["varek"]
        v["hook"] = {k[5:]: rec[k] for k in ("hook_frame", "hook_call", "hook_request_id", "hook_block_id",
                                             "hook_tool_name", "hook_tool_info_type", "hook_origin",
                                             "hook_verified_origin", "hook_why") if k in rec}

    # ---- v1.56 step 4 (D9): Copilot Studio's threat detection ----

    def _copilot_call(self, rec, obj, uid):
        """a Copilot Studio tool call: API Activity, tools/call of the tool's
        id at its type's address (D3); a call refused before it had one
        (hook_tenant, hook_scope, hook_unmapped, hook_unreadable) has none"""
        ev = self._base(API, 99, rec, rec.get("timestamp_ns"), uid)
        m = re.fullmatch(r"(.*)#tools/call#(.*)", str(rec.get("target") or ""), re.S)
        addr = m.group(1) if m and m.group(1) != "-" else ""
        tid = str(rec.get("copilot_tool_id") or (m.group(2) if m else ""))
        api = {"operation": "tools/call",
               "service": {"name": addr or str(rec.get("copilot_tool_type") or "unknown")},
               "request": {"uid": f"{rec.get('copilot_correlation_id') or '-'}#{rec.get('hook_frame')}"}}
        if rec.get("copilot_api_version"):
            api["version"] = str(rec["copilot_api_version"])
        data = {}
        args = mcp_arguments(obj) if obj else None
        if args is not None:
            data.update(args)
        if rec.get("args_hashed") is True:
            data["arguments_sha256"] = rec.get("args_sha256")
        if data:
            api["request"]["data"] = data
        ev["api"] = api
        res = {"name": str(rec.get("copilot_tool_name") or tid), "type": "tool"}
        if tid:
            res["uid"] = tid
        ev["resources"] = [res]
        u = re.fullmatch(r"https?://([^/:]+):(\d+)/", addr)
        if u:
            ev["dst_endpoint"] = _endpoint(f"{u.group(1)}:{u.group(2)}")
        ev["src_endpoint"] = {"name": self.device["name"]}
        return ev

    def _copilot_who(self, ev, rec):
        """the Entra user Copilot Studio names, their conversation, the
        application whose token it sent; the agent is Copilot Studio's, by its
        id, with Microsoft as its provider (Microsoft names no model)"""
        actor = {"app_name": "copilot-studio"}
        if rec.get("copilot_token_app"):
            actor["app_uid"] = str(rec["copilot_token_app"])
        if rec.get("copilot_user_id"):
            user = {"type_id": 1, "type": "User", "uid": str(rec["copilot_user_id"])}
            if rec.get("copilot_user_tenant"):
                user["org"] = {"uid": str(rec["copilot_user_tenant"])}
            actor["user"] = user
        if rec.get("copilot_conversation_id"):
            actor["session"] = {"uid": str(rec["copilot_conversation_id"])}
        ev["actor"] = actor
        ag = {"name": str(rec.get("copilot_agent_id") or "copilot-studio"), "type_id": 99, "type": "Other",
              "ai_model": {"name": "copilot-studio", "ai_provider": "Microsoft"}}
        if rec.get("copilot_agent_id"):
            ag["uid"] = str(rec["copilot_agent_id"])
        if rec.get("copilot_agent_version"):
            ag["version"] = str(rec["copilot_agent_version"])
        if rec.get("copilot_conversation_id"):
            ag["instance_uid"] = str(rec["copilot_conversation_id"])
        ev["ai_agent"] = ag
        v = ev["unmapped"]["varek"]
        v["copilot"] = {k[8:]: rec[k] for k in rec if k.startswith("copilot_")}
        v["copilot"].update({k[5:]: rec[k] for k in ("hook_frame", "hook_why") if k in rec})

    def _hook_frame_event(self, rec):
        """a hook frame's answer (D6): allowed, or denied with its reason and
        reference; in a dry run, what it would have been"""
        if rec.get("hook") == "copilot":                                # v1.56 step 4
            return self._copilot_frame_event(rec)
        ev = self._life(99, rec, "hook_frame")
        dry = rec.get("enforced") is False
        ok = rec.get("answer") == "allow" and rec.get("rule") == "hook_allowed"
        ev["action_id"], ev["action"] = (1, "Allowed") if ok else (2, "Denied")
        self._set(ev, 1 if ok else (None if dry else 2), 1 if ok else 2,
                  None if ok else (rec.get("deny_reason") or rec.get("rule")), 1 if ok else 3)
        if dry and not ok:
            ev["disposition_id"], ev["disposition"] = 15, "Detected"
        ev["policy"] = self._policy_obj(None)
        v = ev["unmapped"]["varek"]
        v["hook_frame"] = {k: rec.get(k) for k in ("frame", "type", "request_id", "tenant", "calls", "decisions",
                                                   "answer", "rule", "deny_reason", "reference_id", "enforced")
                           if k in rec}
        v["decision"] = "ALLOW" if ok else "DENY"
        ev["message"] = (f"hook frame {rec.get('frame')} ({rec.get('type')}, request {rec.get('request_id')}): "
                         f"{'allowed' if ok else 'denied, ' + str(rec.get('rule'))}"
                         f"{' (dry run: answered allow)' if dry and not ok else ''}")
        return ev

    def _copilot_frame_event(self, rec):
        """a Copilot Studio request's answer (D1, D2, D6): a validation, an
        allowed call, a block with its reason and reference, or a request
        refused for its token (401); in a dry run, what it would have been"""
        ev = self._life(99, rec, "hook_frame")
        dry = rec.get("enforced") is False
        ans, rule = rec.get("answer"), rec.get("rule")
        ok = (ans == "allow" and rule == "hook_allowed") or (ans == "ok" and rule == "hook_validate")
        ev["action_id"], ev["action"] = (1, "Allowed") if ok else (2, "Denied")
        self._set(ev, 1 if ok else (None if dry and ans != "unauthorized" else 2), 1 if ok else 2,
                  None if ok else (rec.get("deny_reason") or rule), 1 if ok else 3)
        if dry and not ok and ans != "unauthorized":
            ev["disposition_id"], ev["disposition"] = 15, "Detected"
        ev["policy"] = self._policy_obj(None)
        if rec.get("copilot_user_id"):
            ev["actor"] = {"app_name": "copilot-studio",
                           "user": {"type_id": 1, "type": "User", "uid": str(rec["copilot_user_id"])}}
        v = ev["unmapped"]["varek"]
        v["hook_frame"] = {k: rec.get(k) for k in ("frame", "type", "calls", "decisions", "answer", "rule",
                                                   "deny_reason", "reference_id", "enforced") if k in rec}
        v["hook_frame"]["hook"] = "copilot"
        v["copilot"] = {k[8:]: rec[k] for k in rec if k.startswith("copilot_")}
        v["decision"] = "ALLOW" if ok else "DENY"
        what = {"validate": "/validate", "tool_call": "tool call", "unreadable": "unreadable request"}.get(
            rec.get("type"), str(rec.get("type")))
        ev["message"] = (f"Copilot Studio request {rec.get('frame')} ({what}, correlation "
                         f"{rec.get('copilot_correlation_id') or '-'}): "
                         + ("validated" if ans == "ok" else "allowed" if ok else
                            "refused for its token (401)" if ans == "unauthorized" else f"blocked, {rule}")
                         + (" (dry run: answered allow)" if dry and not ok and ans != "unauthorized" else ""))
        return ev

    def _life(self, act, rec, what):
        ev = self._base(LIFE, act, rec, rec.get("timestamp_ns"), f"{rec.get('run')}/{what}/{self.n}")
        ev["app"] = {"name": "VAREK Warden", "vendor_name": VENDOR, "version": str((self.rs or {}).get("warden", ""))}
        ev["unmapped"]["varek"]["event"] = what
        return ev

    def _policy_obj(self, line):
        pol = {"name": os.path.basename(str((self.rs or {}).get("policy_path") or self.policy_path)),
               "uid": self.policy_sha, "is_applied": True,
               "version": _policy_grammar(self.policy_lines, (self.rs or {}).get("warden"))}
        if isinstance(line, int) and 1 <= line <= len(self.policy_lines):
            pol["desc"] = _no_webhook_url(self.policy_lines[line - 1].strip())
        return pol

    def _plan_step(self, rec):
        st = {k: rec.get(k) for k in ("label", "kind", "target", "resolved", "decision", "policy_line", "why")}
        line = rec.get("policy_line")
        if isinstance(line, int) and 1 <= line <= len(self.policy_lines):
            st["policy_text"] = _no_webhook_url(self.policy_lines[line - 1].strip())
        st["chain"] = rec.get("chain")
        return st

    def _plan_gate_event(self, rec):
        """v1.35 step 7: the plan gate's verdict, its refused steps folded in"""
        ev = self._life(99, rec, "plan_gate")
        # step 9 (review): under the flow gate the agent starts only with the breaker's PASS too
        ok = rec.get("verdict") == "SATISFIED" and (rec.get("gate") != "flow" or rec.get("breaker") == "PASS")
        ev["action_id"], ev["action"] = (1, "Allowed") if ok else (2, "Denied")
        ev["disposition_id"], ev["disposition"] = (1, "Allowed") if ok else (2, "Blocked")
        ev["status_id"], ev["status"] = (1, "Success") if ok else (2, "Failure")
        if not ok:
            ev["status_detail"] = str(rec.get("error") or (
                f"the breaker refused ({rec.get('breaker')}): the agent did not start"
                if rec.get("verdict") == "SATISFIED" else
                f"the plan was refused{' (' + str(rec['why']) + ')' if rec.get('why') else ''}: the agent did not start"))
        ev["severity_id"], ev["severity"] = (1, "Informational") if ok else (3, "Medium")
        ev["policy"] = self._policy_obj(None)
        v = ev["unmapped"]["varek"]
        v["plan"] = {k: rec.get(k) for k in ("gate", "plan", "plan_sha256", "actions", "edges", "why", "breaker",
                                             "node_axis", "flow_axis") if k in rec}
        v["decision"] = rec.get("verdict") if rec.get("verdict") in VERDICT.values() else "UNKNOWN"
        steps = [x for x in self.plan_steps if x.get("plan") == rec.get("plan")]
        v["plan_steps"] = [self._plan_step(x) for x in steps]
        self.plan_steps = [x for x in self.plan_steps if x.get("plan") != rec.get("plan")]
        return ev

    # ---- v1.42 step 8: approvals, deferrals, the freeze, notifications ----

    def _note_call(self, rec):
        """a decision record: the obo of its process and connection, and the
        proposal or deferral it names (the call the later records are about)"""
        obo = rec.get("obo") if isinstance(rec.get("obo"), list) else None
        pid, conn = rec.get("agent_pid"), rec.get("proxy_conn")
        if obo is not None and type(pid) is int:
            self.pid_obo[pid] = obo
        if obo is not None and type(conn) is int:
            self.conn_obo[conn] = obo
        ctx = {"obo": obo, "agent_pid": pid, "action": rec.get("action"),
               "object": rec.get("resolved") or rec.get("target"), "decision_seq": rec.get("seq")}
        if isinstance(rec.get("step_up"), str):
            self.calls.setdefault(("step_up", rec["step_up"]), dict(ctx))
        if isinstance(rec.get("defer"), str) and rec["defer"] not in ("none", "outside_plan"):
            self.calls.setdefault(("defer", rec["defer"]), dict(ctx))

    def _held_call(self, kind, rec):
        """the call a step_up or defer record holds or proposes: its context
        from the decision that named it, or else from the record itself"""
        ctx = self.calls.get((kind, rec.get("id")))
        if ctx is None:
            pid, conn = rec.get("agent_pid"), rec.get("proxy_conn")
            obo = self.pid_obo.get(pid) if type(pid) is int else self.conn_obo.get(conn) if type(conn) is int else None
            ctx = {"obo": obo, "agent_pid": pid, "action": rec.get("action"), "object": rec.get("resolved")}
            self.calls[(kind, rec.get("id"))] = ctx
        for k in ("action", "resolved"):
            if rec.get(k) and not ctx.get("object" if k == "resolved" else k):
                ctx["object" if k == "resolved" else k] = rec[k]
        if type(rec.get("proxy_conn")) is int:
            ctx.setdefault("proxy_conn", rec["proxy_conn"])
        for k in ("rule_line", "approvers", "timeout", "scope"):
            if k in rec:
                ctx[k] = rec[k]
        ctx.setdefault("t", rec.get("timestamp_ns"))
        return ctx

    def _call_parts(self, ev, ctx, approver=None):
        """who and what: the call's process and agent (its obo), or the
        approver as the actor of an approval"""
        v = ev["unmapped"]["varek"]
        if ctx and ctx.get("obo") is not None:
            self._who(ev, {"obo": ctx["obo"], "agent_pid": ctx.get("agent_pid")})
        elif ctx is not None:
            v["obo"] = []
        if ctx:
            if ctx.get("object"):
                v["object"] = str(ctx["object"])
            if ctx.get("action"):
                v["call_action"] = ctx["action"]
            if type(ctx.get("decision_seq")) is int:
                v["decision_seq"] = ctx["decision_seq"]
            if type(ctx.get("proxy_conn")) is int:
                v["proxy_conn"] = ctx["proxy_conn"]
        if approver:
            ev["actor"] = {"user": approver}

    @staticmethod
    def _idp_user(who, idp):
        """v1.47 step 6: a person an identity provider signed in, by the
        record's `idp:ISSUER#SUBJECT` and its token's details (approver_idp,
        revoker_idp): the subject is the user, the issuer its domain, the
        rule's IdP group its group. The peer that carried the token (the
        relay, a node's bridge) is not the user."""
        iss, _, sub = str(who)[4:].partition("#")
        idp = idp if isinstance(idp, dict) else {}
        u = {"uid": sub, "uid_alt": str(who), "name": str(idp.get("username") or idp.get("email") or sub),
             "domain": iss, "type_id": 1, "type": "User"}
        if idp.get("email"):
            u["email_addr"] = str(idp["email"])
        if idp.get("group"):
            u["groups"] = [{"name": "idp:" + str(idp["group"])}]
        if idp.get("jti"):
            u["credential_uid"] = str(idp["jti"])
        return u

    def _approver(self, rec):
        who = rec.get("approver")
        if isinstance(who, str) and who.startswith("idp:"):            # v1.47 step 6: from an identity provider
            idp = rec.get("approver_idp") or self.idp_of.get(rec.get("proposal") or rec.get("id"))
            return self._idp_user(who, idp)
        if isinstance(rec.get("signed_by"), dict) and type(rec.get("approver_uid")) is not int:
            sb = rec["signed_by"]                          # a standing grant: its signer
            u = {"uid": str(sb.get("key", "")), "name": str(sb.get("name") or sb.get("key", "")), "type_id": 99,
                 "type": "Other"}
            if sb.get("group"):
                u["groups"] = [{"name": str(sb["group"])}]
            return u
        if type(rec.get("approver_uid")) is int:
            u = {"uid": str(rec["approver_uid"]), "uid_numeric": rec["approver_uid"],
                 "name": str(rec.get("approver") or rec["approver_uid"]), "type_id": 1, "type": "User"}
            if rec.get("approvers"):
                u["groups"] = [{"name": str(rec["approvers"])}]
            return u
        return None

    def _set(self, ev, disposition=None, status=None, detail=None, severity=None):
        dispositions = {1: "Allowed", 2: "Blocked", 8: "Approved", 14: "Delayed", 16: "No Action", 23: "Challenge",
                        25: "Rejected"}
        if disposition:
            ev["disposition_id"], ev["disposition"] = disposition, dispositions[disposition]
        if status:
            ev["status_id"], ev["status"] = status if isinstance(status, tuple) else \
                (status, {1: "Success", 2: "Failure"}[status])
        if detail:
            ev["status_detail"] = str(detail)
        if severity:
            ev["severity_id"], ev["severity"] = severity, {1: "Informational", 2: "Low", 3: "Medium"}[severity]

    def _rule_of(self, ev, line, rule):
        v = ev["unmapped"]["varek"]
        if type(line) is int:
            v["policy_line"] = line
            ev["policy"] = self._policy_obj(line)
        v["rule"] = rule

    def _v142_event(self, rec, what):
        ev = self._life(99, rec, what)
        v = ev["unmapped"]["varek"]
        ts = rec.get("timestamp_ns")
        line = rec.get("rule_line")
        rid = rec.get("id")
        if what == "step_up":
            ctx = self._held_call("step_up", rec)
            held = rec.get("state") == "held"
            v.update({"step_up": rid, "state": rec.get("state"), "step_up_mode": rec.get("mode"),
                      "timeout": rec.get("timeout"), "approvers": rec.get("approvers"),
                      "proposal": rec.get("proposal")})
            for k in ("scope", "defer", "unheld", "labels", "label_seqs"):     # v1.46 step 4: what it releases
                if k in rec:
                    v[k] = rec[k]
            if "held" in rec:
                v["held_calls"] = rec["held"]
            self._rule_of(ev, line, "step_up")
            self._call_parts(ev, ctx)
            self._set(ev, 14 if held else 23)
            ev["message"] = (f"{'held' if held else 'refused, with a proposal'}: approval asked under policy line "
                             f"{line} for {v.get('object', 'a call')}, {rec.get('timeout')} s to answer")
        elif what == "step_up_end":
            ctx = self.calls.get(("step_up", rid))
            end = rec.get("ending")
            v.update({"step_up": rid, "ending": end})
            for k in ("grant", "reason", "approver"):
                if k in rec:
                    v[k] = rec[k]
            if str(rec.get("approver", "")).startswith("idp:"):         # v1.47 step 6: the peer only carried it
                v["approver_peer_uid"] = rec.get("approver_uid")
            if ctx:
                self._rule_of(ev, ctx.get("rule_line"), "step_up")
            self._call_parts(ev, ctx, self._approver(rec) if end in ("approved", "denied") else None)
            if ctx and isinstance(ctx.get("t"), int) and isinstance(ts, int):
                ev["duration"] = max(0, (ts - ctx["t"]) // 1000000)
            self._set(ev, *{"approved": (8, 1, None, 1), "denied": (25, 2, "denied", 1),
                            "timeout": (2, 2, "timeout: no approver answered in time", 2),
                            "abandoned": (16, 2, "abandoned", 1)}.get(end, (None, (99, "Other"), end, 1)))
            who = (ev.get("actor") or {}).get("user", {}).get("name")
            ev["message"] = {"approved": f"approved by {who}", "denied": f"denied by {who}",
                             "timeout": "no approver answered in time: the call refused",
                             "abandoned": "abandoned (the call, or the run, ended first)"}.get(end, str(end)) + \
                (f": {v['object']}" if v.get("object") else "")
        elif what == "grant":
            ctx = self.calls.get(("step_up", rec.get("proposal"))) if rec.get("proposal") else None
            v.update({"grant": rid, "grant_text": rec.get("text")})
            for k in ("proposal", "approvers", "reason", "standing", "file", "signed_by", "sig", "approver"):
                if k in rec:
                    v["step_up" if k == "proposal" else k] = rec[k]
            if rec.get("proposal"):
                self.grant_prop[rid] = rec["proposal"]
            gl, gc = _grant_line_count(rec.get("text"))
            cap = self.caps.get(gl)
            if cap is not None:                                        # v1.51 step 4 (D6): under a capped line
                v.update({"count": gc, "max_count": 1 if cap == "single_use" else cap,
                          "single_use": cap == "single_use"})
            if isinstance(rec.get("approver_idp"), dict):              # v1.47 step 6: the token's details
                v["approver_idp"] = rec["approver_idp"]
                v["approver_peer_uid"] = rec.get("approver_uid")
                if rec.get("proposal"):
                    self.idp_of[rec["proposal"]] = rec["approver_idp"]
            if ctx:
                self._rule_of(ev, ctx.get("rule_line"), "step_up")
            self._call_parts(ev, ctx, self._approver(rec))
            self._set(ev, 8, 1)
            ev["message"] = ("a standing grant, signed" if rec.get("standing") else "a grant approved") + \
                (f", for {v['object']}" if v.get("object") else "")
        elif what == "defer":
            ctx = self._held_call("defer", rec)
            v.update({"defer": rid, "state": rec.get("state"), "until": rec.get("until"),
                      "timeout": rec.get("timeout"), "scope": rec.get("scope"), "escalate": rec.get("escalate")})
            for k in ("unknown", "outside_plan"):
                if rec.get(k) is True:
                    v[k] = True
            if "held" in rec:
                v["held_calls"] = rec["held"]
            ctx["rule"] = "on_unknown" if rec.get("unknown") else "outside_plan" if rec.get("outside_plan") else "defer"
            self._rule_of(ev, line, ctx["rule"])
            self._call_parts(ev, ctx)
            self._set(ev, 14)
            ev["message"] = f"deferred: {v.get('object', 'a call')} held, " + (
                "no rule naming it" if rec.get("unknown") else "outside the run's plan" if rec.get("outside_plan")
                else f"until {rec.get('until')} passes") + f", {rec.get('timeout')} s at most"
        elif what == "defer_end":
            ctx = self.calls.get(("defer", rid))
            end = rec.get("ending")
            v.update({"defer": rid, "ending": end})
            for k in ("marker_sha256", "plan_extension", "step_up", "why"):
                if k in rec:
                    v[k] = rec[k]
            if ctx:
                self._rule_of(ev, ctx.get("rule_line"), ctx.get("rule", "defer"))
            self._call_parts(ev, ctx)
            if ctx and isinstance(ctx.get("t"), int) and isinstance(ts, int):
                ev["duration"] = max(0, (ts - ctx["t"]) // 1000000)
            self._set(ev, *{"resolved": (None, 1, None, 1), "escalated": (23, (99, "Other"), "escalated", 1),
                            "timeout": (2, 2, "timeout: the context did not come in time", 2),
                            "abandoned": (16, 2, "abandoned", 1)}.get(end, (None, (99, "Other"), end, 1)))
            ev["message"] = {"resolved": "the deferral resolved: the call decided again",
                             "escalated": "the deferral escalated to an approval",
                             "timeout": "the deferral timed out: the call refused",
                             "abandoned": "the deferral abandoned (the call, or the run, ended first)"}.get(end, str(end)) + \
                (f": {v['object']}" if v.get("object") else "")
        elif what == "notify":
            ctx = self.calls.get(("step_up", rid))
            out = rec.get("outcome")
            v.update({"step_up": rid, "notify": {k: rec[k] for k in ("outcome", "host", "url_sha256", "status",
                                                                     "attempts", "why") if k in rec}})
            self._rule_of(ev, line, "step_up")
            self._call_parts(ev, ctx)
            if type(rec.get("status")) is int:
                ev["status_code"] = str(rec["status"])
            self._set(ev, None, 1 if out == "sent" else 2, None if out == "sent" else (rec.get("why") or out),
                      1 if out != "failed" else 2)
            ev["message"] = f"the approvers' webhook ({rec.get('host')}): {out}"
        elif what == "grant_end":                                     # v1.47 step 4 (D7): a grant revoked
            prop = self.grant_prop.get(rid)
            ctx = self.calls.get(("step_up", prop)) if prop else None
            v.update({"grant": rid, "ending": rec.get("ending"), "uses": rec.get("uses"), "revoker": rec.get("revoker")})
            if prop:
                v["step_up"] = prop
            if rec.get("reason"):
                v["reason"] = rec["reason"]
            who = rec.get("revoker")
            if isinstance(who, str) and who.startswith("idp:"):
                actor = self._idp_user(who, rec.get("revoker_idp"))
                if isinstance(rec.get("revoker_idp"), dict):
                    v["revoker_idp"] = rec["revoker_idp"]
                v["revoker_peer_uid"] = rec.get("revoker_uid")
            elif type(rec.get("revoker_uid")) is int:
                actor = {"uid": str(rec["revoker_uid"]), "uid_numeric": rec["revoker_uid"],
                         "name": str(who or rec["revoker_uid"]), "type_id": 1, "type": "User"}
            else:
                actor = None
            if ctx:
                self._rule_of(ev, ctx.get("rule_line"), "step_up")
            self._call_parts(ev, ctx, actor)
            self._set(ev, None, 1, None, 1)
            name = (actor or {}).get("name") or who
            ev["message"] = (f"grant {str(rid)[:16]} {rec.get('ending')} by {name}, after {rec.get('uses')} use(s)" +
                             (f": {v['object']}" if v.get("object") else ""))
        elif what == "grant_skipped":                                 # v1.51 step 4 (D9)
            v.update({k: rec.get(k) for k in ("grant", "file", "why", "until")})
            v["standing"] = True
            self._set(ev, 16, 1, rec.get("why"), 1)
            ev["message"] = (f"a standing grant ({rec.get('file')}) skipped: its until ({rec.get('until')}) had "
                             f"passed; it allows nothing")
        elif what == "run_frozen":
            hid = rec.get("step_up")                       # the hold's id: a proposal's, or a deferral's
            kind = "defer" if ("defer", hid) in self.calls and ("step_up", hid) not in self.calls else "step_up"
            ctx = self.calls.get((kind, hid))
            v.update({kind: hid, "cgroup": rec.get("cgroup")})
            self._call_parts(ev, ctx)
            ev["message"] = "the run frozen while a call is held (scope=run)"
        elif what == "run_thawed":
            v.update({"cgroup": rec.get("cgroup"), "frozen_ms": rec.get("frozen_ms")})
            if type(rec.get("frozen_ms")) is int:
                ev["duration"] = rec["frozen_ms"]
            if rec.get("error"):
                self._set(ev, None, 2, f"cannot thaw: {rec['error']}", 3)
            ev["message"] = f"the run thawed after {rec.get('frozen_ms')} ms"
        elif what == "plan_extended":
            ok = rec.get("verdict") == "SATISFIED"
            v["plan_extension"] = {k: rec[k] for k in ("sha256", "actions", "verdict", "entries", "why") if k in rec}
            v["decision"] = rec.get("verdict") if rec.get("verdict") in VERDICT.values() else "UNKNOWN"
            ev["policy"] = self._policy_obj(None)
            self._call_parts(ev, None, self._approver(rec))
            self._set(ev, 8 if ok else 25, 1 if ok else 2, None if ok else f"the plan gate's verdict is "
                      f"{rec.get('verdict')}", 1 if ok else 2)
            ev["message"] = f"the plan extended ({rec.get('entries')} entries)" if ok else "a plan extension refused"
        return ev

    # ---- feeding ----

    def feed(self, rec):
        """One chained record of the run. Returns the events now ready."""
        self.n += 1
        if isinstance(rec.get("timestamp_ns"), int):
            self.last_ts = rec["timestamp_ns"]
        ev_name = rec.get("event")
        out_ev, wait = None, None
        if "decision_final" in rec:
            ev_name = None                 # review: a decision is one, whatever else the record says
        if ev_name == "run_start":
            self.rs = rec
            boot = [e for e in rec.get("exec_ruleset", []) if isinstance(e, dict) and e.get("why") == "bootstrap"]
            self.agent = {"type_id": 99, "type": "Other", "instance_uid": str(rec.get("run", "")), "name": "agent"}
            if boot and boot[0].get("sha256"):
                self.agent["uid"] = str(boot[0]["sha256"])
                self.agent["name"] = os.path.basename(str(boot[0].get("name") or boot[0].get("path") or "agent"))
            out_ev = self._life(3, rec, "run_start")
            v = out_ev["unmapped"]["varek"]
            for k in ("intent", "plan_approved_by", "plan_approval_note", "scope_run"):    # v1.42
                if k in rec:
                    v[k] = rec[k]
            if isinstance(rec.get("notify"), dict):
                v["notify_helper"] = rec["notify"]
            for k in ("sign_key", "key_handover"):                         # v1.49 step 5: where the key is held
                if isinstance(rec.get(k), dict):
                    v[k] = rec[k]
        elif ev_name in V142_EVENTS + V147_EVENTS + V151_EVENTS:          # v1.42 step 8; v1.47 step 6; v1.51 step 4
            out_ev = self._v142_event(rec, ev_name)
        elif ev_name == "label":                                           # v1.46 step 6
            out_ev = self._life(99, rec, "label")
            v = out_ev["unmapped"]["varek"]
            v.update({k: rec.get(k) for k in ("labels", "held", "label_seq", "decision_seq", "policy_line", "action",
                                               "object")})
            if isinstance(rec.get("obo"), list):
                v["obo"] = rec["obo"]
            self._rule_of(out_ev, rec.get("policy_line"), "label")
            self._set(out_ev, None, 1, None, 1)
            out_ev["message"] = (f"the run now holds data labelled {rec.get('labels')} (held: {rec.get('held')}), "
                                 f"from {rec.get('action')} {rec.get('object')} under policy line "
                                 f"{rec.get('policy_line')}")
        elif ev_name == "run_end":
            out_ev = self._life(4, rec, "run_end")
            out_ev["unmapped"]["varek"]["exit_status"] = rec.get("exit_status")
        elif ev_name in ("revoked", "on_behalf_of_expired"):
            out_ev = self._life(7, rec, ev_name)
        elif ev_name == "checkpoint":
            out_ev = self._life(99, rec, "checkpoint")
            out_ev["unmapped"]["varek"]["checkpoint"] = {"records": rec.get("records"), "chain": rec.get("chain"),
                                                         "signed": "sig" in rec}
            if "sig" not in rec and (self.rs or {}).get("checkpoint_sig") == "separate":
                out_ev["unmapped"]["varek"]["checkpoint"]["signed"] = "in its checkpoint_sig record"
        elif ev_name == "checkpoint_sig":                                  # v1.49 step 2 (A5)
            out_ev = self._life(99, rec, "checkpoint_sig")
            out_ev["unmapped"]["varek"]["checkpoint_sig"] = {k: rec.get(k) for k in ("of_records", "of_chain",
                                                                                    "signature")}
            out_ev["message"] = (f"the signature of the checkpoint after {rec.get('of_records')} decision records, "
                                 f"made by the signing key's device off the decision path")
        elif ev_name == "sign_error":                                      # v1.49 step 2 (A6)
            out_ev = self._life(4, rec, "sign_error")
            out_ev["unmapped"]["varek"]["sign_error"] = {k: rec.get(k) for k in ("signing", "of_records", "of_chain",
                                                                                "store", "error")}
            out_ev["status_id"], out_ev["status"], out_ev["status_detail"] = 2, "Failure", str(rec.get("error") or "")
            out_ev["severity_id"], out_ev["severity"] = 4, "High"
            out_ev["message"] = (f"the Warden stopped: the signing key ({rec.get('store')}) could not sign the "
                                 f"{rec.get('signing')} after {rec.get('of_records')} decision records "
                                 f"({rec.get('error')})")
        elif ev_name == "dns_question":
            out_ev = self._base(DNS, 1, rec, rec.get("timestamp_ns"), f"{rec.get('run')}/dns/{self.n}")
            t = rec.get("type")
            out_ev["query"] = {"hostname": str(rec.get("name") or ""), "type": DNS_TYPES.get(t, str(t))}
            # v1.34 step 4: under the node agent the stub may be at a later address
            out_ev["dst_endpoint"] = _endpoint(str((getattr(self, "rs", None) or {}).get("dns_stub") or "127.53.53.53:53"))
            out_ev["src_endpoint"] = {"name": self.device["name"]}
            ok = rec.get("rule") in ("policy_match", "exact_name")     # review: an exact rule's name answered
            dry = rec.get("enforced") is False
            out_ev["action_id"], out_ev["action"] = (1, "Allowed") if ok else (2, "Denied")
            out_ev["disposition_id"], out_ev["disposition"] = (1, "Allowed") if ok else \
                ((15, "Detected") if dry else (2, "Blocked"))
            out_ev["unmapped"]["varek"].update({"rule": rec.get("rule"), "policy_line": rec.get("policy_line"),
                                                "answer": rec.get("answer")})
            if dry:
                out_ev["unmapped"]["varek"]["mode"] = "dry_run"
        elif ev_name == "plan_step":                                       # v1.35 step 7
            self.plan_steps.append(rec)
            self.plan_step_n[id(rec)] = self.n                 # step 9 (review): its own place, for finish()
        elif ev_name == "plan_gate":
            out_ev = self._plan_gate_event(rec)
        elif ev_name == "hook_frame":                                    # v1.55 step 3 (D9)
            out_ev = self._hook_frame_event(rec)
        elif ev_name in ("chatgpt_request", "gemini_request"):           # v1.57 step 4 (D10), v1.58 step 4
            out_ev = self._gpt_request_event(rec)
        elif ev_name == "agent_gateway_request":                         # v1.60 step 3 (D12)
            out_ev = self._agw_request_event(rec)
        elif ev_name == "hook_prompts":
            out_ev = self._life(99, rec, "hook_prompts")
            out_ev["unmapped"]["varek"]["hook_prompts"] = {k: rec.get(k) for k in ("prompts", "config_tests",
                                                                                   "refused")}
            out_ev["message"] = (f"{rec.get('prompts')} prompts and {rec.get('config_tests')} configuration "
                                 f"tests allowed, {rec.get('refused')} refused")
        elif ev_name == "exec_result":
            self._fold(("exec", rec.get("decision_seq")), "exec_result", rec)
        elif ev_name == "request_body":
            self._fold(("body", rec.get("proxy_conn"), rec.get("request_seq")), "request_body", rec)
        elif ev_name == "mcp_body":                                      # v1.48 step 6 (D5)
            self._fold(("mcp_body", rec.get("proxy_conn"), rec.get("request_seq")), "mcp_body", rec)
        elif ev_name == "proxy_unreadable":
            # v1.36 step 12: a connection handed to the proxy that it could
            # not read, refused with nothing dialed: Network Activity, Refuse,
            # to where the agent connected (its hand-off's record)
            ho = self.handoffs.pop(rec.get("proxy_conn"), None) if type(rec.get("proxy_conn")) is int else None
            out_ev = self._base(NET, 5, rec, rec.get("timestamp_ns"), f"{rec.get('run')}/proxy_unreadable/{self.n}")
            out_ev["dst_endpoint"] = _endpoint((ho or {}).get("target"))
            out_ev["src_endpoint"] = {"name": self.device["name"]}
            if ho:
                self._who(out_ev, ho)
            # v1.58 step 4: or one a ChatGPT or Gemini request was forwarded on: its user, to its route's gateway
            q = self.gpt.get(self.gpt_conn.get(rec.get("proxy_conn"))) if type(rec.get("proxy_conn")) is int else None
            if q:
                out_ev["dst_endpoint"] = _endpoint(str(q.get("mcp_gateway") or "").split("/")[2:3][0]
                                                   if str(q.get("mcp_gateway") or "").count("/") >= 2 else None)
                self._gpt_who(out_ev, rec)
            out_ev["action_id"], out_ev["action"] = 2, "Denied"
            out_ev["disposition_id"], out_ev["disposition"] = 2, "Blocked"
            out_ev["status_id"], out_ev["status"], out_ev["status_detail"] = 2, "Failure", str(rec.get("why") or "")
            out_ev["severity_id"], out_ev["severity"] = 3, "Medium"
            out_ev["unmapped"]["varek"].update({"event": "proxy_unreadable", "proxy_conn": rec.get("proxy_conn"),
                                                "proxy_kind": rec.get("proxy_kind"), "why": rec.get("why"),
                                                "handoff_seq": (ho or {}).get("seq")})
        elif "decision_final" in rec and "action" in rec:
            a = rec.get("action")
            if rec.get("proxy_handoff") is True and type(rec.get("proxy_conn")) is int:   # v1.36 step 12
                self.handoffs[rec["proxy_conn"]] = {k: rec.get(k) for k in ("target", "seq", "agent_pid", "obo")}
            elif a == "net.proxy" and type(rec.get("proxy_conn")) is int:
                self.handoffs.pop(rec["proxy_conn"], None)
            if a == "file.rename_to" and self.queue and self.queue[-1][1] == ("rename", rec.get("agent_pid")):
                head = self.queue[-1][0]
                head["file_result"] = _file(rec.get("resolved") or rec.get("target"))
                head["unmapped"]["varek"]["rename_to"] = {
                    "report_id": rec.get("report_id"), "seq": rec.get("seq"), "chain": rec.get("chain"),
                    "decision": VERDICT.get(rec.get("decision_raw"), "UNKNOWN"),
                    "record": {k: v for k, v in rec.items() if k != "chain"}}
                if rec.get("decision_final") != "ALLOW" and head.get("action_id") == 1:
                    self._outcome(head, rec)           # the pair is refused if either half is
                self.queue[-1][1] = None
                return self._drain()
            if a == "process.exec" and rec.get("rule") == "bootstrap_exec_allow" and self.agent and \
                    "uid" not in self.agent:          # the agent's program, by its name (no hash recorded)
                self.agent["name"] = os.path.basename(str(rec.get("target") or "agent")) or "agent"
            self._note_call(rec)                                          # v1.42 step 8
            out_ev = self._decision_event(rec)
            if a == "process.exec" and rec.get("decision_final") == "ALLOW":
                # v1.59 step 3: the agent's own launch has no exec_result (warden.c). To wait for one held back up
                # to 64 records of a run followed live, refusals too
                if rec.get("rule") != "bootstrap_exec_allow":
                    wait = ("exec", rec.get("seq"))
                if rec.get("subagent"):
                    self.subagents[str(rec.get("subagent"))] = rec.get("mcp_server") is True
            elif a == "net.request" and rec.get("decision_final") == "ALLOW" and rec.get("body") in ("length", "chunked"):
                wait = ("body", rec.get("proxy_conn"), rec.get("request_seq"))
            elif a == "net.mcp" and rec.get("decision_final") == "ALLOW" and \
                    (rec.get("narrowed") or rec.get("narrowed_sha256")):            # v1.48 step 6
                wait = ("mcp_body", rec.get("proxy_conn"), rec.get("request_seq"))
            elif a == "file.rename_from":
                wait = ("rename", rec.get("agent_pid"))
        if out_ev is not None:
            self.queue.append([out_ev, wait, 1 if wait and wait[0] == "rename" else HOLD])
        return self._drain()

    def _fold(self, key, name, rec):
        for item in self.queue:
            if item[1] == key:
                v = item[0]["unmapped"]["varek"]
                v[name] = {k: x for k, x in rec.items() if k != "chain"}
                v[name]["chain"] = rec.get("chain")
                if name == "request_body" and isinstance(rec.get("body_len"), int):
                    item[0]["http_request"]["body_length"] = rec["body_len"]
                if name == "mcp_body":       # v1.48 step 6: the narrowed body sent, or why it was not
                    d = item[0].setdefault("api", {}).setdefault("request", {}).setdefault("data", {})
                    d["sent"] = ({"length": rec.get("body_len"), "sha256": rec.get("body_sha256")}
                                 if rec.get("sent") is True else {"refused": rec.get("why")})
                    if rec.get("sent") is not True:     # the proxy refused it: nothing of the call was sent
                        item[0]["status_id"], item[0]["status"] = 2, "Failure"
                        item[0]["status_detail"] = str(rec.get("why") or "")
                item[1] = None
                return

    def _drain(self):
        for item in self.queue:            # each record that arrives counts against what waits
            if item[1] is not None:
                item[2] -= 1
                if item[2] < 0:
                    item[1] = None
        out = []
        while self.queue and self.queue[0][1] is None:
            out.append(self.queue.pop(0)[0])
        return out

    def finish(self):
        out = [item[0] for item in self.queue]
        self.queue = []
        n = self.n
        for rec in self.plan_steps:        # v1.35 step 7: a step whose gate's record never came
            self.n = self.plan_step_n.get(id(rec), n)    # step 9 (review): each at its place, not the last
            ev = self._life(99, rec, "plan_step")
            ev["unmapped"]["varek"]["plan_steps"] = [self._plan_step(rec)]
            out.append(ev)
        self.n = n
        self.plan_steps = []
        return out


def audit_event(exporter, passed, mode, problems, dry=False):
    """The last event: what the whole-stream audit said"""
    rs = exporter.rs or {}
    rec = {"run": rs.get("run"), "timestamp_ns": None}
    ev = exporter._base(LIFE, 99, rec, exporter.last_ts, f"{rs.get('run')}/audit")
    ev["app"] = {"name": "VAREK audit", "vendor_name": VENDOR, "version": str(rs.get("warden", ""))}
    ev["unmapped"]["varek"] = {"event": "audit", "audit": {"passed": bool(passed), "mode": mode,
                                                           "problems": problems[:50]}}
    if dry:
        ev["unmapped"]["varek"]["audit"]["not_enforced"] = True      # a dry run (v1.29)
    if not passed:
        ev["severity_id"], ev["severity"] = 4, "High"
    return ev


def dumps(ev):
    return json.dumps(ev, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def private_copy(path):
    """review: the stream read once, into a file of the exporter's own, so the
    audit and the export read the same bytes (a stream still being written,
    or a file replaced between two reads, is not exported unaudited).
    Returns (path of the copy, its directory)."""
    d = tempfile.mkdtemp(prefix="varek-ocsf-")
    cp = os.path.join(d, "stream.log")
    with open(path, "rb") as src, open(cp, "wb") as dst:
        shutil.copyfileobj(src, dst)
    # v1.42 step 8: a user's request too long for run_start is in a file
    # beside the stream (STREAM.intent, by its name in run_start), which the
    # audit reads beside the copy
    with open(cp, encoding="utf-8", errors="surrogateescape") as fh:
        for i, raw in enumerate(fh):
            if i >= 64:
                break
            try:
                rec = json.loads(raw) if raw.startswith("{") else None
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("event") == "run_start":
                it = rec.get("intent")
                name = it.get("file") if isinstance(it, dict) else None
                if isinstance(name, str) and name and "/" not in name and name not in (".", "..") and \
                        os.path.isfile(os.path.join(os.path.dirname(os.path.abspath(path)), name)):
                    shutil.copyfile(os.path.join(os.path.dirname(os.path.abspath(path)), name), os.path.join(d, name))
                break
    return cp, d


def run_records(path, allow_incomplete):
    """The run's records in stream order, the stream checked (chain, seq,
    run id) by the CycloneDX exporter's parser first"""
    meta = {}
    with open(path, encoding="utf-8", errors="surrogateescape", newline="\n") as fh:
        run, _, complete, _ = cdx._parse_log(fh, allow_incomplete, meta)
    out, started = [], False
    with open(path, encoding="utf-8", errors="surrogateescape", newline="\n") as fh:
        for raw in fh:
            if not raw.startswith("{"):
                continue
            rec = json.loads(raw)
            if not isinstance(rec, dict) or rec.get("run") != run:
                continue
            # v1.35 step 9 (review): from run_start on, the records the parser chained (it refuses the
            # run's records before run_start; this keeps the two to the same records)
            started = started or rec.get("event") == "run_start"
            if started:
                out.append(rec)
    return out, complete


def audit(args, log):
    argv = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "varek_audit.py"),
            "--policy", args.policy, "--checker", args.checker]
    if args.pubkey:
        argv += ["--pubkey", args.pubkey]
    if getattr(args, "key_chain", None):                 # v1.49 step 4: key hand-overs
        argv += ["--key-chain", args.key_chain]
    if args.anchor:
        argv += ["--anchor", args.anchor]
    if args.allow_incomplete:
        argv.append("--allow-incomplete")
    p = subprocess.run(argv + (log if isinstance(log, list) else [log]), capture_output=True, text=True)
    problems = [ln.strip() for ln in p.stdout.splitlines() if "PROBLEM" in ln]
    # 0: verified; 3: verified, a dry run (not enforced, v1.29)
    return p.returncode in (0, 3), problems, p.stdout + p.stderr, p.returncode == 3


def check_policy(exporter, rs):
    if rs and rs.get("policy_sha256") and rs["policy_sha256"] != exporter.policy_sha:
        raise ExportError(f"the policy file's SHA-256 {exporter.policy_sha} is not the one the run used "
                          f"({rs['policy_sha256']})")


class FromPosition:
    """v1.40: --from-position N: True for each event to write, False for one
    before the first event whose record is at position N or later. Events
    are written in their records' order (what waits for a record that folds
    into it holds back those after it), so from that event on every event
    is written, an event finish() adds with an earlier position too."""

    def __init__(self, n):
        self.n, self.on, self.skipped = n, not n or n <= 1, 0

    def __call__(self, ev):
        if not self.on:
            p = (ev.get("unmapped") or {}).get("varek", {}).get("position")
            self.on = type(p) is int and p >= self.n
        if not self.on:
            self.skipped += 1
        return self.on


def as_given(err, copy, given):
    """v1.40 (Sentinel's live test): an error about the private copy names the
    file given instead (the copy is removed when the command ends)"""
    return type(err)(str(err).replace(copy, given))


def cmd_batch(args):
    log, d = private_copy(args.log)
    try:
        return _batch(args, log)
    except (ExportError, cdx.StreamError) as e:
        raise as_given(e, log, args.log) from None
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _batch(args, log):
    ok, problems, text, dry = audit(args, log)
    if not ok:
        sys.stderr.write(text.replace(log, args.log))     # the file given, not the copy
        raise ExportError("the audit refuses this stream; no events are written")
    recs, _ = run_records(log, args.allow_incomplete)
    ex = Exporter(args.policy, args.device, policy_caps(args.checker, args.policy))
    events = []
    for r in recs:
        events += ex.feed(r)
        if r.get("event") == "run_start":
            check_policy(ex, r)
    events += ex.finish()
    keep = FromPosition(args.from_position)
    events = [ev for ev in events if keep(ev)]                    # v1.40
    events.append(audit_event(ex, True, "batch", [], dry))       # the verdict: always
    if keep.skipped:
        print(f"varek_ocsf: --from-position {args.from_position}: the {keep.skipped} event(s) before it "
              f"not written", file=sys.stderr)
    out = open(args.output, "w") if args.output else sys.stdout
    for ev in events:
        out.write(dumps(ev) + "\n")
    if args.output:
        out.close()
        print(f"varek_ocsf: {len(events)} OCSF {OCSF_VERSION} events written to {args.output}", file=sys.stderr)
    return 0


def cmd_follow(args):
    path = args.follow
    out = open(args.output, "a") if args.output else sys.stdout
    ex = None
    chained = {"head": cdx.LOG_CHAIN_IV, "n": 0, "signed": [], "since_signed": 0, "anchor_errors": []}
    run, ndec, buf, last = None, 0, "", time.monotonic()
    ended = False
    segs = [path]           # v1.36 (D9): the stream's segments so far (the node agent's rotation)
    seg_first = False       # the next record begins a segment

    def fail(lineno, why):
        raise ExportError(f"{segs[-1]}:{lineno}: {why}")

    for _ in range(200):                       # the stream may not exist yet
        if os.path.exists(path):
            break
        time.sleep(0.1)
    fh = open(path, encoding="utf-8", errors="surrogateescape", newline="\n")
    lineno = 0
    problems = []
    keep = FromPosition(args.from_position)                      # v1.40
    try:
        while not ended:
            chunk = fh.readline()
            if not chunk:
                # v1.36 (D9): the stream goes on in its next segment once that
                # is there (the Warden writes no more to this one then)
                nxt = f"{path}.{len(segs) + 1}"
                if os.path.exists(nxt):
                    chunk = fh.readline()
                    if not chunk:
                        if buf:
                            fail(lineno, "a segment that ends inside a line")
                        fh.close()
                        fh = open(nxt, encoding="utf-8", errors="surrogateescape", newline="\n")
                        segs.append(nxt)
                        seg_first, lineno, last = True, 0, time.monotonic()
                        continue
            if not chunk:
                if args.idle and time.monotonic() - last > args.idle:
                    problems.append(f"the stream stopped growing for {args.idle:g} s with no run_end "
                                    f"(the run ended early, or the Warden was killed)")
                    break
                time.sleep(0.1)
                continue
            buf += chunk
            if not buf.endswith("\n"):
                continue
            raw, buf = buf, ""
            lineno += 1
            last = time.monotonic()
            if not raw.startswith("{"):
                continue
            try:
                rec = json.loads(raw)
            except ValueError:
                fail(lineno, "a line that is not JSON")
            if not isinstance(rec, dict):
                fail(lineno, "a record that is not a JSON object")
            # v1.36 (D9): a segment begins with a checkpoint that names it and the
            # chain value the one before ended on; no other record names one
            if seg_first or (rec.get("event") == "checkpoint" and ("segment" in rec or "prev_chain" in rec)):
                if rec.get("event") != "checkpoint" or run is None or rec.get("run") != run or \
                        rec.get("segment") != len(segs) or rec.get("prev_chain") != chained["head"].hex():
                    fail(lineno, f"segment {len(segs)} does not begin with a checkpoint of this run that names "
                                 f"it and the chain value segment {len(segs) - 1} ended on")
                seg_first = False
            if run is None:
                if rec.get("event") != "run_start":
                    continue
                run = rec.get("run")
                # v1.41: the chain's format (chain-2, or a v1.40 stream's chain-1)
                fmt = cdx.log_format(rec.get("log"))
                if fmt is None:
                    fail(lineno, f"run_start's integrity format {rec.get('log')!r} is not one this exporter reads")
                chained["head"], chained["fmt"] = fmt["iv"], fmt
                ex = Exporter(args.policy, args.device, policy_caps(args.checker, args.policy))
            if "run" not in rec and rec.get("event") != "run_start":
                continue                # step 9 (review): as batch mode does (a Warden before 1.35's
                                        # basic gate wrote its pathology report unprefixed)
            if rec.get("run") != run:
                fail(lineno, "a record of another run")
            cdx._chain_step(chained, raw, rec, lineno, ndec, fail)   # each record checked as it is chained
            if "decision_final" in rec and rec.get("event") is None:
                if rec.get("seq") != ndec:
                    fail(lineno, f"seq {rec.get('seq')} where {ndec} was expected")
                ndec += 1
            try:
                evs = ex.feed(rec)
            except (KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
                fail(lineno, f"a record the exporter cannot read ({type(e).__name__}: {e})")
            if rec.get("event") == "run_start" and "decision_final" not in rec:
                check_policy(ex, rec)           # review: before its event is written
            for ev in evs:
                if keep(ev):
                    out.write(dumps(ev) + "\n")
            out.flush()
            if rec.get("event") == "run_end":
                ended = True
    except ExportError as e:
        # review: whatever stops the follow, the last event says so
        if ex is None:
            raise
        problems.append(str(e))
    finally:
        fh.close()
    if ex is None:
        raise ExportError(f"{path}: no run_start")
    for ev in ex.finish():
        if keep(ev):
            out.write(dumps(ev) + "\n")
    dry = False
    if ended:
        ok, probs, _, dry = audit(args, segs)
        problems += probs
    else:
        ok = False
    out.write(dumps(audit_event(ex, ok and not problems, "follow", problems, dry)) + "\n")
    out.flush()
    if not (ok and not problems):
        # v1.40 (Sentinel's live test): why, on the screen too, not only in
        # the verdict event the SIEM gets
        for p in problems[:5] or ["the whole stream's audit did not pass"]:
            print(f"varek_ocsf: the audit failed: {p}", file=sys.stderr)
        if len(problems) > 5:
            print(f"varek_ocsf: ... and {len(problems) - 5} more, in the audit's verdict event", file=sys.stderr)
    return 0 if ok and not problems else 1


def cmd_verify(args):
    log, d = private_copy(args.log)
    try:
        return _verify(args, log)
    except (ExportError, cdx.StreamError) as e:
        raise as_given(e, log, args.log) from None
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _verify(args, log):
    evs = []
    for i, line in enumerate(open(args.verify, encoding="utf-8"), 1):
        if line.strip():
            try:
                evs.append(json.loads(line))
            except ValueError:
                raise ExportError(f"{args.verify}:{i}: not JSON")
    if not evs:
        raise ExportError(f"{args.verify}: no events")
    device = ((evs[0].get("device") or {}).get("name")) or ""
    # review: the stream itself is audited (signatures, certificates, every
    # check), not only its chain, which anyone can recompute
    ok, _, text, dry = audit(args, log)
    if not ok:
        sys.stderr.write(text.replace(log, args.log))     # the file given, not the copy
        raise ExportError("the audit refuses the stream: its events cannot be the evidence of a run")
    recs, _ = run_records(log, args.allow_incomplete)
    ex = Exporter(args.policy, device, policy_caps(args.checker, args.policy))
    want = []
    for r in recs:
        want += ex.feed(r)
        if r.get("event") == "run_start":
            check_policy(ex, r)
    want += ex.finish()
    last = evs[-1]
    v = (last.get("unmapped") or {}).get("varek", {}) if isinstance(last.get("unmapped"), dict) else {}
    if not isinstance(v, dict) or v.get("event") != "audit" or not isinstance(v.get("audit"), dict):
        raise ExportError("the last event is not the audit's verdict (events were cut off, or added)")
    if v["audit"].get("passed") is not True:
        raise ExportError("the audit's verdict in the events is that the stream did not pass")
    # review: the verdict event is compared too, as the exporter writes it
    mode = v["audit"].get("mode")
    if mode not in ("batch", "follow") or last != audit_event(ex, True, mode, [], dry):
        raise ExportError("the audit's verdict event is not the one the exporter writes for this stream "
                          "(it was edited)")
    got = evs[:-1]
    for i, (g, w) in enumerate(zip(got, want), 1):
        if g != w:
            rid = (w.get("unmapped") or {}).get("varek", {}).get("report_id") or w["metadata"]["uid"]
            raise ExportError(f"event {i} is not the one the exporter writes from its record ({rid}): "
                              f"it was edited, or events were removed or reordered")
    if len(got) != len(want):
        raise ExportError(f"{len(got)} events where the stream gives {len(want)}: events were "
                          f"{'removed' if len(got) < len(want) else 'added'}")
    print(f"varek_ocsf: {len(got)} events are the stream's ({len(recs)} records, chain intact)")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Export a VAREK verdict stream as OCSF 1.9.0 events "
                                             "(OCSF is an LF Projects series; VAREK is not affiliated with it).")
    ap.add_argument("--log", help="the verdict stream (batch, --verify)")
    ap.add_argument("--follow", metavar="STREAM", help="tail a live stream")
    ap.add_argument("--verify", metavar="EVENTS", help="check EVENTS against --log")
    ap.add_argument("--policy", required=True, help="the policy file the run used")
    ap.add_argument("--checker", help="tools/vdp_cert_check (for the audit)")
    ap.add_argument("--pubkey")
    ap.add_argument("--key-chain", metavar="DIR", help="v1.49: key hand-overs; the audit follows them from "
                    "--pubkey (varek_audit.py --key-chain)")
    ap.add_argument("--anchor")
    ap.add_argument("--allow-incomplete", action="store_true")
    ap.add_argument("--device", default=os.uname().nodename, help="the host's name in each event's device")
    ap.add_argument("--idle", type=float, default=0.0, help="--follow: seconds without a new record before "
                                                            "the run is taken to have ended early (default 0: "
                                                            "wait for run_end; an agent may be quiet for long)")
    ap.add_argument("--output", "-o")
    ap.add_argument("--from-position", type=int, metavar="N",
                    help="v1.40: write the events from the first whose record is at position N or later "
                         "(the rest of an export that failed partway; the stream is audited whole)")
    args = ap.parse_args(argv)
    if args.key_chain and not args.pubkey:
        ap.error("--key-chain follows hand-overs from the key --pubkey names: give --pubkey")
    try:
        if not args.checker:
            ap.error("exporting and --verify need --checker (the stream is audited)")
        if args.from_position is not None and args.from_position < 1:
            ap.error("--from-position: a position is 1 or more")
        if args.verify:
            if not args.log:
                ap.error("--verify needs --log")
            if args.from_position is not None:
                ap.error("--verify checks a whole export; --from-position is for writing one")
            return cmd_verify(args)
        if args.follow:
            return cmd_follow(args)
        if not args.log:
            ap.error("give --log, --follow or --verify")
        return cmd_batch(args)
    except (ExportError, cdx.StreamError) as e:
        print(f"varek_ocsf: {e}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        # v1.40: what reads the events went away (`varek export`'s sender,
        # failed: it says why); no traceback burying its message. stdout
        # goes to /dev/null so the flush at exit does not raise again.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        return EXIT_READER_GONE


EXIT_READER_GONE = 3                    # the events' reader closed the pipe


if __name__ == "__main__":
    sys.exit(main())
