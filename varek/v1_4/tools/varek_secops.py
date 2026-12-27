#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
varek_secops.py — v1.44 (docs/security/v1.39-security-operations.md, section 6):
Google Security Operations export. Each OCSF 1.9.0 event tools/varek_ocsf.py
writes (one JSON object per line, from an audited verdict stream) is sent as
one UDM event (Google's Unified Data Model) to a Google SecOps instance,
through the Chronicle API's events:import (decision G2). The export writes the
UDM itself (G1), so the policy line, its text, the three-state verdict and the
policy's SHA-256 reach the record the rules read, not only the raw log.

A UDM event carries (G4):
  * metadata: event_type from the OCSF class and activity (FILE_OPEN,
    FILE_CREATION, FILE_MODIFICATION, FILE_DELETION, FILE_READ,
    PROCESS_LAUNCH, NETWORK_CONNECTION, NETWORK_HTTP, else GENERIC_EVENT;
    GENERIC_EVENT too for an event that lacks the noun its type needs),
    the vendor and product, the Warden's version, the decision's time,
    the OCSF class and activity, the one line the OTLP export writes, and
    the run and record's position (product_log_id);
  * principal: the host and the agent's process and user (v1.47 step 6: an
    approval's or a revocation's, the person: from an identity provider, the
    subject, their email address and name);
  * target: the file, the launched program, or the host, address, port and
    URL;
  * security_result: ALLOW or BLOCK, the policy line and its text, the
    severity (MEDIUM a refusal, HIGH a failed audit, INFORMATIONAL a dry
    run's let-through and an allowed call), the three-state verdict;
  * additional: varek_decision, varek_verdict, varek_mode, varek_rule,
    varek_policy_name, varek_policy_sha256, varek_run, varek_agent,
    varek_position, varek_event, an audit's varek_audit_passed,
    varek_audit_mode and varek_audit_problems, a hold's or a deferral's
    varek_ending (v1.44 step 2: what the YARA-L rules read), varek_labels,
    varek_held and varek_egress (v1.46 step 6), varek_approver (who
    approved, denied or revoked: a user's name, root, or idp:ISSUER#SUBJECT)
    and varek_idp_issuer (v1.47 step 6), an MCP call's
    varek_mcp_arguments (the arguments it was decided on, as JSON),
    varek_mcp_arguments_sha256 (record-args=hash), varek_mcp_narrowed and
    varek_mcp_sent_sha256 (v1.48 step 6), run_start's
    varek_sign_key_store (v1.49 step 5: file, pkcs11 or tpm2), and the whole
    OCSF event as JSON in
    ocsf_event, so nothing the OCSF export says is lost on the way.

v1.59 (docs/security/v1.59-secops-feed.md) adds two ways to send the OCSF
lines themselves, as raw logs, which VAREK's parser in the instance
(integrations/secops/parser) turns into the same UDM event:
  * --content raw: the Chronicle API's logs:import, with the same sign-in, as
    the log type --log-type names;
  * --feed: a webhook data feed of the instance's, its endpoint and two keys
    from the settings file `varek secops setup` writes, or from the
    environment. --content udm sends a feed of the log type UDM the finished
    events instead.
Google accepting a raw log says that it has it, not that it was parsed.

Every request to a Google API (events:import, logs:import, a feed's endpoint, and a service account's token
from oauth2.googleapis.com) names VAREK: the header `x-app-name: VAREK` and a
User-Agent `VAREK varek-secops`. The metadata server is the VM's own, not a
Google API, and gets neither.

Usage:
    varek_secops.py [EVENTS | -] --project ID --customer-id ID [--region us]
                    [--api-version v1alpha] [--endpoint URL]
                    [--auth auto|metadata|key-file|token] [--token-env ENVVAR] [--ca FILE]
                    [--batch N] [--max-bytes N] [--interval SECONDS] [--timeout SECONDS] [--retries N]
        EVENTS: a file of OCSF events, or - (the default) for standard input,
        read as it arrives (a pipe from varek_ocsf.py --follow sends each
        event within --interval seconds of its being written).
        --project: the Google Cloud project the instance is bound to (default:
        SECOPS_PROJECT, else GOOGLE_CLOUD_PROJECT).
        --customer-id: the instance's customer id (default: SECOPS_CUSTOMER_ID).
        --region: the instance's region (default: SECOPS_REGION, else us).
        --api-version: the Chronicle API's version (default v1alpha: the
        method is a preview; when Google moves it, this changes, not VAREK).
        --endpoint: the API's base URL, if not https://REGION-chronicle.googleapis.com.
        --auth: how the OAuth token (scope cloud-platform) is had (G3):
          auto (the default): key-file if GOOGLE_APPLICATION_CREDENTIALS is
            set, else metadata;
          metadata: the Compute Engine VM's own service account, from its
            metadata server, with no secret on the host;
          key-file: a service account's key file, the one
            GOOGLE_APPLICATION_CREDENTIALS names: its JWT is signed through
            the `cryptography` package on the host's OpenSSL;
          token: a token already had, from the variable --token-env names
            (default GOOGLE_OAUTH_ACCESS_TOKEN).
        A credential is never taken from a command line.
        --ca: certificate authorities to trust, if not the system's (the
        names are always checked).
        --max-bytes: a request's body at most (default 900000; raw logs and a
        feed 2000000, and 1000 lines: what Google calls optimal).
    varek_secops.py [EVENTS | -] --content raw [--log-type VAREK_CUSTOM] ...
        The rest as above; --api-version is v1.
    varek_secops.py [EVENTS | -] --feed [--feed-settings FILE] [--content raw|udm] ...
        --feed-settings: default SECOPS_FEED_SETTINGS, else
        /etc/varek/secops-feed.conf. Its lines, each of which an environment
        variable of the same name takes the place of:
          SECOPS_FEED_URL=      the feed's endpoint, ending in :importPushLogs
          SECOPS_FEED_API_KEY=  the API key, restricted to the Chronicle API
          SECOPS_FEED_SECRET=   the feed's secret key
          SECOPS_FEED_CONTENT=  raw (the default) or udm
        A file that others can read or write is refused. The endpoint must be
        https, on a Chronicle API host.
    varek_secops.py --setup [--feed-settings FILE] [--content raw|udm]
        Asks for the endpoint and both keys at a terminal, the keys not shown,
        writes the file, and offers to send one test event.
    A redirect is never followed: a credential goes to no other host.
    A request refused for a reason a retry can mend (429, 500, 502, 503, 504,
    or no answer) is sent again, --retries times at most, waiting longer each
    time (or as Retry-After says; raw logs and a feed wait 30 seconds or more
    after a 429, as Google asks); a request too large (413, or a 400 that
    says its payload exceeds the limit) is split; a 401 gets a new token
    once; any other refusal ends the export with exit 1, naming the position
    the events not sent begin at (their record's, unmapped.varek.position):
    `varek export --from-position N` sends them, and the stream's events from
    there on.
    After a 5xx or no answer, Google may have taken the request already. Sent
    again, a feed's and events:import's events are then in the instance twice,
    with the same product_log_id; logs:import keeps one (measured December 26,
    2026). The export ends by saying how many events that may be.

Exit status: 0 every event sent and accepted; 1 an event not accepted; 2 the
input is not OCSF events, or the arguments or settings are wrong.
"""
import argparse
import base64
import datetime
import json
import os
import re
import socket
import ssl
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from varek_otel import _get, _object, lines_of, log_record, position_of, resume_note  # noqa: E402

API_VERSION = "v1alpha"
REGION = "us"
SCOPE = "https://www.googleapis.com/auth/cloud-platform"
METADATA = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
TOKEN_URI = "https://oauth2.googleapis.com/token"
VENDOR = "Sober Agentic Infrastructure"
PRODUCT = "VAREK"
# Every request to a Google API names the product: the x-app-name header, and
# a User-Agent that starts with it (the SecOps partner agreement's section 1.3:
# "a specific user-agent ('x-app-name') ... identifying the Partner product")
APP_NAME = "VAREK"
API_HEADERS = {"x-app-name": APP_NAME, "User-Agent": APP_NAME + " varek-secops"}
RETRY_STATUS = (429, 500, 502, 503, 504)
RAW_API_VERSION = "v1"         # v1.59: logs:import is in it; events:import is v1alpha's only
LOG_TYPE = "VAREK_CUSTOM"      # v1.59 (D3): what Google makes of a custom log type named VAREK
RAW_BODY, RAW_LINES = 2_000_000, 1000        # v1.59: a batch of raw logs, "optimal" on Google's page
FEED_SETTINGS = "/etc/varek/secops-feed.conf"
FEED_NAMES = ("SECOPS_FEED_URL", "SECOPS_FEED_API_KEY", "SECOPS_FEED_SECRET", "SECOPS_FEED_CONTENT")
MAX_BODY = 900_000             # well inside Google's limit, measured in the development instance
                               # (December 11, 2026, section 6): a 4.37 MB request and a 3.9 MB event
                               # taken, a 4.3 MB event and a 9 MB request refused

# OCSF class -> {activity_id: UDM event_type}; anything else is GENERIC_EVENT
FILE_TYPES = {14: "FILE_OPEN", 1: "FILE_CREATION", 3: "FILE_MODIFICATION", 5: "FILE_MODIFICATION",
              6: "FILE_MODIFICATION", 4: "FILE_DELETION", 2: "FILE_READ"}
EVENT_TYPES = {1001: FILE_TYPES, 1007: {1: "PROCESS_LAUNCH"}, 4001: {1: "NETWORK_CONNECTION", 5: "NETWORK_CONNECTION"},
               4002: None}       # HTTP: every method is NETWORK_HTTP
SEVERITY = {1: "INFORMATIONAL", 2: "LOW", 3: "MEDIUM", 4: "HIGH", 5: "CRITICAL", 6: "CRITICAL"}


class SecOpsError(Exception):
    pass


# ---------------------------------------------------------------- mapping --

def _iso(ms):
    return (datetime.datetime.fromtimestamp(ms / 1000.0, datetime.timezone.utc)
            .isoformat(timespec="milliseconds").replace("+00:00", "Z"))


def _event_type(ev):
    by_act = EVENT_TYPES.get(ev.get("class_uid"), {})
    if ev.get("class_uid") == 4002:
        return "NETWORK_HTTP"
    return (by_act or {}).get(ev.get("activity_id"), "GENERIC_EVENT")


def _has_nouns(etype, udm):
    """the nouns UDM needs for an event type (an event without them is refused)"""
    if etype == "GENERIC_EVENT":
        return True
    if not _get(udm, "principal", "hostname"):
        return False
    t = udm.get("target") or {}
    if etype.startswith("FILE_"):
        return bool(_get(t, "file", "full_path"))
    if etype == "PROCESS_LAUNCH":
        return bool(_get(t, "process", "file", "full_path"))
    if etype.startswith("NETWORK_"):
        return bool(t.get("hostname") or t.get("ip"))
    return True


def _clean(d):
    """drop empty values, nested"""
    if isinstance(d, dict):
        out = {k: _clean(v) for k, v in d.items()}
        return {k: v for k, v in out.items() if v not in (None, "", [], {})}
    if isinstance(d, list):
        return [x for x in (_clean(v) for v in d) if x not in (None, "", [], {})]
    return d


def udm(ev, line=None):
    """One OCSF event -> one UDM event"""
    if not isinstance(ev, dict) or "class_uid" not in ev:
        raise SecOpsError("not an OCSF event (no class_uid)")
    v = _get(ev, "unmapped", "varek") or {}
    pol = ev.get("policy") if isinstance(ev.get("policy"), dict) else {}
    agent = ev.get("ai_agent") if isinstance(ev.get("ai_agent"), dict) else {}
    dev = ev.get("device") if isinstance(ev.get("device"), dict) else {}
    t = ev.get("time")
    run = _get(ev, "metadata", "correlation_uid") or ""
    pos = position_of(ev)
    pline = v.get("policy_line")
    pline = pline if isinstance(pline, int) and pline > 0 else None
    audit = v.get("event") == "audit"
    passed = bool(_get(v, "audit", "passed")) if audit else None
    decision = v.get("decision_final")
    dry = v.get("mode") == "dry_run"

    meta = {
        "event_timestamp": _iso(t) if isinstance(t, (int, float)) and t > 0 else _iso(time.time() * 1000),
        "event_type": _event_type(ev),
        "vendor_name": VENDOR, "product_name": PRODUCT,
        "product_version": _get(ev, "metadata", "product", "version"),
        "product_event_type": ev.get("type_name") or ev.get("class_name"),
        "description": log_record(ev, full_event=False)["body"]["stringValue"],
        "product_log_id": f"{run}/{pos}" if run and pos else (_get(ev, "metadata", "uid") or None),
    }
    pid = _get(ev, "actor", "process", "pid")
    principal = {
        "hostname": dev.get("hostname") or dev.get("name"),
        "application": agent.get("name"),
        "process": {"pid": str(pid) if pid else None},
        "user": {"userid": _get(ev, "actor", "user", "uid") or _get(ev, "actor", "process", "user", "uid")},
    }
    if str(_get(ev, "actor", "user", "uid_alt") or "").startswith("idp:"):    # v1.47 step 6: an IdP's subject
        principal["user"]["user_display_name"] = _get(ev, "actor", "user", "name")
        if _get(ev, "actor", "user", "email_addr"):
            principal["user"]["email_addresses"] = [_get(ev, "actor", "user", "email_addr")]
    target = {}
    if isinstance(ev.get("file"), dict):
        target["file"] = {"full_path": ev["file"].get("path")}
    if isinstance(ev.get("process"), dict):
        p = ev["process"]
        tp = {"pid": str(p["pid"]) if p.get("pid") else None, "file": {"full_path": _get(p, "file", "path")}}
        target["process"] = tp
    dst = ev.get("dst_endpoint") if isinstance(ev.get("dst_endpoint"), dict) else {}
    if dst.get("hostname") or _get(ev, "http_request", "url", "hostname"):
        target["hostname"] = dst.get("hostname") or _get(ev, "http_request", "url", "hostname")
    if dst.get("ip"):
        target["ip"] = [dst["ip"]]
    if isinstance(dst.get("port"), int):
        target["port"] = dst["port"]
    url = _get(ev, "http_request", "url", "url_string") or _get(ev, "api", "service", "name")
    if url:
        target["url"] = url
    if _get(ev, "api", "operation"):
        target["resource"] = {"name": _get(ev, "api", "operation")}
    if not target and _object(ev):
        target["resource"] = {"name": _object(ev)}

    out = {"metadata": meta, "principal": principal, "target": target}
    if ev.get("class_uid") == 4002 and _get(ev, "http_request", "http_method"):
        out["network"] = {"http": {"method": ev["http_request"]["http_method"]}}

    if audit:
        sr = {"severity": "INFORMATIONAL" if passed else "HIGH",
              "summary": "the run's audit " + ("passed" if passed else "failed"),
              "description": "VAREK audit: " + ("PASS" if passed else "FAIL")}
    elif decision in ("ALLOW", "DENY"):
        enforced_deny = decision == "DENY" and not dry
        sr = {"action": ["BLOCK" if enforced_deny else "ALLOW"],
              "rule_name": f"policy line {pline}" if pline else v.get("rule"),
              "rule_id": str(pline) if pline else None,
              "summary": pol.get("desc"),
              "severity": "MEDIUM" if enforced_deny else "INFORMATIONAL",
              "description": f"VAREK verdict {v.get('decision') or 'UNKNOWN'}: {decision}"
                             + (f" by {v['rule']}" if v.get("rule") else "")
                             + (" (dry run: let through, not enforced)" if dry and decision == "DENY" else "")}
    else:
        sr = {"severity": SEVERITY.get(ev.get("severity_id"), "INFORMATIONAL"),
              "description": f"VAREK {v.get('event') or ev.get('class_name')}"}
    out["security_result"] = [sr]

    md = _get(ev, "api", "request", "data")
    md = md if isinstance(md, dict) else {}
    extra = {
        "varek_decision": decision, "varek_verdict": v.get("decision"), "varek_mode": v.get("mode"),
        "varek_rule": v.get("rule"),
        "varek_policy_line": str(pline) if pline else None,
        "varek_policy_name": pol.get("name"), "varek_policy_sha256": pol.get("uid"),
        "varek_run": run or None, "varek_agent": agent.get("name"),
        "varek_position": str(pos) if pos else None, "varek_event": v.get("event"),
        "varek_audit_passed": ("true" if passed else "false") if audit else None,
        # v1.44 step 2: what the YARA-L rules group on, as plain strings (G6)
        "varek_audit_mode": _get(v, "audit", "mode") if audit else None,
        "varek_audit_problems": (json.dumps(_get(v, "audit", "problems"), separators=(",", ":"))
                                 if audit and _get(v, "audit", "problems") else None),
        "varek_ending": v.get("ending") if isinstance(v.get("ending"), str) else None,
        # v1.46 step 6: the labels held (a decision's: the set it was decided with; a label record's: the
        # ones it adds, and varek_held the set after), and whether the call sends (varek_label_egress_refused)
        "varek_labels": v.get("labels") if isinstance(v.get("labels"), str) else None,
        "varek_held": v.get("held") if isinstance(v.get("held"), str) else None,
        "varek_egress": "true" if v.get("egress") is True else None,
        # v1.47 step 6: who approved, denied or revoked, and the identity provider that signed them in
        "varek_approver": next((x for x in (v.get("approver"), v.get("revoker")) if isinstance(x, str) and x), None),
        "varek_idp_issuer": (_get(ev, "actor", "user", "domain")
                             if str(_get(ev, "actor", "user", "uid_alt") or "").startswith("idp:") else None),
        # v1.48 step 6: an MCP call's arguments as decided (or their digest), narrowed, and the body sent
        "varek_mcp_arguments": (json.dumps({k: md[k] for k in ("arguments", "other_members") if k in md},
                                           sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                                if "arguments" in md else None),
        "varek_mcp_arguments_sha256": md.get("arguments_sha256") if isinstance(md.get("arguments_sha256"), str) else None,
        "varek_mcp_narrowed": "true" if ("narrowed" in md or "narrowed_sha256" in md) else None,
        "varek_mcp_sent_sha256": _get(md, "sent", "sha256") if isinstance(md.get("sent"), dict) else None,
        # v1.49 step 5: where run_start's signing key is held (file, pkcs11 or tpm2)
        "varek_sign_key_store": (_get(v, "sign_key", "store") if isinstance(_get(v, "sign_key", "store"), str)
                                 else None),
        # v1.51 step 4: under a capped line, which use of its grant an allowed call is and the grant's count
        # (a grant event's count), and a grant event's line's cap
        "varek_grant_use": str(v["grant_use"]) if type(v.get("grant_use")) is int else None,
        "varek_grant_count": next((str(x) for x in (v.get("grant_count"),
                                                    v.get("count") if v.get("event") == "grant" else None)
                                   if type(x) is int), None),
        "varek_max_count": str(v["max_count"]) if type(v.get("max_count")) is int else None,
        "varek_single_use": ("true" if v["single_use"] else "false") if type(v.get("single_use")) is bool else None,
        "ocsf_event": line if line is not None else json.dumps(ev, sort_keys=True, separators=(",", ":")),
    }
    out["additional"] = {k: x for k, x in extra.items() if x not in (None, "")}
    out = _clean(out)
    if not _has_nouns(out["metadata"]["event_type"], out):
        out["metadata"]["event_type"] = "GENERIC_EVENT"
    return out


def body_of(events):
    return json.dumps({"inline_source": {"events": [{"udm": e} for e in events]}},
                      separators=(",", ":")).encode()


def _udm_size(e):
    return len(json.dumps({"udm": e}, separators=(",", ":"))) + 1


def batches(events, limit=MAX_BODY, most=100, body=body_of, size_of=_udm_size):
    """events -> lists whose request body stays under `limit` bytes"""
    empty = len(body([]))
    out, size = [], empty
    for e in events:
        n = size_of(e)
        if out and (size + n > limit or len(out) >= most):
            yield out
            out, size = [], empty
        out.append(e)
        size += n
    if out:
        yield out


# ---------------------------------------------------------------- sending --

def import_url(project, region, customer, api_version=API_VERSION, endpoint=None):
    if not project:
        raise SecOpsError("no Google Cloud project: give --project, or set SECOPS_PROJECT or GOOGLE_CLOUD_PROJECT")
    if not customer:
        raise SecOpsError("no instance: give --customer-id, or set SECOPS_CUSTOMER_ID")
    if not region:
        raise SecOpsError("no region: give --region, or set SECOPS_REGION")
    base = (endpoint or f"https://{region}-chronicle.googleapis.com").rstrip("/")
    p = urllib.parse.urlsplit(base)
    if p.scheme != "https" and p.hostname not in ("127.0.0.1", "localhost"):
        raise SecOpsError(f"{base}: not an https URL")
    return (f"{base}/{_q(api_version)}/projects/{_q(project)}/locations/{_q(region)}"
            f"/instances/{_q(customer)}/events:import")


def _q(x):
    return urllib.parse.quote(str(x), safe="")


def logs_url(project, region, customer, log_type, api_version=RAW_API_VERSION, endpoint=None):
    """v1.59: logs:import's, for raw logs of a log type"""
    if not re.fullmatch(r"[A-Z0-9_]{1,128}", log_type or ""):
        raise SecOpsError(f"the log type {log_type!r}: capital letters, digits and _")
    url = import_url(project, region, customer, api_version, endpoint)
    return url[:-len("/events:import")] + f"/logTypes/{log_type}/logs:import"


# ------------------------------------------------- v1.59: a feed's settings --

def feed_url(url):
    """the endpoint a feed's Details tab gives, checked: the keys go nowhere else"""
    p = urllib.parse.urlsplit(url or "")
    try:
        host, port = p.hostname or "", p.port
    except ValueError:
        host, port = "", None
    if p.query or p.fragment or p.username is not None or p.password is not None:
        raise SecOpsError("the feed's endpoint has more than an address in it: give the URL alone, without a key "
                          "(everything up to and including :importPushLogs)")
    here = p.scheme == "http" and host in ("127.0.0.1", "localhost")                   # tests: a stand-in
    google = p.scheme == "https" and port in (None, 443) and re.fullmatch(
        r"(?:[a-z0-9-]+-)?chronicle\.googleapis\.com|chronicle\.[a-z0-9-]+\.rep\.googleapis\.com", host)
    if not here and not google:
        raise SecOpsError(f"the feed's endpoint is on {p.scheme or 'no scheme'}://{host or '(no host)'}: it must be https, on a "
                          "Chronicle API host (REGION-chronicle.googleapis.com)")
    if not re.fullmatch(r"/[A-Za-z0-9._~/-]+:importPushLogs", p.path):
        raise SecOpsError("the feed's endpoint does not end in :importPushLogs: copy it whole from the feed's Details "
                          "tab (Endpoint Information), not the console's address")
    return url


def _feed_key(name, val):
    if not val:
        raise SecOpsError(f"no {name}: run `varek secops setup`, or set it in the environment")
    if not re.fullmatch(r"[\x21-\x7e]{8,4096}", val):
        raise SecOpsError(f"{name} is not a key: 8 or more characters, with no space or line break")
    return val


def read_feed_settings(path):
    """the settings file's values; {} if there is none. One others can read or write is refused"""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    except OSError as e:
        raise SecOpsError(f"{path} can't be read: {e.strerror}")
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise SecOpsError(f"{path} is not a file")
    with os.fdopen(fd, encoding="utf-8", errors="replace") as fh:
        if st.st_mode & 0o077 or st.st_uid not in (0, os.geteuid()):
            raise SecOpsError(f"{path} holds the feed's keys and others can read or change it: it must be its owner's "
                              f"alone (chmod 600), and yours or root's")
        text = fh.read(65536)
    out = {}
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        k, eq, v = line.partition("=")
        if not eq or k.strip() not in FEED_NAMES or k.strip() in out:
            raise SecOpsError(f"{path} line {n}: one each of {', '.join(x + '=' for x in FEED_NAMES)}")
        out[k.strip()] = v.strip()
    return out


def feed_settings(path, env):
    """(endpoint, API key, secret key, content), from the environment, else the file"""
    names = FEED_NAMES[:3]
    kept = {} if all(env.get(n) for n in names) else read_feed_settings(path)
    got = {n: env.get(n) or kept.get(n) for n in FEED_NAMES}
    if not any(got[n] for n in names):
        raise SecOpsError(f"no feed is set up (no {path}): run `varek secops setup`")
    content = got["SECOPS_FEED_CONTENT"] or "raw"
    if content not in ("raw", "udm"):
        raise SecOpsError("SECOPS_FEED_CONTENT is raw or udm")
    if not got["SECOPS_FEED_URL"]:
        raise SecOpsError("no SECOPS_FEED_URL: run `varek secops setup`, or set it in the environment")
    return (feed_url(got["SECOPS_FEED_URL"]), _feed_key("SECOPS_FEED_API_KEY", got["SECOPS_FEED_API_KEY"]),
            _feed_key("SECOPS_FEED_SECRET", got["SECOPS_FEED_SECRET"]), content)


def write_feed_settings(path, url, key, secret, content):
    """its owner's alone from the first byte, and whole or not at all"""
    text = ("# VAREK: a Google Security Operations webhook feed (varek secops setup). Keep it secret.\n"
            f"SECOPS_FEED_URL={url}\nSECOPS_FEED_API_KEY={key}\nSECOPS_FEED_SECRET={secret}\n"
            f"SECOPS_FEED_CONTENT={content}\n")
    fd, tmp = tempfile.mkstemp(prefix=".secops-feed-", dir=os.path.dirname(os.path.abspath(path)))   # 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _signed_jwt(key, now):
    """a service account's JWT for the token endpoint, RS256, through
    `cryptography` on the host's OpenSSL (VAREK implements no cryptography)"""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    try:
        pk = serialization.load_pem_private_key(key["private_key"].encode(), password=None)
    except (ValueError, TypeError) as e:
        raise SecOpsError(f"the key file's private key can't be read: {type(e).__name__}")
    if not isinstance(pk, rsa.RSAPrivateKey):
        raise SecOpsError("the key file's private key is not an RSA key")
    head = {"alg": "RS256", "typ": "JWT"}
    if key.get("private_key_id"):
        head["kid"] = key["private_key_id"]
    claims = {"iss": key["client_email"], "scope": SCOPE, "aud": key.get("token_uri") or TOKEN_URI,
              "iat": int(now), "exp": int(now) + 3600}
    msg = _b64(json.dumps(head, separators=(",", ":")).encode()) + "." + \
        _b64(json.dumps(claims, separators=(",", ":")).encode())
    sig = pk.sign(msg.encode(), padding.PKCS1v15(), hashes.SHA256())
    return msg + "." + _b64(sig)


class Token:
    """an OAuth bearer token for the Chronicle API, had again before it expires"""

    def __init__(self, auth, env, token_env="GOOGLE_OAUTH_ACCESS_TOKEN", ctx=None, timeout=10.0):
        self.env, self.ctx, self.timeout, self.token_env = env, ctx, timeout, token_env
        if auth == "auto":
            auth = "key-file" if env.get("GOOGLE_APPLICATION_CREDENTIALS") else "metadata"
        self.auth = auth
        self.value, self.expires, self.key = None, 0.0, None
        if auth == "key-file":
            path = env.get("GOOGLE_APPLICATION_CREDENTIALS")
            if not path:
                raise SecOpsError("--auth key-file: the environment variable GOOGLE_APPLICATION_CREDENTIALS "
                                  "(the service account's key file) is not set")
            try:
                with open(path, encoding="utf-8") as fh:
                    key = json.load(fh)
            except (OSError, ValueError) as e:
                raise SecOpsError(f"the key file GOOGLE_APPLICATION_CREDENTIALS names can't be read: "
                                  f"{getattr(e, 'strerror', None) or type(e).__name__}")
            if not isinstance(key, dict) or key.get("type") != "service_account" or \
                    not key.get("client_email") or not key.get("private_key"):
                raise SecOpsError("the key file GOOGLE_APPLICATION_CREDENTIALS names is not a service "
                                  "account's key (type service_account, client_email, private_key)")
            self.key = key
        elif auth == "token":
            if not env.get(token_env):
                raise SecOpsError(f"--auth token: the environment variable {token_env} is not set")
        elif auth != "metadata":
            raise SecOpsError(f"--auth {auth}: auto, metadata, key-file or token")

    def get(self, fresh=False):
        if self.auth == "token":
            return self.env[self.token_env]
        if self.value and not fresh and time.time() < self.expires - 300:
            return self.value
        opener = None
        if self.auth == "key-file":
            url = self.key.get("token_uri") or TOKEN_URI
            data = urllib.parse.urlencode({"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                                           "assertion": _signed_jwt(self.key, time.time())}).encode()
            req = urllib.request.Request(url, data=data, method="POST",
                                         headers={"Content-Type": "application/x-www-form-urlencoded", **API_HEADERS})
        else:
            base = self.env.get("VAREK_GCE_METADATA") or METADATA          # tests: a stand-in
            url = base + "?" + urllib.parse.urlencode({"scopes": SCOPE})
            req = urllib.request.Request(url, headers={"Metadata-Flavor": "Google"})
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # never through a proxy
        where = url.split("?")[0]
        try:
            if opener:
                r = opener.open(req, timeout=self.timeout)
            else:
                r = urllib.request.urlopen(req, timeout=self.timeout,
                                           context=self.ctx if url.startswith("https:") else None)
            with r:
                ans = json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")
            try:
                j = json.loads(body)
                why = j.get("error_description") or j.get("error") or body
            except ValueError:
                why = body
            raise SecOpsError(f"no token from {where}: HTTP {e.code} {str(why)[:300]}")
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise SecOpsError(f"no token from {where}: {getattr(e, 'reason', e)}")
        if not isinstance(ans, dict) or not ans.get("access_token"):
            raise SecOpsError("the token answer has no access_token")
        self.value = ans["access_token"]
        self.expires = time.time() + float(ans.get("expires_in") or 3600)
        return self.value


def _too_large(code, text):
    if code == 413:
        return True
    if code == 400:
        t = text.lower()
        # Google's development instance answers "request size exceeds 4MB limit"
        # (measured December 11, 2026); the other wordings are kept
        return ("request size exceeds" in t or "payload size exceeds" in t or "request payload size" in t
                or "too large" in t)
    return False


def _refusal(code, text, n):
    msg = f"the Chronicle API refused a request of {n} event(s): HTTP {code}"
    try:
        err = json.loads(text).get("error") or {}
        if isinstance(err, dict):
            msg += f" ({err.get('status')}: {err.get('message')})"
    except (ValueError, AttributeError):
        if text.strip():
            msg += " " + text.strip()[:300]
    return msg


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """v1.59: a redirect is an answer, not a place to send a credential to"""

    def redirect_request(self, *a, **k):
        return None


class Importer:
    """events:import: POSTs a request of UDM events, with retries"""
    slow_429 = False                 # v1.59: raw logs and a feed: 30 seconds or more after a 429
    keeps_one = False                # v1.59: Google keeps one of two identical requests (it answers 200 to both)

    def __init__(self, url, token, ctx=None, timeout=10.0, retries=5, sleep=time.sleep):
        self.url, self.token, self.ctx = url, token, ctx
        self.timeout, self.retries, self.sleep = timeout, retries, sleep
        self.requests = 0
        self.again = self.unclear = 0          # v1.59: events sent again, or not, after a try Google may have taken
        self.opener = urllib.request.build_opener(
            _NoRedirect, *([urllib.request.HTTPSHandler(context=ctx)] if ctx else []))

    body, size_of = staticmethod(body_of), staticmethod(_udm_size)

    def item(self, ev, line):
        """an OCSF event and its line -> what one request carries many of"""
        return udm(ev, line)

    def headers(self):
        return {"Authorization": "Bearer " + self.token.get(), "Content-Type": "application/json", **API_HEADERS}

    def sign_in(self):
        """a refusal of the credentials before anything is read"""
        self.token.get()

    def renew(self):
        """a new token after a 401, if there can be one"""
        if self.token.auth == "token":
            return False
        self.token.get(fresh=True)
        return True

    def refusal(self, code, text, n):
        return _refusal(code, text, n)

    def where(self):
        return self.url

    def send(self, events):
        """send events; a request too large is split in two"""
        delay, renewed, attempt = 1.0, False, 0
        unsure = False               # v1.59: an earlier try of these bytes may have been taken
        body = self.body(events)
        while True:
            req = urllib.request.Request(self.url, data=body, method="POST", headers=self.headers())
            most = 30.0
            try:
                with self.opener.open(req, timeout=self.timeout) as r:
                    r.read()
                self.requests += 1
                if unsure and not self.keeps_one:
                    self.again += len(events)
                return
            except urllib.error.HTTPError as e:
                text = e.read().decode("utf-8", "replace")
                self.requests += 1
                if _too_large(e.code, text) and len(events) > 1:
                    half = len(events) // 2
                    self.send(events[:half])
                    self.send(events[half:])
                    return
                if unsure and self.slow_429 and e.code < 500 and (e.code == 409 or "duplicate" in text.lower()):
                    return           # as Google's pages say it refuses a duplicate: it has the one it had not answered
                if e.code == 401 and not renewed and self.renew():
                    renewed = True
                    continue
                if e.code not in RETRY_STATUS or attempt >= self.retries:
                    if unsure or e.code in RETRY_STATUS and e.code != 429:
                        self.unclear += len(events)
                    raise SecOpsError(self.refusal(e.code, text, len(events)))
                ra = e.headers.get("Retry-After") if e.headers else None
                wait = float(ra) if ra and ra.isdigit() else delay
                unsure = unsure or e.code != 429
                if e.code == 429 and self.slow_429:
                    most = 300.0                               # the burst limit's window is five minutes
                    wait = delay = max(wait, delay, 30.0)
                    print(f"varek_secops: Google asks to slow down (HTTP 429): waiting {min(wait, most):.0f} seconds",
                          file=sys.stderr)
            except (urllib.error.URLError, OSError) as e:
                reason = getattr(e, "reason", e)
                # not where no connection was made: then nothing was sent
                unsure = unsure or not isinstance(reason, (ConnectionRefusedError, socket.gaierror, ssl.SSLError))
                if isinstance(reason, ssl.SSLError) or attempt >= self.retries:
                    self.unclear += len(events) if unsure else 0
                    raise SecOpsError(f"no answer from {self.where()}: {reason}")
                wait = delay
            attempt += 1
            self.sleep(min(wait, most))
            delay = min(delay * 2, most)


def _raw(ev, line):
    if not isinstance(ev, dict) or "class_uid" not in ev:
        raise SecOpsError("not an OCSF event (no class_uid)")
    return line


class LogImporter(Importer):
    """v1.59 (D2 (b)): logs:import: the OCSF lines as raw logs of a log type"""
    slow_429 = keeps_one = True

    @staticmethod
    def body(items):
        return json.dumps({"inline_source": {"logs": items}}, separators=(",", ":")).encode()

    @staticmethod
    def size_of(item):
        return len(json.dumps(item, separators=(",", ":"))) + 1

    def item(self, ev, line):
        _raw(ev, line)
        now, t = time.time() * 1000, ev.get("time")
        t = t if isinstance(t, (int, float)) and t > 0 else now
        return {"data": base64.b64encode(line.encode("utf-8")).decode(), "log_entry_time": _iso(t),
                "collection_time": _iso(max(now, t + 1))}               # Google: after the entry's


class Feed(Importer):
    """v1.59 (D1, D2 (a)): a webhook data feed: one JSON object a line"""
    slow_429 = True

    def __init__(self, url, key, secret, content="raw", ctx=None, timeout=10.0, retries=5, sleep=time.sleep):
        super().__init__(url, None, ctx, timeout, retries, sleep)
        self.key, self.secret, self.content = key, secret, content

    @staticmethod
    def body(items):
        return "\n".join(items).encode("utf-8")

    @staticmethod
    def size_of(item):
        return len(item.encode("utf-8")) + 1

    def item(self, ev, line):
        if self.content == "udm":
            return json.dumps(udm(ev, line), separators=(",", ":"), ensure_ascii=True)
        return _raw(ev, line)

    def headers(self):
        return {"X-goog-api-key": self.key, "X-Webhook-Access-Key": self.secret, "Content-Type": "application/json",
                **API_HEADERS}

    def sign_in(self):
        pass

    def renew(self):
        return False

    def where(self):
        return "the feed at " + (urllib.parse.urlsplit(self.url).hostname or "")

    def refusal(self, code, text, n):
        for k in (self.key, self.secret):                                # should an answer repeat one
            text = text.replace(k, "...")
        msg = _refusal(code, text, n).replace("the Chronicle API refused", self.where() + " refused", 1)
        if code in (400, 401, 403):
            msg += (". Check that the feed is enabled, and that both keys are its current ones: a new secret key ends "
                    "the one before it, and the API key must be allowed the Chronicle API. `varek secops setup` "
                    "takes new ones")
        elif code == 404:
            msg += ". Check the endpoint against the feed's Details tab"
        elif 300 <= code < 400:
            msg += ". A redirect is not followed: the keys go to the feed's own address only"
        return msg


# ------------------------------------------------------------------- main --

def open_feed(a, env, ctx):
    url, key, secret, content = feed_settings(a.feed_settings, env)
    return Feed(url, key, secret, a.content or content, ctx if url.startswith("https:") else None, a.timeout, a.retries)


def test_event(now=None):
    """an OCSF event that says only that the feed was tried: of no run, and no two alike (Google keeps
    one of two identical batches of logs:import)"""
    ms = int((now or time.time()) * 1000)
    uid = "feed-test/" + os.urandom(8).hex()
    return {"class_uid": 6002, "class_name": "Application Lifecycle", "category_uid": 6,
            "category_name": "Application Activity", "activity_id": 99, "activity_name": "Other", "type_uid": 600299,
            "type_name": "Application Lifecycle: Other", "time": ms, "severity_id": 1, "severity": "Informational",
            "message": "a test of the feed, sent by `varek secops setup`",
            "metadata": {"version": "1.9.0", "uid": uid, "log_name": "VAREK feed test",
                         "product": {"name": "VAREK Warden", "vendor_name": VENDOR}},
            "app": {"name": "VAREK feed test", "vendor_name": VENDOR},
            "device": {"type_id": 0, "type": "Unknown", "name": os.uname().nodename},
            "unmapped": {"varek": {"event": "feed_test"}}}


def setup(a, env):
    """v1.59 (D6): `varek secops setup`"""
    import getpass
    if not sys.stdin.isatty():
        print("varek_secops: setup asks for the keys at a terminal, where they aren't shown: run it in one (or write "
              f"{a.feed_settings} yourself, mode 600)", file=sys.stderr)
        return 2
    path = a.feed_settings
    where = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(where) or not os.access(where, os.W_OK):
        print(f"varek_secops: {where} is not a directory you can write in: run it with sudo, or give --feed-settings "
              "FILE", file=sys.stderr)
        return 2
    try:
        print("The endpoint is on the feed's Details tab in Google SecOps (Endpoint Information). The API key is made "
              "in the Google Cloud console and restricted to the Chronicle API. The secret key is the feed's "
              "(Generate Secret Key).")
        if os.path.lexists(path):
            print(f"{path} exists: it is replaced when you finish.")
        url = feed_url(input("Feed endpoint URL: ").strip())
        key = _feed_key("SECOPS_FEED_API_KEY", getpass.getpass("API key (not shown): ").strip())
        secret = _feed_key("SECOPS_FEED_SECRET", getpass.getpass("Feed secret key (not shown): ").strip())
        write_feed_settings(path, url, key, secret, a.content or "raw")
        print(f"Written: {path} (only its owner can read it)")
        if input("Send one test event now? [y/N] ").strip().lower() not in ("y", "yes"):
            return 0
        if a.ca and not os.path.isfile(a.ca):
            raise SecOpsError(f"--ca {a.ca}: no such file")
        ctx = ssl.create_default_context(cafile=a.ca)
        api = Feed(url, key, secret, a.content or "raw", ctx if url.startswith("https:") else None, a.timeout, 1)
        ev = test_event()
        api.send([api.item(ev, json.dumps(ev, sort_keys=True, separators=(",", ":")))])
        print("Google accepted the test event. In a few minutes, search the instance for:\n"
              f"  metadata.product_name = \"VAREK\" AND metadata.product_log_id = \"{ev['metadata']['uid']}\"\n"
              "If nothing is found, the feed works and its log type has no active VAREK parser yet.")
        return 0
    except (KeyboardInterrupt, EOFError):
        print("\nvarek_secops: stopped", file=sys.stderr)
        return 1
    except SecOpsError as e:
        print(f"varek_secops: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"varek_secops: {path}: {e.strerror}", file=sys.stderr)
        return 1


def main(argv=None, env=None):
    env = os.environ if env is None else env
    ap = argparse.ArgumentParser(prog="varek_secops.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("events", nargs="?", default="-", help="OCSF events (a file, or - for standard input)")
    ap.add_argument("--project", help="the Google Cloud project (default: SECOPS_PROJECT, else GOOGLE_CLOUD_PROJECT)")
    ap.add_argument("--customer-id", help="the instance's customer id (default: SECOPS_CUSTOMER_ID)")
    ap.add_argument("--region", help="the instance's region (default: SECOPS_REGION, else us)")
    ap.add_argument("--content", choices=("udm", "raw"), help="v1.59: finished UDM events, or the OCSF lines as raw logs "
                    "(default: udm; with --feed the settings', else raw)")
    ap.add_argument("--log-type", default=LOG_TYPE, help=f"--content raw: the log type (default {LOG_TYPE})")
    ap.add_argument("--feed", action="store_true", help="v1.59: send to a webhook data feed")
    ap.add_argument("--setup", action="store_true", help="v1.59: ask for a feed's endpoint and keys, and keep them")
    ap.add_argument("--feed-settings", metavar="FILE", default=env.get("SECOPS_FEED_SETTINGS") or FEED_SETTINGS,
                    help=f"the feed's settings (default: SECOPS_FEED_SETTINGS, else {FEED_SETTINGS})")
    ap.add_argument("--api-version", help=f"the Chronicle API's version (default {API_VERSION}; --content raw: "
                    f"{RAW_API_VERSION})")
    ap.add_argument("--endpoint", help="the API's base URL (default: https://REGION-chronicle.googleapis.com)")
    ap.add_argument("--auth", default="auto", choices=("auto", "metadata", "key-file", "token"))
    ap.add_argument("--token-env", default="GOOGLE_OAUTH_ACCESS_TOKEN", metavar="ENVVAR")
    ap.add_argument("--ca", help="certificate authorities to trust, if not the system's")
    ap.add_argument("--batch", type=int, help=f"events in one request at most (default 100; raw logs and a feed {RAW_LINES})")
    ap.add_argument("--max-bytes", type=int, help=f"a request's body at most (default {MAX_BODY}; raw logs and a feed "
                    f"{RAW_BODY})")
    ap.add_argument("--interval", type=float, default=1.0, help="seconds an event waits at most (default 1)")
    ap.add_argument("--timeout", type=float, help="seconds to wait for an answer (default 10; raw logs and a feed 60)")
    ap.add_argument("--retries", type=int, default=5)
    a = ap.parse_args(argv)
    big = a.feed or a.setup or a.content == "raw"
    a.timeout = a.timeout if a.timeout is not None else 60.0 if big else 10.0           # Google: 60 for a batch of logs
    if a.setup:
        return setup(a, env)
    a.batch = a.batch if a.batch is not None else RAW_LINES if big else 100
    a.max_bytes = a.max_bytes if a.max_bytes is not None else RAW_BODY if big else MAX_BODY
    try:
        if not a.feed:
            inst = (a.project or env.get("SECOPS_PROJECT") or env.get("GOOGLE_CLOUD_PROJECT"),
                    a.region or env.get("SECOPS_REGION") or REGION, a.customer_id or env.get("SECOPS_CUSTOMER_ID"))
            url = (logs_url(*inst, a.log_type, a.api_version or RAW_API_VERSION, a.endpoint) if a.content == "raw" else
                   import_url(*inst, a.api_version or API_VERSION, a.endpoint))
        if a.ca and not os.path.isfile(a.ca):
            raise SecOpsError(f"--ca {a.ca}: no such file")
        if a.batch < 1 or a.max_bytes < 1000:
            raise SecOpsError("--batch is 1 or more, --max-bytes 1000 or more")
        ctx = ssl.create_default_context(cafile=a.ca)
        if a.feed:
            api = open_feed(a, env, ctx)
        else:
            token = Token(a.auth, env, a.token_env, ctx, a.timeout)
            api = (LogImporter if a.content == "raw" else Importer)(
                url, token, ctx if url.startswith("https:") else None, a.timeout, a.retries)
    except (SecOpsError, ssl.SSLError) as e:
        print(f"varek_secops: {e}", file=sys.stderr)
        return 2
    fh = sys.stdin if a.events == "-" else open(a.events, "rb")
    pending, where, sent, last, n = [], [], 0, time.monotonic(), 0
    done = 0                         # pending's events already accepted, in this flush

    def flush():
        nonlocal pending, where, sent, last, done
        done = 0
        for b in batches(pending, a.max_bytes, a.batch, api.body, api.size_of):
            if len(b) == 1 and len(api.body(b)) > a.max_bytes:
                raise SecOpsError(f"an event is {len(api.body(b))} bytes, over --max-bytes {a.max_bytes}: "
                                  "not sent")
            api.send(b)              # one too large is split; a part accepted before a refusal is sent again
            sent += len(b)
            done += len(b)
        pending, where, done = [], [], 0
        last = time.monotonic()

    def twice():
        if api.again:
            print(f"varek_secops: {api.again} event(s) were sent again after Google gave no clear answer. If it had taken "
                  "them the first time, the instance has them twice, with the same metadata.product_log_id",
                  file=sys.stderr)
        if api.unclear:
            print(f"varek_secops: Google may have taken {api.unclear} of the events not sent, without saying so. Sending "
                  "them again can put them in the instance twice, with the same metadata.product_log_id", file=sys.stderr)

    try:
        api.sign_in()                # a refusal of the credentials before anything is read
        for line in lines_of(fh, a.interval):
            if line is not None and line.strip():
                n += 1
                try:
                    ev = json.loads(line)
                    pending.append(api.item(ev, line.strip()))
                    where.append(position_of(ev))
                except ValueError:
                    print(f"varek_secops: line {n} is not JSON", file=sys.stderr)
                    return 2
                except SecOpsError as e:
                    print(f"varek_secops: line {n}: {e}", file=sys.stderr)
                    return 2
            if len(pending) >= a.batch or (pending and time.monotonic() - last >= a.interval):
                flush()
        flush()
    except SecOpsError as e:
        rest = where[done] if done < len(where) else None
        twice()
        print(f"varek_secops: {e} ({sent} events sent before{resume_note(rest)})", file=sys.stderr)
        return 1
    twice()
    print(f"varek_secops: {sent} events sent to {api.where()} in {api.requests} request(s)", file=sys.stderr)
    if sent and (a.feed or a.content == "raw"):
        print("varek_secops: Google has them; that is not yet that it parsed them. To see that it did, search the "
              'instance for metadata.product_name = "VAREK"', file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
