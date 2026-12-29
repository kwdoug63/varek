# SPDX-License-Identifier: MIT
"""v1.59 step 1 (docs/security/v1.59-secops-feed.md, D4, D5): the Google
SecOps parser for VAREK's OCSF events, integrations/secops/parser. Its engine
runs only at Google, so here a stand-in (secops_cbn.py) runs it, and Google's
own answers, once kept, are held to the parser and samples they were given
for."""
import base64
import http.server
import json
import os
import re
import sys
import threading

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import secops_cbn as cbn  # noqa: E402

rp, so = cbn.rp, cbn.so
CONF = open(rp.PARSER, encoding="utf-8").read()
PROG = cbn.program()
LINES = [(c, i, line) for c in rp.cases() for i, line in enumerate(rp.lines(c))]


# ------------------------------------------- the same event as the export's --

def test_every_sample_makes_the_exports_event():
    for c, i, line in LINES:
        assert cbn.compare(PROG, line) == [], (c, i)


def test_the_expected_events_are_the_exports():
    assert sorted(os.listdir(rp.EXPECTED)) == [c + "_events.json" for c in rp.cases()]
    for c in rp.cases():
        text = open(os.path.join(rp.EXPECTED, c + "_events.json"), encoding="utf-8").read()
        assert text == cbn.expected_text(c), f"{c}: run tests/secops_cbn.py --expected"


def test_the_samples_cover_what_vareks_events_hold():
    evs = [json.loads(line) for _, _, line in LINES]
    udm = [cbn.wanted(line) for _, _, line in LINES]
    assert {e["class_uid"] for e in evs} == {1001, 1007, 4001, 4002, 4003, 6002, 6003}
    assert {u["metadata"]["eventType"] for u in udm} == \
        {"GENERIC_EVENT", *so.FILE_TYPES.values(), "PROCESS_LAUNCH", "NETWORK_CONNECTION", "NETWORK_HTTP"}
    # every key the export can write, but the two D4 leaves out
    src = open(os.path.join(HERE, "tools", "varek_secops.py"), encoding="utf-8").read()
    keys = set(re.findall(r'^\s+(?:.*?, )?"(varek_[a-z0-9_]+)":', src, re.M)) | set(re.findall(r'"(varek_[a-z0-9_]+)": ', src))
    assert len(keys) > 25
    assert {k for u in udm for k in u.get("additional", {})} == keys - set(cbn.LEFT_OUT)
    adds = [u.get("additional", {}) for u in udm]
    assert {(a.get("varek_audit_passed"), "varek_audit_problems" in a) for a in adds} >= {("true", False), ("false", True)}
    assert {(a.get("varek_mode"), a.get("varek_decision")) for a in adds} >= {("dry_run", "DENY"), (None, "DENY"), (None, "ALLOW")}
    assert {"approvals_and_deferrals", "platform_claude", "platform_copilot", "platform_chatgpt", "platform_gemini",
            "platform_agent_gateway"} <= \
        set(rp.cases())
    text = "\n".join(line for _, _, line in LINES)
    assert "\\u" in text and '\\"' in text and "%{" in text and "message" in {k for e in evs for k in e}


def test_a_change_to_any_name_the_parser_writes_is_seen():
    """so the samples exercise every statement that writes: rename each target, and some sample differs"""
    missed = []
    names = sorted(set(re.findall(r'"(event\.idm\.read_only_udm\.[\w.]+|varek_\w+|vk_sr\.\w+)"', CONF)))
    assert len(names) > 45
    for n in names:
        prog = cbn.Reader(CONF.replace(f'"{n}"', f'"{n}x"')).program()
        if not any(cbn.compare(prog, line) for _, _, line in LINES):
            missed.append(n)
    assert missed == []


def test_what_the_rules_and_dashboard_read_is_not_left_out():
    d = os.path.join(HERE, "integrations", "secops")
    files = [os.path.join(d, "rules", n) for n in os.listdir(os.path.join(d, "rules"))] + [os.path.join(d, "varek-dashboard.json")]
    for p in files:
        text = open(p, encoding="utf-8").read()
        assert not [k for k in cbn.LEFT_OUT if k in text], p


# ---------------------------------------------------- lines it can't expect --

def test_a_line_that_is_not_json_makes_no_event_and_no_error():
    for line in ("", "not json", "[1,2]", '{"class_uid":6002', "<13>Dec 26 host app: x"):
        assert cbn.parse(PROG, line) == [], line


def test_an_event_of_a_later_release_keeps_what_is_known():
    ev = json.loads(rp.lines("files_processes_network")[5])
    ev.update(class_uid=9999, new_member=[{"a": 1}])
    ev["unmapped"]["varek"]["new_member"] = {"b": None}
    (u,) = cbn.parse(PROG, json.dumps(ev))
    assert u["metadata"]["eventType"] == "GENERIC_EVENT" and u["additional"]["varek_decision"] == "DENY"
    (u,) = cbn.parse(PROG, "{}")
    assert u["metadata"]["productName"] == "VAREK" and u["metadata"]["eventType"] == "GENERIC_EVENT"


# -------------------------------------------------------- the parser's text --

def test_the_parsers_text():
    assert "\t" not in CONF and "statedump" not in CONF and CONF.isascii()
    code = re.sub(r"(?m)^\s*#.*$", "", CONF)
    first = code[:code.index("\n  }\n")]                                   # the first statement sets every token
    init = set(re.findall(r'"(vk_\w+)" => ""', first))
    used = {t.split(".")[0] for t in re.findall(r"\bvk_[\w.]+", code)}
    flags = set(re.findall(r'on_error => "(vk_\w+)"', code))
    assert used - init - flags <= {"vk_raw", "vk_key", "vk_value", "vk_sr", *(t for t in used if t.startswith("vk_f_"))}
    assert not re.findall(r"\[(?!vk_)[a-z]\w*\] ", code), "every token tested is the parser's own"


def test_the_stand_in_refuses_what_it_does_not_know():
    for text, why in (("filter { ruby { } }", "not a statement"), ("filter { statedump { } }", "not a statement"),
                      ('filter { mutate { gsub => { "a" => "b" } } }', "mutate gsub"),
                      ('filter { if [never_set] == "x" { } }', "never set"),
                      ('filter { mutate { replace => { "a" => "1" "a" => "2" } } }', "twice"),
                      ("filter { mutate { replace => { } }", "should be"), ("filter { ; }", "cannot read")):
        with pytest.raises(cbn.CbnError, match=why):
            cbn.parse(cbn.Reader(text).program(), "{}")


# --------------------------------------------------------------- at Google --

class Google(http.server.BaseHTTPRequestHandler):
    """logTypes.runParser, as the secops SDK calls it, on the stand-in engine"""
    status, change, seen = 200, None, []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Google.seen.append((self.path, dict(self.headers), body))
        if self.status != 200:
            out = {"error": {"status": "PERMISSION_DENIED", "message": "denied on projects/proj-7/instances/inst-9"}}
        else:
            assert base64.b64decode(body["parser"]["cbn"]).decode() == CONF     # the repository's, and it is run
            res = []
            for x in body["log"]:
                evs = [cbn.at_google(e) for e in cbn.parse(PROG, base64.b64decode(x).decode())]
                for e in evs:
                    e["metadata"]["logType"] = "DUMMY_LOGTYPE"
                    e["metadata"]["eventTimestamp"] = e["metadata"]["eventTimestamp"].replace("Z", "000Z")
                    if self.change:
                        e["principal"] = {**e.get("principal", {}), "hostname": self.change}
                res.append({"parsedEvents": {"events": [{"event": e} for e in evs]}})
            out = {"runParserResults": res}
        data = json.dumps(out).encode()
        self.send_response(self.status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def google():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Google)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    Google.status, Google.change, Google.seen = 200, None, []
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    srv.server_close()


ENV = {"SECOPS_PROJECT": "proj-7", "SECOPS_CUSTOMER_ID": "inst-9", "GOOGLE_OAUTH_ACCESS_TOKEN": "tok-secret"}


def test_run_parser_keeps_googles_answers(google, tmp_path, capsys):
    out = tmp_path / "a.json"
    assert rp.main(["--endpoint", google, "--out", str(out)], dict(ENV)) == 0
    text, said = out.read_text(), capsys.readouterr()
    assert "every event as expected" in said.out
    for s in ("proj-7", "inst-9", "tok-secret"):
        assert s not in text + said.out + said.err
    kept = json.loads(text)
    assert kept["sha256"] == rp.digests() and sorted(kept["answers"]) == rp.cases()
    assert len(Google.seen) == len(rp.cases())
    path, headers, body = Google.seen[0]
    assert path == "/v1alpha/projects/proj-7/locations/us/instances/inst-9/logTypes/DUMMY_LOGTYPE:runParser"
    assert {k.lower(): v for k, v in headers.items()}["x-app-name"] == "VAREK"
    assert base64.b64decode(body["parser"]["cbn"]).decode() == CONF and body["statedump_allowed"] is False


def test_run_parser_says_what_differs(google, tmp_path, capsys):
    Google.change = "elsewhere"
    out = tmp_path / "a.json"
    assert rp.main(["--endpoint", google, "--out", str(out)], dict(ENV)) == 1
    said = capsys.readouterr().out
    n = sum("principal" in cbn.wanted(line) for _, _, line in LINES)     # each field once, with how often it differs
    assert re.search(rf"(?m)^  \$\.principal\.hostname: {n} times, first in \w+ line 1: "
                     r'wanted "node-1", got "elsewhere"$', said) and out.exists()
    assert said.count("$.principal.hostname") == 1


def test_run_parser_refused(google, tmp_path, capsys):
    Google.status = 403
    out = tmp_path / "a.json"
    assert rp.main(["--endpoint", google, "--out", str(out)], dict(ENV)) == 2
    err = capsys.readouterr().err
    assert "HTTP 403" in err and "proj-7" not in err and "inst-9" not in err and not out.exists()
    assert rp.main(["--endpoint", google, "--log-type", "a/b"], dict(ENV)) == 2
    assert rp.main(["--endpoint", google], {}) == 2 and "no Google Cloud project" in capsys.readouterr().err


def test_googles_kept_answers_are_for_this_parser_and_as_expected():
    """1.59.0 can't be released without them (D5 (a), D9)"""
    release = int(re.search(r"#define VDP_WARDEN_REL_MINOR (\d+)", open(os.path.join(HERE, "smt_decide.h")).read()).group(1))
    if not os.path.exists(rp.ANSWERS):
        assert release < 59, "run integrations/secops/parser/run_parser.py in Google Cloud Shell, and commit its answers"
        return
    kept = json.load(open(rp.ANSWERS, encoding="utf-8"))
    assert kept["sha256"] == rp.digests(), "the parser or a sample changed since Google's answers: run run_parser.py again"
    for c in rp.cases():
        assert rp.compare(c, [{"parsedEvents": {"events": a["events"]}, "errors": a.get("errors")}
                              for a in kept["answers"][c]]) == []


# ------------------------------------------------------------ what ships --

def test_the_layout_google_takes():
    d = os.path.join(HERE, "integrations", "secops", "parser", "cbn")
    assert sorted(os.listdir(d)) == ["README.md", "default_varek.conf", "metadata.json", "testdata"]
    m = json.load(open(os.path.join(d, "metadata.json")))
    assert m["log_type"] == "VAREK" and m["vendor"] == so.VENDOR and m["product"] == so.PRODUCT
    for c in rp.cases():
        raw = json.load(open(os.path.join(rp.RAW, c + "_log.json")))
        assert set(raw) == {"create_time", "raw_logs"}
        assert all(set(e) == {"collection_time", "data"} for e in raw["raw_logs"]["entries"])


def test_the_samples_name_nobody():
    for c, i, line in LINES:
        for host in re.findall(r"[\w.-]+@([\w.-]+)", line):
            assert re.search(r"(^|\.)(example\.(com|test|org|net)|contoso\.com|fabrikam\.com)$", host), (c, i, host)


def test_make_install_ships_the_parser():
    mk = open(os.path.join(HERE, "Makefile")).read()
    for n in ("cbn/default_varek.conf", "cbn/metadata.json", "cbn/README.md", "run_parser.py", "raw_logs/*.json", "expected_events/*.json"):
        assert "integrations/secops/parser/" + n in mk or n in mk, n
    assert "tests/test_varek_secops_parser.py" in mk
