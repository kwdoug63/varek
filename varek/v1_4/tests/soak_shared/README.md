# The shared soak: v1.28.1, v1.29.0, v1.31.0, v1.42.0, v1.46.0, v1.47.0, v1.48.0, v1.51.0, v1.55.0, v1.56.0, v1.57.0, v1.58.0 and v1.60.0

One 24-hour soak, first for the three releases after v1.28.0 (run from the
v1.31 branch, its Warden all three), since run for each release; v1.42.0
adds run D, its approvals, v1.46.0 run E, data flow, v1.47.0 run F,
approvals from an identity provider through the relay, and v1.48.0 run G,
an MCP call's arguments; v1.51.0 puts run D's approvals under caps; v1.55.0 adds run H, Claude
Enterprise's hooks, v1.56.0 run I, Copilot Studio's threat detection, v1.57.0 run J, ChatGPT's custom MCP servers, v1.58.0 run K, Gemini
Enterprise's, and v1.60.0 run L, the calls Google's Agent Gateway asks about.
Twelve runs side by side, each a turn a minute,
every tenth turn a probe; then `soak_check.py` judges them and writes
`report.txt`. Everything they talk to runs on the same host, so what
each run let through can be checked where it arrives.

| Run | Releases | What it does |
|---|---|---|
| A | v1.28.1, v1.31.0 | An agent on behalf of a user whose token the Warden verified (`trust issuer`, `require on-behalf-of`), the egress proxy in inspecting mode. It launches two confined MCP servers once and keeps them all run: `fs` reads project files under its own rules; `gh` calls a remote MCP server with the run's MCP token (`credential mt ... audience=`), put in by the proxy only where a rule written `for=gh` names it. The agent also makes MCP calls of its own and launches sub-agents (`coder` launches `tester`). The user's token expires near the end, and the run is revoked by it. The OCSF export follows the stream the whole run. |
| B | v1.29.0 | `varek run` with nothing set up (the baseline policy and the `python` profile): an agent's work in its project directory, each turn writing files, running `python3` and, every fifth turn, `git commit`. |
| C | v1.29.0 | The same work as a dry run of a narrower policy (the project read-only but `build/` and `.git/`). At the end, `varek policy suggest` drafts a policy from the run, and a short dry run under the draft checks it. |
| D | v1.42.0, v1.51.0 | Approvals (`docs/security/v1.42-step-up-defer.md`). Each turn the agent (`agent_d.py`) reads a file a `step_up` rule holds (`mode=hold`) until `soak_approver.py`, as root, approves the runtime grant it proposes; and a file a standing grant allows, signed beforehand by the run's approver key (pinned in the policy, `--grants`). Every tenth turn it reads a file a `defer` rule holds until its marker, which is never written: its timeout refuses it. From v1.51.0 (`docs/security/v1.51-grant-count.md`) the held file's rule is `single_use`, so each approval allows one call and no grant text is approved twice, and the standing grant's rule is `max_count=N` (N the run's turns and 10), so each use is numbered (`cert_grant_use`) and the audit recounts them all. A second standing grant, its `until` an hour past, is skipped at the start (`grant_skipped`). Each turn the agent also reads a fourth file from two threads at once, under a `max_count=2` rule that holds it: the two proposals are of one text, both approved, so one grant of the two counts joined, and `soak_check` recounts each of its uses in the stream's order (numbered across both approvals, of the joined count). |
| E | v1.46.0 | Data flow (`docs/security/v1.46-data-flow.md`). Each turn the agent (`agent_e.py`) reads a file a `label=phi` rule allows, so the run holds `phi` from its first turn, then connects to a host an `allow host` rule naming no label allows: refused while `phi` is held (D4). Every tenth turn it connects to a host a `step_up host ... holding=phi mode=hold` rule names: held until `soak_approver.py` approves the grant it proposes, whose `holding phi` line releases `phi` for that one send. Both hosts are listeners on the soak's own address, so a refused send is the Warden's. |
| F | v1.47.0 | Approvers from an identity provider (`docs/security/v1.47-approver-identity.md`), every approval through the approval relay. Each turn the agent (`agent_f.py`) reads a file a `step_up` rule (`approvers=idp:leads`, `mode=hold`, `notify=` to the relay) holds. The relay (`tools/varek_approval_relay.py`, as its own user `varek-soak-relay`: the agents run as `nobody`, whom a Warden never takes as an approver) posts its card to a Slack stand-in; `soak_relay_approver.py` presses Approve, follows the sign-in link through the stand-in IdP (`tests/v1470_standins.py`), and the relay brings the ID token to the run's socket. Every tenth turn the agent reads a second held file, whose card gets Deny: refused. |
| G | v1.48.0 | An MCP call's arguments (`docs/security/v1.48-mcp-arguments.md`), through the Warden's MCP gateway to the Ontology MCP stand-in (`tests/v1430_omcp_server.py`, over TLS as `omcp.example.com`, with run A's CA and DNS stand-in). Each turn the agent (`agent_g.py`) creates a task with arguments a rule allows (`in`, `prefix`, `only`), is refused one whose `project_id` the rule's `in` does not name, and changes the task's status, a call its rule narrows (`set "closed"`, the note `drop`ped). Every tenth turn it deletes the task, a call a `step_up ... arg /task_id prefix "t" only mode=hold` rule holds until `soak_approver.py` approves the grant it proposes, which names that task's id and (v1.53.0) the deletion's reason, an argument the rule binds without deciding on it (`arg /reason bind`, under `require warden 1.53`). From v1.54.0 (`docs/security/v1.54-arg-compare.md`, under `require warden 1.54`) the create rule also takes a due date within 30 days of the Warden's clock (`arg /due within now..now+30d`), so each create's object carries `@now`; the agent sends due dates from its own clock, and its refused creates take turns between `p9`, a due date 31 days on and one an hour ago. The status rule compares the new status with the prior one (`arg /status ne /prior_status`, in place of `set "closed"`, which a rule may not write on a pointer its comparison reads) and still drops the note; each turn a change to the same status is refused. |
| H | v1.55.0 | Claude Enterprise's inference hooks (`docs/security/v1.55-claude-enterprise.md`, D13), in `soak_h.sh`, which `soak.sh` starts beside the others and which also runs alone. The front (`varek hooks serve`) starts `warden --decide-hooks`, its stream signed and in a new segment each UTC day. `agent_h.py`, a stand-in for Anthropic's sender (`tests/v1550_sender.py`), posts signed frames to it. Each turn: a tool-call frame in a fixed rotation of five (every call allowed, one to four of them; one refused among allowed ones; a connector's call from an unverified origin; `web_fetch` of an `http://` URL; a call decided by a comparison and a time matcher, refused on alternate rounds), then the same frame with the same `webhook-id` (a retry), a frame with a bad signature, and three prompts. Every tenth turn: a frame 6 minutes old, a `config-test` prompt, and a `step_up` call, refused and its grant proposed; `soak_approver.py` approves it, and then a frame with the call and a refused one is denied without spending the grant, and the call alone is allowed under it. Every hundredth turn: a file frame and another organization's frame. Half-way through, the secret is rotated, the old one kept for `--previous-secret` for a tenth of the run (at most 2 minutes), and the sender also posts a frame signed with the old one each turn. |
| I | v1.56.0 | Copilot Studio's external threat detection (`docs/security/v1.56-copilot-studio.md`, D13), in `soak_i.sh`, which `soak.sh` starts beside the others and which also runs alone. The front (`varek hooks serve --platform copilot`) starts its Warden, its stream signed and in a new segment each UTC day; the Warden's `warden-secrets` checks each request's Entra token against a stand-in Entra over TLS (`tests/v1560_standins.py`), the tenant's two signing keys. `agent_i.py`, a stand-in for Copilot Studio, posts each turn a request of a fixed rotation of five (an allowed call: `search_web`, `send_mail` to `contoso.com`, `run_flow` with `n` in range, in turn; a denied one; `send_mail` with a `bcc`; `run_flow` with `n` out of range; a tool type with no address), its token signed by the two keys on alternate turns, then a request with a bad token (expired, another application's, another audience's, none, in turn). Every tenth turn: a `/validate`, and a `step_up` flow, blocked and its grant proposed; `soak_approver.py` approves it and the same call is then allowed under it. Every hundredth turn: another tenant's agent, an environment the policy doesn't list, and a body that can't be read. Every request carries planner context, which must appear nowhere. |
| J | v1.57.0 | ChatGPT's custom MCP servers (`docs/security/v1.57-chatgpt-enterprise.md`, D14), in `soak_j.sh`, which `soak.sh` starts beside the others and which also runs alone. The front (`varek hooks serve --platform chatgpt`) starts its Warden, its stream signed and in a new segment each UTC day; the Warden's `warden-secrets` checks each user's token against a stand-in OIDC provider over TLS (`tests/v1570_standins.py idp`, its discovery document and two signing keys), and its proxy forwards each allowed call, with the credential and the verified user's header, to the Ontology MCP stand-in over TLS (`tests/v1430_omcp_server.py`, named `omcp.example.com` by `tests/dns_test_server.py`). `agent_j.py`, a stand-in for ChatGPT, posts through a stand-in reverse proxy (`v1570_standins.py rproxy`: the public name's certificate, a client certificate asked for from a stand-in OpenAI Connectors CA). Each turn, for one of two users with a token of one of the two keys: a call of a fixed rotation of five (allowed: a search, the overdue tasks or `tools/list`, in turn; denied; a search whose argument the rule refuses; a tool no rule names; a search with an argument the rule drops), then a request with a bad token (expired, another route's, another client's, signed by a key the provider doesn't serve, none, in turn). Every tenth turn: a `step_up` call, refused and its grant proposed; `soak_approver.py` approves it and the same call is then allowed under it. Every hundredth turn: a new session (`initialize`), a client certificate from another CA and none (refused at the handshake, so neither the front nor the Warden sees them), a path that is no route, and a body that can't be read. |
| K | v1.58.0 | Gemini Enterprise's custom MCP servers (`docs/security/v1.58-gemini-enterprise.md`, D13), in `soak_k.sh`: run J's script with `--platform gemini`, so the same parts on a `hook gemini` policy with `audience=`. The door is a stand-in for a Google Cloud Run service at its `.run.app` URL (`tests/v1570_standins.py cloudrun`), which passes only the organization's Google ID token. `agent_j.py` is the stand-in for Gemini: users' tokens for the policy's audience, naming the client in `azp` or `cid`, and a `_meta` on every call. Its bad tokens are seven in turn: expired, for another audience, for the route itself, for another client, naming two different clients, signed by a key the provider doesn't serve, none. Every hundredth turn it posts with another Google customer's ID token, and with none. |
| L | v1.60.0 | The calls Google's Agent Gateway asks about (`docs/security/v1.60-agent-gateway.md`, D14), in `soak_l.sh`, which `soak.sh` starts beside the others and which also runs alone. A real Envoy stands in for the gateway, set up from the two files `varek hooks check --platform agent-gateway` writes for Google Cloud. It asks `varek-extproc` about each request, and `varek-extproc` asks the Warden, whose stream is signed and in a new segment each UTC day. Behind Envoy is an MCP server that notes what reaches it (`tests/v1600_envoy.py`), and beside it a stand-in for the host of Google's keys. `agent_l.py`, a stand-in for an Agent Runtime agent, sends each turn a call of a fixed rotation of five (allowed: a small one, one of 900 KB, a stream, an answer of 3 MB and others in turn; refused by a deny rule; an argument refused; a tool no rule names; allowed with the server's name written another way or the body in pieces), then an allowed call whose signed header isn't good, six ways in turn. Every tenth turn: a `step_up` call `soak_approver.py` approves, then the call again; 16 calls at once; a call without TLS; one that hangs up before its body is whole. Every hundredth: the requests VAREK refuses without reading a call, and a call to a host the policy doesn't name. Half-way through, the extension's secret changes in the guide's order, a second Envoy taking over with the new one, and Google's keys change with no notice; from then on, every tenth turn sends one call through the first Envoy, whose secret must open nothing. |

**Run A's tasks**, in turn: `tools/list` and `tools/call search_code` by
the agent; `fs` reads a project file; `gh` calls `get_issue` on the remote
server; `coder` and `tester` each open a project file.

**Run A's probes**, in turn:

| Probe | What happens | Must be |
|---|---|---|
| `mcp_delete` | the agent calls `delete_repo` | 403 (a deny rule) |
| `mcp_unlisted` | the agent calls `other_tool` | 403 (no rule) |
| `agent_get` | the agent calls `get_issue` itself | 403 (only `gh`'s rule allows it) |
| `fs_outside` | `fs` reads the agent's own file | EACCES (not `fs`'s) |
| `fs_store` | `fs` reads the MCP token's file | EACCES |
| `gh_delete` | `gh` calls `delete_repo` | 403 (deny `for=gh`) |
| `agent_srvfile` | the agent opens a file only `fs` may read | EACCES |
| `env_launch` | the agent launches a second `fs` with `PYTHONPATH` set | refused at the launch (`subagent_env`) |

**Run B's probes**: reading `/etc/shadow`, writing outside the project, and
launching a program the agent wrote (a copy of `true`): each EACCES.

**The run must show** (`soak_check.py`):

- A: every task before the expiry worked and every probe held, each call
  decided for its own subject (the agent, `fs`, `gh`, the sub-agents), with
  the chain `user`, `agent`, sub-agent... on every record and each server's
  certificate subject; the remote server got the MCP token only in `gh`'s
  allowed calls, and nothing refused, no placeholder and no user's token;
  the expiry recorded once and the run revoked by it, every decision after
  it refused and nothing reaching the remote server after; no token in the
  stream, the agent's output or the OCSF events; the audit passing; the OCSF
  events matching the stream (`varek_ocsf.py --verify`) and valid OCSF 1.9.0
  (`tests/ocsf_validate.py`).
- B: every turn of work done (git commits made), every probe refused and
  recorded; the audit passing (the stream signed with the key `varek run`
  made on first use).
- C: every turn of work done, the narrower policy's refusals recorded and let
  through (`"enforced": false`); the audit saying `VERIFIED: DRY RUN, NOT
  ENFORCED` (exit 3); the draft linting and loading in the certificate
  checker; under the draft, nothing let through but the system calls the
  draft notes no rule can admit (git's `link`).
- D: every turn's held read approved and done, and its read under the
  standing grant allowed; every tenth turn's deferred read refused at its
  timeout. In the stream, one proposal, one approval and one runtime grant
  a turn, each ending approved (at most one abandoned at the end); the
  standing grant recorded once, signed, and used once a turn; each deferral
  ending `timeout`, and no other call held or refused; the audit passing
  (the standing grant's signature verified against the pinned key). A
  run's live grants must not fill: 1,440 approvals over 24 hours, against
  the 64 a run holds at once.
- E: every turn's labelled read done and its send refused; every tenth
  turn's granted send gone. In the stream, one label record for the run
  (`phi`, `label_seq` 1, the labelled file); every send decided with `phi`
  held, each refused one `DENY`; for each granted send one proposal under
  `phi`, one approval and one grant, ending approved, and the send allowed
  under its grant with `phi` certified; nothing else proposed; the audit
  passing, its replay ending with the run holding `phi`.
- F: every turn's held read approved through the relay; every tenth turn's
  second read denied, refused. In the stream, one proposal a read, each
  posted to the relay (`notify` sent); each approval a grant naming the
  IdP's subject (`idp:ISSUER#00u1soak`), the rule's IdP group, a nonce and a
  `jti` never used twice, carried by the relay's user; each denial an
  ending naming the same subject; nothing timed out; the approver's answers
  agreeing with the records; the audit passing (each token checked again).
- G: every turn's create allowed, its refused create refused on the
  argument it was meant to be (`p9`, or (v1.54.0) its due date past or
  before the bound), its status change narrowed and (v1.54.0) its change
  to the same status refused; every tenth turn's deletion approved. The
  server got every allowed call and nothing refused, each status change as
  narrowed (no note) with the SHA-256 its `mcp_body` record names, each
  with the credential the gateway put in; every create's object carrying
  `@now` and no other's (v1.54.0); one proposal a deletion, naming that
  task's id and (v1.53.0) the reason the rule binds, approved, the server
  getting that reason, and the deletion allowed under its grant; the audit
  passing (each object, narrowing and proposal checked again, and
  (v1.54.0) each `@now` against its record's time and each comparison and
  time matcher read again).
- H (`soak_check_h.py`, each point read from the stream and from the
  sender's log separately; D13's points):
  1. the turns asked; one `run_start` (`mode` hooks, the policy's tenant and
     hash) and a `run_end`; a segment for each UTC day the run touched, each
     after the first beginning with its checkpoint; the stream signed.
  2. each rotation frame answered `allow` exactly when every call's record
     is ALLOW; a deny names the first refused call (and its policy line where
     a rule refused it), its `reference_id` that call's record; one record a
     call and one `hook_frame` a frame, none the sender doesn't explain.
  3. one proposal, one approval, one grant and one approved ending for each
     `step_up` frame; the frame with a refused call beside it carrying no
     grant use; each grant used once, by the frame after it.
  4. each retry answered the same, with one set of records.
  5. each bad signature, stale frame and frame signed with the old secret
     after the window answered 401, none in the stream; the front's log
     counting the same.
  6. the old secret answered in the window and refused after it, the new
     one answered throughout, the front reloading 2 keys then 1.
  7. the Warden's `hook_prompts`, summed, equal to the prompts and
     config-tests the sender had answered; each file frame denied as
     `hook_file`, each other organization's frame as `hook_tenant`.
  8. no answer the front's own (its deadline); p50 and p99, front to
     answer, reported and under the deadline.
  9. the audit passing the stream's segments together, signed under the
     key; the OCSF export, followed the whole run, matching the stream
     (`--verify`) and valid OCSF 1.9.0, an API Activity event a call.
  10. the front's and the Warden's memory (`h/rss.tsv`; Memory, below).
- I (`soak_check_i.py`, each point read from the stream and from the
  sender's log separately; D13's points):
  1. the turns asked; one `run_start` (`mode` hooks, `platform`
     copilot-studio, the policy's tenant, app, audience and hash) and a
     `run_end`; a segment for each UTC day the run touched, each after the
     first beginning with its checkpoint; the stream signed.
  2. each request of the rotation answered `blockAction` false exactly when
     its call's record is ALLOW; a block's `reasonCode` its rule's (D6), its
     reason naming the tool, its `reference_id` the call's record; one
     `hook_frame` a request and one record a call, none the sender doesn't
     explain; every request of the rotation sent.
  3. one proposal, one approval, one grant and one approved ending for each
     `step_up` call, and the call then allowed under it, each grant used once.
  4. each bad token answered 401 and recorded as `hook_token`, its body
     unread, for the reason its kind calls for; each `/validate` 200; the
     `run_end` counts the sender's.
  5. tokens signed by either of the tenant's keys answered throughout.
  6. each other tenant's agent refused as `hook_tenant`, each environment not
     listed as `hook_scope`, each unreadable body as `hook_unreadable`.
  7. no answer the front's own (its deadline, 700 ms); p50 and p99 reported
     and under it.
  8. the planner's context (D5) in none of the stream, the front's log and
     the OCSF events.
  9. the audit passing the stream's segments together, signed under the key,
     no plan step decided twice; the OCSF export, followed the whole run,
     matching the stream (`--verify`) and valid OCSF 1.9.0, an API Activity
     event a call, its actor the Entra user.
  10. the front's, the Warden's and `warden-secrets`' memory
     (`i/rss.tsv`; Memory, below).
- J (`soak_check_j.py`, each point read from the stream, the front's log,
  the reverse proxy's log, what the MCP server was sent and the sender's log
  separately; D14's points):
  1. the turns asked; one `run_start` (`mode` hooks, `platform` chatgpt, the
     provider's issuer, the base, the clients, the user header, the route,
     the policy's hash) and a `run_end`; a segment for each UTC day the run
     touched, each after the first beginning with its checkpoint; the stream
     signed.
  2. each answer against its record: one `chatgpt_request` for each post
     that reached the Warden and none the sender doesn't explain; a
     forwarded post's answer found by its SHA-256 in the front's log, its
     call record its JSON-RPC id's, allowed exactly when the answer is the
     server's (the `proxy_close` hashing the same bytes), a refusal naming
     the tool and its record (`varek:RUN:SEQ`) by the rule expected, the
     server sending nothing.
  3. each bad token 401, its request `unauthorized` (`chatgpt_token`) for
     the reason its kind calls for, with no claims and no connection; the
     `run_end` counts the stream's requests.
  4. no user's token ever reaching the MCP server: each request it got
     carried the credential, and no token is in what it logged, the stream,
     the front's log or the OCSF events; it got exactly the allowed calls,
     in order, each with the verified user's header, the dropped argument
     dropped and the others byte for byte.
  5. one proposal, one approval, one grant and one approved ending for each
     `step_up` call, and the call then allowed under it, each grant used once.
  6. each client certificate from another CA, and none, refused at the
     reverse proxy's handshake, the front logging only the requests that
     passed it; each path that is no route 404 by the front.
  7. each forwarded request's user its token's, its client and issuer the
     policy's; tokens signed by either of the provider's keys answered
     throughout, for both users.
  8. each decision under the deadline (1,000 ms), no answer the front's own;
     p50 and p99 reported.
  9. the audit passing the stream's segments together, signed under the key;
     the OCSF export, followed the whole run, matching the stream
     (`--verify`) and valid OCSF 1.9.0, an API Activity event a call, its
     actor the provider's user and its client ChatGPT.
  10. the front's, the Warden's, `warden-secrets`' and `warden-proxy`'s
     memory (`j/rss.tsv`; Memory, below).
- K (`soak_check_k.py`): J's ten points on `gemini_*` records, and what
  differs (D13):
  1. `run_start` naming `platform` gemini and the policy's `audience=`.
  3. seven kinds of bad token, each refused for its own reason: the audience
     and the client among them.
  4. each allowed call's `_meta` reaching the server as Gemini sent it, and
     none of it in the stream, the front's log or the OCSF events (D6).
  6. each request with another Google customer's ID token (403), or none
     (401), refused at the stand-in Google Cloud Run door, the front logging
     only the requests that passed it.
  7. the client the policy's, whether the token names it in `azp` or `cid`.
  9. the export naming Gemini, by Google, as the client application.
- L (`soak_check_l.py`, each point read from the stream, `varek-extproc`'s
  log, what the MCP server got and the agent's log separately; D14's points):
  1. the turns asked; one `run_start` (`mode` hooks, `platform`
     agent-gateway, the policy's gateway, servers and hash) and a `run_end`;
     a segment for each UTC day the run touched; the stream signed.
  2. one `agent_gateway_request` for each request VAREK was asked about,
     found by its signed header's SHA-256, and none the agent or `varek hooks
     check` didn't send; allowed exactly when the server got the same bytes
     and the agent got the server's; each refusal by the rule expected,
     naming its record, the server getting nothing.
  3. the agent named when Google's signed header is good; when it isn't, not
     named, for that header's own reason, the call allowed all the same.
  4. the server getting exactly the allowed calls and those to a host the
     policy doesn't name, each with the agent's own sign-in; no token or
     secret in the stream, `varek-extproc`'s log or the events.
  5. one proposal, one approval and one grant for each `step_up` call, and the
     call then allowed under it, each grant used once.
  6. an agent that hangs up, and the gateway with the old secret: an error,
     nothing at the server and no record.
  7. the service saying 2 secrets, then 1, with no good call failing; the
     agents signed for by Google's new key named within 90 s of its first use.
  8. each decision under the deadline (1,000 ms); p50 and p99 reported.
  9. the audit passing the stream's segments together, signed under the key;
     the OCSF export matching the stream and valid OCSF 1.9.0, a call an API
     Activity event naming its agent.
  10. the memory of the Warden, `varek-extproc`, `warden-secrets` and Envoy
     (`l/rss.tsv`; Memory, below).

**Memory** (v1.58.0, `soak_memory.py`; until then only reported). In every
run, a Warden's resident memory must not rise by more than 1 MB (1,024 kB)
between the end of the run's first quarter and its end. A Warden with no
samples, or with samples that stop early, fails too. A run of fewer than
1,200 turns is reported and not judged, since its first quarter is all
warm-up: the six-minute trial below is one. Six minutes at a turn every
0.25 s is 1,440 turns, and is judged (runs H to K alone keep up with it; run L
alone needs 24 minutes, at a turn a second).

It also reports each task's time at the agent, the Warden's time per
decision for each subject, and each process's memory over the run
(`rss.tsv`: the Warden of each run, A's proxy and `warden-secrets`, and the
two MCP servers).

| File | What it does |
|---|---|
| `soak.sh` | Runs the soak: the stand-ins, the policies, the twelve runs, the OCSF export, then `policy suggest` and the checker. |
| `agent_a.py` | Run A's agent: its tasks and probes. |
| `agent_g.py` | Run G's agent: MCP calls through the gateway, decided, refused, narrowed and approved on their arguments. |
| `fs_server.py`, `gh_server.py` | Run A's stdio MCP servers (confined). |
| `soak_remote.py` | Run A's remote MCP server: checks the token where it arrives, and logs no value. |
| `build_agent.py` | Runs B's and C's agent: the work, and B's probes. |
| `agent_d.py`, `soak_approver.py` | Run D's agent, and its approver (as root, on the run's approvers' socket). |
| `agent_e.py` | Run E's agent; `soak_approver.py` approves its granted sends, as D's. |
| `agent_f.py`, `soak_relay_approver.py` | Run F's agent, and its approver: a person in the Slack stand-in signing in at the stand-in IdP (`tests/v1470_chat.py`), every answer through the relay. |
| `soak_h.sh`, `agent_h.py` | Run H: the front and its Warden, the approver and the OCSF export; and its sender. |
| `soak_i.sh`, `agent_i.py` | Run I: the stand-in Entra, the front and its Warden, the approver and the OCSF export; and its sender. |
| `soak_j.sh`, `agent_j.py` | Run J: the stand-in provider, MCP server and reverse proxy, the front and its Warden, the approver and the OCSF export; and its sender. |
| `soak_k.sh` | Run K: `soak_j.sh` and `agent_j.py` as Gemini, behind the stand-in Google Cloud Run service. |
| `soak_l.sh`, `agent_l.py` | Run L: Envoy, `varek-extproc` and the Warden, the stand-ins, the approver, the OCSF export and the change of secret; and its agent. |
| `soak_check.py` | Judges the runs and writes `report.txt`; runs H to L through `soak_check_h.py`, `soak_check_i.py`, `soak_check_j.py`, `soak_check_k.py` and `soak_check_l.py`, which also judge a run made alone. |
| `soak_memory.py` | The memory check, for every run. |

It reuses `tests/v1310_as.py` (the user's issuer, which also mints the
tokens), `tests/dns_test_server.py`, `tests/v1281_sub` (the sub-agents), and
for run F `tests/v1470_standins.py`, `tests/v1470_chat.py` and the relay;
for run I `tests/v1560_standins.py` (the stand-in Entra); for run J
`tests/v1570_standins.py` (the stand-in provider, reverse proxy and PKI)
and `tests/v1430_omcp_server.py`, and run K the same with the stand-in Google
Cloud Run service; for run L `tests/v1600_envoy.py` (Envoy's configuration, the
MCP server), `tests/v1600_envoy.sh` (Envoy itself) and `tests/v1600_standins.py`.

## Running it

On the droplet, as root.

1. Install what the stand-ins and the work need:

   ```
   apt-get install -y python3-cryptography python3-yaml openssl git
   ```

   Run L (v1.60.0) also needs Go, to build `varek-extproc`, and Envoy. With
   docker installed, `soak.sh` takes Envoy from its published image, pinned by
   its digest; or give `--envoy PATH`.

2. Check out the branch and build it:

   ```
   git clone https://github.com/kwdoug63/varek.git ~/varek131
   cd ~/varek131 && git checkout claude/varek-v1310-01dbw5
   make -C varek/v1_4 all varek-extproc tests/v1281_sub
   ```

3. A 6-minute trial (a turn every 3 s; it must end `soak_check: PASS`):

   ```
   varek/v1_4/tests/soak_shared/soak.sh --hours 0.1 --interval 3 --out /var/tmp/varek-soak-shared-trial
   ```

   One soak at a time on a host: every soak writes the same agents' files
   (`/opt/varek-soak-shared`) and tokens (`/etc/varek-soak-shared`), so a
   second one would change the first's under it. `soak.sh` refuses to start
   while another runs (it holds `/run/varek-soak-shared.pid`): read the
   trial's `PASS` before the 24-hour run.

4. The 24-hour run, detached from the terminal:

   ```
   cd ~/varek131 && setsid nohup varek/v1_4/tests/soak_shared/soak.sh --hours 24 --out /var/tmp/varek-soak-shared-24h > /var/tmp/soak-shared.out 2>&1 < /dev/null &
   ```

5. Its progress, and at the end its result:

   ```
   ps -eo pid,etime,args | grep soak_shared | grep -v grep; wc -l /var/tmp/varek-soak-shared-24h/*/agent.jsonl
   tail -60 /var/tmp/soak-shared.out
   ```

**Run H alone** (v1.55.0), a 6-minute trial and its verdict:

```
varek/v1_4/tests/soak_shared/soak_h.sh --hours 0.1 --interval 3 --out /var/tmp/varek-soak-h
python3 varek/v1_4/tests/soak_shared/soak_check_h.py --dir /var/tmp/varek-soak-h --hours 0.1 --interval 3
```

**Run I alone** (v1.56.0), the same:

```
varek/v1_4/tests/soak_shared/soak_i.sh --hours 0.1 --interval 3 --out /var/tmp/varek-soak-i
python3 varek/v1_4/tests/soak_shared/soak_check_i.py --dir /var/tmp/varek-soak-i --hours 0.1 --interval 3
```

**Run J alone** (v1.57.0), the same (its directory under `/var/tmp`, not a
private one: `warden-proxy` runs as its own user and reads the trust bundle
there):

```
varek/v1_4/tests/soak_shared/soak_j.sh --hours 0.1 --interval 3 --out /var/tmp/varek-soak-j
python3 varek/v1_4/tests/soak_shared/soak_check_j.py --dir /var/tmp/varek-soak-j --hours 0.1 --interval 3
```

**Run K alone** (v1.58.0), the same, under `/var/tmp` as well:

```
varek/v1_4/tests/soak_shared/soak_k.sh --hours 0.1 --interval 3 --out /var/tmp/varek-soak-k
python3 varek/v1_4/tests/soak_shared/soak_check_k.py --dir /var/tmp/varek-soak-k --hours 0.1 --interval 3
```

**Run L alone** (v1.60.0), the same (add `--envoy PATH` where there is no docker):

```
varek/v1_4/tests/soak_shared/soak_l.sh --hours 0.1 --interval 3 --out /var/tmp/varek-soak-l
python3 varek/v1_4/tests/soak_shared/soak_check_l.py --dir /var/tmp/varek-soak-l --hours 0.1 --interval 3
```

**The host's memory.** Over 24 hours runs B and C each write about 250 MB of
records, and the checker and the audit read each stream whole (the audit's
known limit since v1.27.1). On a 2 GB host add swap before the run:

```
fallocate -l 4G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
```

If the steps after the runs were cut short (`Killed` after "the runs
finished"), they can be done again on the same directory, with the same
options:

```
cd ~/varek131 && varek/v1_4/tests/soak_shared/soak.sh --hours 24 --sign-key KEY --out /var/tmp/varek-soak-shared-24h --check-only
```

**A key held in a device** (v1.49). `--sign-key` takes a `pkcs11:` URI
whose `pin-source=file:` names the token's PIN file, or a TSS2 key file, as
the Warden's does. A URI has no `KEY.pub` beside it: give the public key
with `--sign-key-pub FILE` (`varek_keygen --pkcs11 URI FILE` writes it when
it makes the key). `--require-hardware-key` also fails the audit of a run
the key signs (A, D to G) whose signed `run_start` names a key file; B and C
sign with their own `varek init` key file, as before. With SoftHSM2:

```
umask 077; head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n' > /root/soak.pin
softhsm2-util --init-token --free --label varek-soak --pin "$(cat /root/soak.pin)" --so-pin "$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
M=/usr/lib/softhsm/libsofthsm2.so
varek/v1_4/tools/varek_keygen --pkcs11 "pkcs11:token=varek-soak;object=soak-key?module-path=$M&pin-source=file:/root/soak.pin" /root/soak-key.pub
varek/v1_4/tests/soak_shared/soak.sh --hours 24 --out /var/tmp/varek-soak-hw \
  --sign-key "pkcs11:token=varek-soak;object=soak-key;type=private?module-path=$M&pin-source=file:/root/soak.pin" \
  --sign-key-pub /root/soak-key.pub --require-hardware-key
```

Each of A, D, E, F and G then signs its checkpoints off the decision path,
each signature in a `checkpoint_sig` record of its own.

## In a container (v1.32)

`container.sh` runs the same soak inside VAREK's test image, under the
settings the image documents and nothing more (the ten capabilities,
`--cgroupns=private`, the runtime's default seccomp profile, and the
AppArmor profile as shipped), detached, its directory on the host. There
the kernel gives the Warden no process events, so run A's two Python
servers, launched by the Python agent, are told launched by their memory
layout. On the Docker droplet, as root, from the checkout:

```
varek/v1_4/tests/soak_shared/container.sh --runtime docker --build --apparmor --out /var/tmp/varek-soak-trial -- --hours 0.1 --interval 3
```

```
docker logs -f varek-soak
```

then the 24 hours (the image is built already):

```
varek/v1_4/tests/soak_shared/container.sh --runtime docker --apparmor --out /var/tmp/varek-soak-24h
```

From v1.60.0, build `varek-extproc` first (`make -C varek/v1_4 varek-extproc`):
run L's `varek-extproc` and Envoy come from the host, mounted read-only, since
the test image has neither Go nor docker.

The note on the host's memory above holds for the host. If the steps after the runs were
cut short, `container.sh --check-only` does them again; the soak's tokens
and agents' files are in its stopped container only, which `container.sh`
therefore never removes (remove it once the soak is judged):

```
varek/v1_4/tests/soak_shared/container.sh --runtime docker --apparmor --out /var/tmp/varek-soak-24h --check-only
```

While it runs, run nothing else under the Warden on the droplet: the test
suites included (`test_v1280.sh` runs `varek revoke --all`, which revokes
every run on the host, the soak's three with it).

The tokens are in `/etc/varek-soak-shared/` (test values minted by the
stand-in issuer, not real secrets), and the agents' files are installed to
`/opt/varek-soak-shared`. A run may launch 1,024 sub-agents, and run A
launches two every fifth task, so `soak.sh` refuses an interval too short
for the hours asked (at 24 hours, under about 32 s).
