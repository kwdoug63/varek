# VAREK for Palantir Ontology MCP

v1.43 (`docs/security/v1.43-palantir-ontology-mcp.md`). Palantir's
Ontology MCP (OMCP) exposes an application's object types, action types and
query functions as MCP tools, so an outside AI agent can read and write
ontology data. VAREK sits between the agent and that server and decides
each tool call before it runs: reads the server marks read-only are
allowed, actions that write are held for a person, and a tool the policy
does not name is refused. The agent never holds the application's token.

**Status (November 27, 2026).** Built and tested against a stand-in OMCP
server (`tests/v1430_omcp_server.py`, `make test-v1430` and
`tests/test_palantir_integration.py`). **Not yet run against a live
Palantir enrollment**: the tool names, their annotations, the server URL's
form and the token's form below are a model, from Palantir's documentation,
until step 1 of the plan measures one. VAREK is not affiliated with
Palantir Technologies Inc.

What is here:

| File | What it is |
|---|---|
| `omcp_measure.py` | Read-only measurement of an enrollment: the token's form, discovery, `tools/list` |
| `omcp_token.py` | The token refresher: client credentials grant, written to a VAREK file store |
| `varek-omcp-token.service` | A systemd unit that keeps the token current |
| `omcp.policy.example` | A policy for the stand-in, as `varek mcp tools --gateway` writes it |
| `clients/vscode-mcp.json` | VS Code's MCP configuration, pointed at the gateway |
| `clients/claude_agent_sdk.py` | A Claude Agent SDK agent, pointed at the gateway |
| `clients/omcp_agent.py` | A headless MCP client for scripts |
| `demo_d5.py` | The recorded run's agent: a read, and writes approved, refused and timed out |

Commands below run **on the Linux host that runs VAREK**, as root where
they say `sudo`. Installed, these files are in `/opt/varek/integrations/palantir/`.

## 1. Turn on Ontology MCP for an application

In the enrollment's **Developer Console**, open the application whose
ontology the agent will use and turn on its **MCP** page. The server's URL
is shown there and in **MCP Hub → Ontology MCP**. The application needs a
client that can use the **client credentials grant** (a service user):
note its client ID and secret. Palantir documents this grant for Ontology
MCP, for service-to-service clients (a confidential client). If the
enrollment will not give Ontology MCP a service user's token, use a named
user's instead (section 3, "A named user's token"): the application then
needs the authorization code grant, with `offline_access` allowed, and the
user it acts as should be one made for the agent, with only the access
below.

**Keep it narrow: it is the outer limit.** VAREK decides each call within
what the token may do; it can refuse more, never allow more. Palantir
applies three limits to every Ontology MCP call, all set in Developer
Console, and each should name only what the agent needs:

1. **The application's resources** (its Ontology SDK resources and
   restrictions): only the object types, action types and query functions
   the agent uses. These are also the tools OMCP exposes.
2. **Its OAuth scopes** (the OAuth and restrictions page): only the
   operations those resources need (Palantir's scopes for these
   applications start `api:use-`, such as `api:use-ontologies-read`; add a
   write scope only if an action needs it).
3. **The service user's own permissions** in Foundry (or the named
   user's): only the objects, actions and queries underneath. Grant them
   on a project made for the agent, holding only the test ontology, so
   anything else the user could reach is not there to reach.

`omcp_measure.py` (step 2) prints the scopes the token carries and names
any that are not ontology scopes.

Use test data only (plan, D8): a small ontology made for the purpose, such
as Palantir's OSDK to-do example. No CUI, government data or
export-controlled data.

## 2. Measure it

```
FOUNDRY_HOST=NAME.palantirfoundry.com OMCP_URL='THE MCP URL' OMCP_CLIENT_ID=ID \
  python3 /opt/varek/integrations/palantir/omcp_measure.py # end
```

It asks for the secret (not echoed), fetches a token, and lists the tools
without calling any. Its report says whether the token is a JWT whose `aud`
names the server's URL (then the policy checks the audience) or opaque
(then the policy says `--opaque`), how long it lives, the scopes it
carries, and how many tools the server annotates read-only, writing, or
neither. Palantir's documentation does not say whether Ontology MCP
annotates its tools; if it annotates none, every tool is held for an
approver until a person names the reads (`--allow-read`, section 4).

## 3. Keep a token in a file store

The secret goes in a file only root can read; the token goes in a file
store VAREK reads (root's, mode 600, in directories only root can write):

```
sudo install -d -m 0700 /etc/varek/palantir
sudo sh -c 'umask 077; cat > /etc/varek/palantir/client_secret'    # paste the secret, Enter, Ctrl-D
sudo python3 /opt/varek/integrations/palantir/omcp_token.py --foundry-host NAME.palantirfoundry.com \
  --client-id ID --secret-file /etc/varek/palantir/client_secret --out /etc/varek/palantir/omcp.token --once # end
```

It prints the token's form and life, never the token. To keep it current,
put `FOUNDRY_HOST=...` and `OMCP_CLIENT_ID=...` in
`/etc/varek/palantir/omcp-token.env` (mode 600), then:

```
sudo cp /opt/varek/integrations/palantir/varek-omcp-token.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now varek-omcp-token # end
```

It fetches a new token at half the old one's life and replaces the file in
one step. A run takes up the new token within a few seconds (the Warden
sees the file change, and warden-secrets checks the new token as at the
start), and records it (`credential_reread`). A new token that fails the
checks is refused and recorded (`credential_reread_failed`), and the one in
force stays until it expires.

**A named user's token.** If Ontology MCP refuses the service user's token,
the refresher keeps a named user's instead, through Palantir's
authorization code grant (PKCE, with `offline_access` for a refresh token).
Sign in once, on the host, as root:

```
sudo python3 /opt/varek/integrations/palantir/omcp_token.py --foundry-host NAME.palantirfoundry.com \
  --client-id ID --authorize --refresh-file /etc/varek/palantir/omcp.refresh \
  --out /etc/varek/palantir/omcp.token # end
```

It prints an address: open it in a browser, sign in as the agent's user,
approve the application, and paste back the code the page shows (or the
whole address the browser was sent to; its `state` is checked). The redirect
URI is Multipass's own page, `https://NAME.palantirfoundry.com/multipass/api/oauth2/callback`,
unless `--redirect-uri` names the one registered for the application. A
confidential client adds `--secret-file`. Then keep it current with
`varek-omcp-token-user.service` in place of `varek-omcp-token.service` (the
two conflict):

```
sudo cp /opt/varek/integrations/palantir/varek-omcp-token-user.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now varek-omcp-token-user # end
```

Palantir rotates the refresh token on every use, and voids the whole grant
if a used one comes back after a minute. So the refresher writes each new
refresh token (atomically, mode 600) before the access token, and holds a
lock beside the file so a second refresher cannot spend it. The refresh file
is the refresher's alone: name it in no VAREK policy. One unused for 30
days lapses; sign in again. The policy, the run and the record are the same
either way: the token is a file credential the agent never holds.

## 4. Write the policy from the server's own tool list

```
sudo varek mcp tools 'THE MCP URL' --token-file /etc/varek/palantir/omcp.token --gateway \
  --credential omcp --credential-from file:/etc/varek/palantir/omcp.token \
  --approvers ontology-approvers -o /etc/varek/omcp.policy # end
```

The tool list is fetched inside a VAREK run of its own: a policy that
allows `initialize`, the initialized notification and `tools/list` and
nothing else, through the gateway, with the token held by the run (the
fetch holds only a placeholder). The run is recorded (its stream in the log
directory, `--log` to choose; its policy beside it as `STREAM.policy`) and
audited before any rule is written, and the file's header names the
stream. `--direct` fetches without a run, for an `http://` server or a
machine without the Warden: then the fetch is neither decided nor recorded,
and the header says so.

Add `--opaque` if step 2 found the token opaque. If the server annotates
none of its tools, add `--allow-read TOOL` for each tool you know only
reads (an object type's search or get, a query function); the file records
the names as your decision, and `--check` fails if the server later says
one writes. It is refused for a tool the server annotates either way.

The file has one exact
rule per tool: a tool the server marks read-only (`readOnlyHint`, not
`destructiveHint`) is allowed; every other tool, an unannotated one
included, is held for a member of `ontology-approvers` (`step_up ...
mode=hold`); a tool whose name no rule can name exactly gets no rule and is
refused. An annotation is the server's claim about itself, so it can send a
tool to a person, never past one. **Read the file before using it.**

These are the MCP rules only. Add the rules the agent itself needs (its
programs and files), then check the whole policy:

```
sudo varek policy check /etc/varek/omcp.policy # end
```

`omcp.policy.example` is this command's output for the stand-in, so you
can see the shape before you have an enrollment.

Gateway mode means no TLS interception: the agent's MCP client talks plain
HTTP on port 80 to `http://HOST/PATH`, VAREK decides each call against
`https://HOST/PATH`, and the proxy itself speaks TLS to the server,
verified against the host's trust store. No certificate is minted and the
agent trusts no extra CA. Any other way to reach that host (TLS, CONNECT,
another port) is refused.

## 5. Point the agent's MCP client at the gateway

Use the server's URL with `http://` in place of `https://`, and send
`$VAREK_CRED_OMCP` as the bearer token: under VAREK it holds only a
placeholder, and the proxy puts the real token into the calls the policy
allows.

- **VS Code:** `clients/vscode-mcp.json` as the workspace's `.vscode/mcp.json`.
- **Claude Agent SDK:** `clients/claude_agent_sdk.py`.
- **A script:** `clients/omcp_agent.py list` and `clients/omcp_agent.py call NAME '{"k": "v"}'`,
  with `OMCP_GATEWAY_URL` set.

Checked November 28, 2026, against the stand-in on plain HTTP at port 80
under a name that is not localhost (`http://omcp.example.com/mcp/app1`):
Claude Code 2.1.332, which the Claude Agent SDK runs, connected (`claude
mcp list`: Connected), and the MCP TypeScript SDK 1.32.2 initialized,
listed the tools and called one. Both sent the Host header without a port,
as the gateway needs. Claude Code first tries `server/discover` (the
2026-07-28 revision's discovery call, what `initialize` answers without a
session), so `varek mcp tools` allows it as it allows `initialize`. A
policy without that rule refuses it, recorded, and Claude Code goes on with
`initialize`, as tested with the refusal VAREK sends (HTTP 403, a JSON-RPC
error). VS Code was checked in its source (microsoft/vscode at
6c61c4b, November 28, 2026), not run: its MCP client (`extHostMcp.ts`)
takes an `http:` or `https:` URL with no rule about the host, and only an
organization's allowed-MCP-servers policy can refuse one; requests go
through Node's undici, which takes the Host header from the URL (a default
`:80` dropped); and `${env:VAREK_CRED_OMCP}` is resolved by VS Code's
configuration resolver.

## 6. Run, and answer held calls

```
sudo varek run --policy /etc/varek/omcp.policy --env OMCP_GATEWAY_URL -- python3 agent.py # end
```

A held action waits for an approver, in another terminal:

```
varek pending                        # the held calls you may answer, each MCP call with its arguments
varek approve RUN ID --reason '...'  # allow it (a v1.42 grant: this tool, this many times, until this time)
varek deny RUN ID --reason '...'     # refuse it
```

The held rule names the token too (`credential=omcp`): it goes into the
call only once a person approves it, never while it is held or after a
refusal. An approval covers that one call: VAREK proposes the
grant with `count 1`, and an approver may narrow a proposal but never
widen it. Because VAREK decides the tool and not its arguments (which
object it changes), keep it that way for writes: a standing grant (a signed
grant file, v1.42) for a write tool should also say `count 1`, or it lets
the agent make that many writes on objects nobody saw. Unanswered, it is refused when the rule's `timeout=` passes. Afterwards,
`varek refusals` lists what was refused and why, and the run's verdict
stream audits as every run's does.

To show all of it in one run (the plan's D5, for a recording):

```
sudo varek run --policy /etc/varek/omcp.policy --env OMCP_GATEWAY_URL -- \
  python3 /opt/varek/integrations/palantir/demo_d5.py # end
```

It makes five calls in turn: a read (allowed), a create (approve it), a
status change (deny it), a delete (leave it until its timeout) and a tool
no rule names (refused at once), printing each outcome and how long it
took. `--tools` names an enrollment's own five tools.

## 7. Notice when the server's tools change

Rules are by tool name, so a tool the server later says writes (no longer
`readOnlyHint`) would stay allowed by a file written before. Three checks
catch it:

- **Before every run.** `varek run` asks each server whose rules `varek mcp
  tools` wrote for its tool list (through a VAREK run, with the token the
  policy holds) and will not start if it has changed, naming what changed:
  a tool the file allows that is no longer marked read-only first.
  `--skip-mcp-check` runs anyway.
- **During a long run, hourly.** `varek-mcp-tools-check.service` and
  `.timer` run the same check on a schedule; point the service's
  `OnFailure=` at your alerting:

  ```
  sudo cp /opt/varek/integrations/palantir/varek-mcp-tools-check.* /etc/systemd/system/
  sudo systemctl daemon-reload && sudo systemctl enable --now varek-mcp-tools-check.timer # end
  ```

- **By hand:**

  ```
  sudo varek mcp tools --check /etc/varek/omcp.policy # end
  ```

  It exits 1 and names the tools added, removed, and allowed but no longer
  read-only. A new tool has no rule, so it is refused until the policy is
  rewritten and reviewed.

## Known limits

- **Arguments are not decided** (plan, D6): a rule names the method and
  the tool, not which object an action changes. The approver sees them:
  `varek pending` shows a held call's arguments (the first 1,535 bytes),
  and the record keeps only the SHA-256 of what was shown. `--intent`
  (v1.42) gives the approver the user's request too. Each approval is for one
  call; keep standing grants for write tools to `count 1` too (section 6).
- **A Host header with a port** (`HOST:80`) is refused; MCP clients send
  the name alone for the default port.
- **The Defense build** refuses a policy with a gateway until the plan's
  step 7.
- **Responses are not inspected.** VAREK decides what the agent asks for,
  not what comes back: ontology data a permitted read returns reaches the
  agent as it is. VAREK's other rules still govern where the agent can send
  it (files, connections, programs).
- **Under `--hold-to-plan`** (D11), a plan may name a held write: the step
  is accepted as held for a person (`plan_step` HELD) and the approver
  decides the call when it is made. A held call no step names is still put
  to the approver, then refused as outside the plan if approved (or
  deferred, under `on outside_plan defer`): name the writes the agent will
  make in its plan.
