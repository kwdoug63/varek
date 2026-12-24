# Copilot Studio's tool calls, decided by VAREK

VAREK v1.56. The design, with its decisions (D1 to D13), is [docs/security/v1.56-copilot-studio.md](../security/v1.56-copilot-studio.md).

Copilot Studio can send each tool call an agent is about to make to an outside threat-detection provider, and wait for its answer: block, or let it run. This guide makes VAREK that provider. Each call is decided by your policy's `mcp` rules, with a certificate and a signed record, before the tool runs.

The setup has three parts on one Linux host, as for Claude Enterprise's hooks ([claude-enterprise-hooks.md](claude-enterprise-hooks.md)):

- **The Warden** (`warden POLICY --decide-hooks SOCKET`), with no agent. It checks each request's Entra token, then decides the call and writes the stream.
- **The front** (`varek hooks serve --platform copilot`). It answers Copilot Studio's two endpoints and hands each request, with its token, to the Warden. It listens on loopback only.
- **A reverse proxy** on port 443, with a certificate from a public CA.

Then come two things in Microsoft's portals that VAREK can't see or set (D8): an application in Microsoft Entra ID, and the setting in the Power Platform admin center, one environment at a time. They are steps here, and none of them can be skipped.

**From Microsoft's pages.** This guide names each setting as Microsoft's pages "Enable external threat detection and protection for Copilot Studio custom agents (preview)" (updated December 3, 2026) and "Build a runtime threat detection system for Copilot Studio agents" (updated October 15, 2026) do. Both describe a preview. Points they don't settle are marked *(to confirm)*; the live run (D13) settles them, with screenshots. If a name in the portal differs, the setting's meaning is what matters here.

## What is decided, and what isn't (D12)

| What | Sent to VAREK | What VAREK does |
|---|---|---|
| A tool a generative agent is about to call: a connector, a flow, an MCP tool, a prompt, a child agent *(the kinds: to confirm)* | yes, one request each | Decides `tools/call` of the tool's `id` on an address for its `type`: `PrebuiltToolDefinition` is `https://prebuilt.copilot.invalid:443/`. Its arguments are `inputValues`. |
| A tool whose `type` VAREK can't map, or a body it can't read strictly | yes | Blocks it (`reasonCode` 4) |
| A body over 1 MiB | yes | Blocks it unread (4) |
| Another tenant's agent, or an environment or agent the hook line doesn't list | if sent here | Blocks it before any rule (5) |
| The planner's context: the user's message, the planner's thought, the chat history, earlier tools' outputs | yes | Doesn't read them. The record keeps their size and SHA-256, never their contents (D5). |
| The maker's test pane (`isPublished: false`) | yes | Decides it like a published call, and records which it was |
| `/validate`, when the setting is saved | yes | Answers OK for a good token while the Warden is deciding, else an error, so the save fails |
| A request with no token, or a token the Warden doesn't accept | yes | Refuses it (401). Nothing is decided. |
| Agents with classic orchestration | **no** | Nothing: "External threat detection is skipped for classic agents." |
| Environments no one has set up | **no** | Nothing: each environment is set up on its own (section 5) |
| Microsoft 365 Copilot and its declarative agents *(to confirm)* | not named by Microsoft's pages | Nothing, unless they are sent |
| Knowledge sources and topics, unless they are sent as tools *(to confirm)* | not named | Nothing, unless they are sent |
| A call when VAREK doesn't answer within 1,000 ms | — | With "Block the query" (section 5): blocked by Copilot Studio. With the default: **it runs uninspected.** |

The front answers block itself at 700 ms, so a slow decision is a block, not Microsoft's default allow (D7).

## 1. What you need

- A Linux host for VAREK, with `make install` done (`PREFIX=/opt/varek`).
- A DNS name for it, such as `copilot.example.com`, that resolves on public IPv4, with port 443 reachable from Microsoft. Microsoft's pages state no IP ranges *(to confirm)*.
- A certificate for that name from a public CA. The reverse proxy below can get one from Let's Encrypt.
- Someone who can register an application in the organization's Microsoft Entra ID.
- A **Power Platform Administrator**, for the setting.
- The tenant's ID, a UUID (Microsoft Entra ID > Overview > Tenant ID).
- The base URL Copilot Studio will post to. This guide uses `https://copilot.example.com/copilot`: Copilot Studio posts to `/copilot/validate` and `/copilot/analyze-tool-execution`. A host can then serve Claude Enterprise's hook at `/hook` too, with its own front and Warden (D1).

## 2. The application in Microsoft Entra ID

Copilot Studio authenticates to VAREK with an Entra access token. It gets the token as an application you register, through a federated identity credential, so the application has no secret. VAREK checks each token: signed by one of the tenant's keys, issued by the tenant, to that application, for VAREK's audience, and not expired.

You can use Microsoft's script `Create-CopilotWebhookApp.ps1` (PowerShell Gallery), with `-TenantId`, `-Endpoint` (the base URL), `-DisplayName` and `-FICName`; `-DryRun` shows what it would do. Or do it by hand:

1. **Microsoft Entra ID > App registrations > New registration.** A name such as "VAREK threat detection", and **"Accounts in this organizational directory only (Single tenant)"**. Copy its **Application (client) ID**: it is the policy's `app=`.
2. **Manage > Certificates & secrets > Federated credentials > Add credential.** Scenario **"Other issuer"**:
   - **Issuer:** `https://login.microsoftonline.com/TENANT/v2.0`, with the tenant's ID.
   - **Type:** "Explicit subject identifier".
   - **Value:** `/eid1/c/pub/t/TENANT64/a/m1WPnYRZpEaQKq1Cceg--g/ENDPOINT64`. TENANT64 is the tenant's ID as 16 bytes, base64url without padding; ENDPOINT64 is the base URL, base64url without padding. The constant `m1WPnYRZpEaQKq1Cceg--g` is the one Microsoft's setup page gives. Its troubleshooting section shows another, `iDQPIrayM0GBBVzmyXgucw` *(to confirm which the live run needs; the script writes the right one)*.
3. **Expose an API.** Set the **Application ID URI** to the base URL, `https://copilot.example.com/copilot`, and add a scope. Microsoft's page asks that the scope "must be the base URL for the resource". Entra may require the URI's domain to be verified in the tenant. This is the token's audience *(to confirm)*:
   - if the token is v1.0 (the application's manifest leaves `accessTokenAcceptedVersion` unset or 1), its `aud` is the Application ID URI, so the policy's `audience=` is the base URL;
   - if it is v2.0 (`accessTokenAcceptedVersion` 2), its `aud` is the application's client ID, so `audience=` is that UUID.

   VAREK compares `aud` byte for byte, trailing slash included. If `/validate` is refused (section 5), the Warden's stream says which check failed: correct `audience=` to the token's.

VAREK accepts v1.0 tokens (`https://sts.windows.net/TENANT/`, with `appid`) and v2.0 tokens (`https://login.microsoftonline.com/TENANT/v2.0`, with `azp`). Each must name the policy's application. A token for any other application of the tenant is refused, however it was obtained.

## 3. The users and the policy

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin varek-copilot
```

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin varek-secrets
```

`varek-copilot` runs the front. `varek-secrets` runs `warden-secrets`, which fetches the tenant's keys from Entra and checks each token, apart from the Warden. If you already run VAREK with credentials, `varek-secrets` is there.

A Copilot policy names its tenant, application and audience in one line, and holds `mcp` rules only. For the first stage (section 6) it has no rules:

```
require warden 1.56
hook copilot tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890ab app=5d1e8a3c-2b4f-4e6a-9c7d-0a1b2c3d4e5f audience=https://copilot.example.com/copilot
```

The UUIDs are in lowercase with their dashes. Two lists can narrow it (D4): `environments=ID,...` and `agents=ID,...`, in that order after `audience=`. A request from an environment or agent not listed is blocked before any rule (`reasonCode` 5). Use them to set up a whole environment while deciding only for the agents you have reviewed.

Install it as `/etc/varek/copilot.policy`, owned by root, mode 644, and check it:

```bash
/opt/varek/tools/vdp_check /etc/varek/copilot.policy lint
```

Rules come later, from what the dry run saw. A rule names the tool by its `id`, not its name, on the address for its `type`:

```
allow mcp https://prebuilt.copilot.invalid:443/ tools/call send_email arg /to glob "*@example.com" arg /bcc absent
step_up mcp https://prebuilt.copilot.invalid:443/ tools/call update_account approvers=sales-ops
```

The tool's name is the maker's label, which can change, so `varek policy suggest` writes it as a comment above the rule. Microsoft sends no address for the tool, so a rule can't name the MCP server or connector behind it (D3).

A `step_up` call is blocked and its grant proposed: Copilot Studio can't wait for a person. Once the grant is approved, the user asks the agent again, and the call is allowed (D6).

## 4. The Warden, the front and the reverse proxy

### The Warden and the front

`make install` puts two systemd units in `/opt/varek/tools/systemd/`:

- `varek-copilot-warden.service` runs the Warden as root, in the dry run (`--dry-run`), on `/run/varek-copilot/warden.sock`. Its stream goes to `/var/lib/varek/copilot/hooks.PID.jsonl`, with a new segment each UTC day. It answers only the front's user (`--hooks-front-uid`). It starts `warden-hooks`, the body parser, as user 65534 under seccomp, and `warden-secrets` as `varek-secrets`. To sign the stream, add `--sign-key`.
- `varek-copilot-front.service` runs `varek hooks serve --platform copilot` as `varek-copilot`, on `127.0.0.1:8551`, under `/copilot`. It holds no secret. It logs one JSON line per request to `/var/log/varek-copilot/front.jsonl`, with no body and no token.

```bash
cp /opt/varek/tools/systemd/varek-copilot-warden.service /opt/varek/tools/systemd/varek-copilot-front.service /etc/systemd/system/
```

```bash
systemctl daemon-reload && systemctl enable --now varek-copilot-warden varek-copilot-front
```

**Entra's keys.** At the start, `warden-secrets` fetches the tenant's keys from `https://login.microsoftonline.com/TENANT/discovery/v2.0/keys`, so the host must reach `login.microsoftonline.com`. A token signed with a key it doesn't know fetches them again, at most once a minute. If the keys can't be fetched, the Warden still starts, and refuses every token: `/validate` fails, and so does the save in section 5. For a sovereign cloud, give the Warden `--entra-authority` and `--entra-sts`.

**The deadline.** Copilot Studio waits less than 1,000 ms. The front answers block itself ("VAREK could not decide in time", `reasonCode` 6) when the Warden hasn't answered by `--deadline-ms`, 700 by default. The other 300 ms are for the network and the reverse proxy. It can be set from 100 to 900. If the Warden isn't running, the front blocks every call ("its Warden is not running") and `/validate` fails.

**One host, no systemd.** `varek hooks serve --platform copilot --policy FILE --streams DIR` starts the Warden itself and stops it with the front. That is how the test suite and a trial run it. A Warden option the front doesn't name goes through `--warden-arg`, in its `=` form: `--warden-arg=--secrets-as --warden-arg=varek-secrets`.

### nginx

```nginx
server {
    listen 443 ssl;
    server_name copilot.example.com;
    ssl_certificate     /etc/letsencrypt/live/copilot.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/copilot.example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    # A body over 1 MiB is blocked by VAREK, unread (D5). The front reads up
    # to 64 MiB so that it can answer that block itself, which a 413 from
    # nginx would not be (Copilot Studio would apply its error behavior).
    client_max_body_size 65m;
    # a token may be 16 KiB, and nginx's own limit is 8 KiB a header
    large_client_header_buffers 4 32k;

    location ~ ^/copilot/(validate|analyze-tool-execution)$ {
        proxy_pass http://127.0.0.1:8551;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_connect_timeout 200ms;
        proxy_read_timeout 2s;
    }
    location / {
        return 404;
    }
}
```

nginx passes the `Authorization` header and the query (`?api-version=...`) as they came. Don't log the `Authorization` header: it is a bearer token, good for about an hour.

### Caddy

Caddy gets and renews the certificate itself.

```caddy
copilot.example.com {
    request_body {
        max_size 65MB
    }
    handle /copilot/validate {
        reverse_proxy 127.0.0.1:8551
    }
    handle /copilot/analyze-tool-execution {
        reverse_proxy 127.0.0.1:8551
    }
    respond 404
}
```

The front accepts a body sent with `Content-Length` or chunked, and refuses a request with both, or with two of either (400). It refuses a request with two `Authorization` headers (401).

### Check it from outside

Run it from a host outside your network: that shows Microsoft can reach the URL too.

```bash
python3 -I /opt/varek/tools/varek_hooks.py check --platform copilot https://copilot.example.com/copilot
```

(`varek hooks check --platform copilot` is the same command.) It checks:

- the URL is https on port 443;
- the certificate has more than 14 days left;
- `/validate` with no token gets 401, in Microsoft's error shape;
- `/validate` with a token no one signed gets 401;
- `/analyze-tool-execution` with no token, and with a token no one signed, gets 401, and never an answer;
- every answer comes within 700 ms.

It exits 0 only if all pass. With `--token FILE` (mode 600), it also checks that `/validate` answers OK for a real token. Such a token is issued only to Copilot Studio, through the federated credential, so in practice the save in section 5 is that check. It can't see the environment's settings, and says so: those are section 5.

## 5. The setting in the Power Platform admin center (D8)

A Power Platform Administrator opens the Power Platform admin center (`https://aka.ms/ppac`), **Security > Threat detection > Additional threat detection**. **It is set per environment.** "There's no global or tenant-wide setting", and a new environment has none until someone sets it up. For each environment:

1. Select the environment, then **Set up**.
2. Turn on **"Allow Copilot Studio to share data with a threat detection provider"**.
3. **"Azure Entra App ID":** the application's client ID from section 2, the policy's `app=`.
4. **"Endpoint link":** the base URL, `https://copilot.example.com/copilot`.
5. **"Set error behavior": "Block the query".** The default is "Allow the agent to respond": with it, when VAREK is down, slow or unreachable, the agent's calls run uninspected. With "Block the query", they are stopped. VAREK can't see or change this setting.
6. **Save.** Copilot Studio calls `/validate` with a token. VAREK answers OK only for a token of the policy's tenant, application and audience while the Warden is deciding, so the save fails otherwise. The front's log then shows `unauthorized` for `validate`, and the Warden's stream says which check failed (`hook_token`).

**Microsoft Defender.** Defender uses the same setting as a provider, and is moving to "automatic tenant-level onboarding". Whether an environment can be protected by Defender and VAREK at once is not stated *(to confirm)*. Check what the environment's setting names after saving.

Check the settings again after any change in the organization: a new environment, or one whose setting someone changed, isn't covered until it is set up again. VAREK can't see that.

## 6. The three stages (D10)

Copilot Studio has no shadow mode: a provider's block always blocks. So VAREK's dry run is the only way to try it first.

### Stage 1: VAREK's dry run, a week, with no rules

The Warden runs with `--dry-run` (as the unit ships), under the policy of section 3 with no rules. Every call with a good token is answered `blockAction: false`, and each one the policy would refuse is recorded as refused, with `"enforced":false`. A bad token still gets 401. This shows each tool's `id`, `type` and name exactly as Copilot Studio sends them, which Microsoft's pages don't list (D3).

After a week, draft rules from the stream. A run's segments, in order, are one stream:

```bash
cd /var/lib/varek/copilot && cat $(ls -v hooks.PID.jsonl*) > /root/week.jsonl
```

```bash
varek policy suggest /root/week.jsonl -o /root/copilot.draft.policy
```

If the Warden restarted during the week, each run has its own `hooks.PID.jsonl*` files. Draft from each, and merge the rules by hand.

The draft's header says "Copilot Studio threat detection, dry run (not enforcing)". Each suggested rule carries how often it was seen, when, and the tool's name, as "Copilot Studio tool 'NAME'". **Read every rule.** The draft writes down what agents did, not whether they should have. Narrow the rules with argument matchers, and turn the risky ones into `step_up`. Then check the result:

```bash
/opt/varek/tools/vdp_check /root/copilot.draft.policy lint
```

### Stage 2: enforcing in one test environment

Add `environments=` to the hook line, with only a test environment's ID, so every other environment is blocked (D4). Set up only that environment in section 5, or keep the others in the dry run on their own Warden. Install the reviewed policy as `/etc/varek/copilot.policy`, remove `--dry-run` from `varek-copilot-warden.service`, and restart it.

A refused call is now stopped: the agent "immediately stops processing, and notifies the user that their message is blocked". Whether the user sees VAREK's reason, "VAREK refused NAME: WHY", is not stated *(to confirm)*. The answer's `diagnostics` holds the reference, `varek:RUN:SEQ`, of the call's record. Read the refusals:

```bash
varek refusals /var/lib/varek/copilot/hooks.PID.jsonl
```

Each names the tool's `id`, address and name, the reference, and the agent, environment, user and correlation ID. Add rules for what should have been allowed, and run stage 2 again until the refusals are the ones you mean.

### Stage 3: the other environments

Add the other environments to `environments=`, or remove the list, and set each one up in section 5. Nothing else changes on the VAREK host.

## 7. Running it

- **The front's log** has one line per request:
  - `answered` says which endpoint, whether it was blocked and its `reason_code`, and who answered (`warden`, or `front` for its own block: the deadline, a Warden that isn't running, a body over 64 MiB), with the `correlation_id` and `api_version`;
  - `unauthorized` is a request whose token was refused: by the front (two `Authorization` headers, or a token over 16 KiB), or by the Warden (no token, or one it doesn't accept), with `why`, the check that failed;
  - `refused` gives the status (400, 404, 405) and why.

  A burst of `unauthorized` is either someone posting to the URL, or a setting out of step with the policy.
- **The token's checks** are in the Warden's stream: each refused token has a `hook_frame` record with answer `unauthorized`, rule `hook_token`, and the check that failed as its `deny_reason`. The token itself is never written. Each decided call's record names its token by its SHA-256, with its version, application and subject.
- **Retries.** Microsoft sends no request ID and states no retries *(to confirm)*. Each request is decided as it comes, and its correlation ID and plan step are recorded.
- **Entra's keys.** Entra rolls its signing keys. A token signed with a new key fetches the keys again, at most once a minute. Nothing needs restarting.
- **The audit.** Give the audit the policy, the key the stream is signed with, and the stream's segments in order (`hooks.PID.jsonl`, then `.jsonl.2`, `.jsonl.3`, a segment each UTC day):

  ```
  python3 /opt/varek/tools/varek_audit.py --policy /etc/varek/copilot.policy --checker /opt/varek/tools/vdp_cert_check \
      --pubkey /etc/varek/stream.key.pub /var/lib/varek/copilot/hooks.PID.jsonl /var/lib/varek/copilot/hooks.PID.jsonl.2
  ```

  It checks each call's certificate, each grant's use and each refusal, as for any run. It also checks `run_start` against the policy's `hook copilot` line, reads each call's address again from its tool type, checks the tenant and scope refusals, each token's application, each answer, reason and reference against its call, that no request is missing, and that no record holds the planner's context. A plan step decided more than once is a NOTE: Microsoft sends no idempotency key, so a retry is decided again. It ends `varek_audit: PASS`, or, for a dry run, `VERIFIED: DRY RUN, NOT ENFORCED` (exit 3).
- **To a SIEM.** `varek_ocsf.py --follow /var/lib/varek/copilot/hooks.PID.jsonl --policy ... --checker ... -o events.jsonl` follows the stream across its segments. Each call becomes an OCSF API Activity event, with the Entra user as its actor and the agent as its AI agent.

## Trying it on one host, without Microsoft

`tests/v1560_standins.py` in the source tree stands in for Entra and for Copilot Studio. `entra DIR TENANT` serves a tenant's keys over TLS with a CA of its own; `mint DIR TENANT APP AUD` prints a token; `send URL --token-file FILE --validate` or `--tool ID TYPE` posts as Copilot Studio does. The Warden trusts the stand-in with `--entra-authority`, `--entra-sts` and `--secrets-conf DIR/conf` (its CA). `tests/v1560_front.py` runs all of it, with the front, as root.

## Known limits

- VAREK can't see or enforce the environment's error behavior, or which environments are set up (section 5).
- What Copilot Studio doesn't send isn't decided (the table above): classic agents, environments not set up, and, until confirmed, Microsoft 365 Copilot, knowledge sources and topics.
- **No signature over the body** (D2): an Entra token is good for about an hour, for any body. TLS keeps it from others, and each record names it by its hash.
- **No origin:** a rule can't name the real MCP server or connector a tool calls (D3).
- No holds: `step_up` is always blocked and proposed, and the user asks again once it's approved.
- Rules don't decide by user or agent in v1.56; `agents=` and `environments=` only scope the whole hook.
- The planner's context is never read. A body over 1 MiB is blocked.
- Tool `type`s, `id`s and names are Microsoft's, and can change. A type VAREK can't map is blocked, not passed.
- Preview until the live run passes in a Power Platform environment (D13). Microsoft's side is a preview too.
