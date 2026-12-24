# ChatGPT's calls to your MCP servers, decided by VAREK

VAREK v1.57. The design, with its decisions (D1 to D14), is [docs/security/v1.57-chatgpt-enterprise.md](../security/v1.57-chatgpt-enterprise.md).

ChatGPT Enterprise has no hook: nothing sends a tool call to an outside service for allow or block. What it does have is **custom MCP servers**. An administrator connects a remote MCP server by its HTTPS URL, and ChatGPT calls its tools from chats, workspace agents and deep research. This guide puts VAREK at that URL. ChatGPT connects to VAREK, and VAREK forwards each call your policy allows to your real MCP server, with the credential only VAREK holds. A call the policy refuses never reaches the server. Each call gets a certificate and a signed record naming the user.

The setup has three parts on one Linux host:

- **The Warden** (`warden POLICY --decide-hooks SOCKET`), with no agent. It checks each user's token against your identity provider. It then decides each call exactly as a v1.43 gateway call, and forwards the ones it allows through `warden-proxy`, adding the credential. It writes the stream.
- **The front** (`varek hooks serve --platform chatgpt`). It is the MCP server ChatGPT talks to: one route per `mcp gateway` line, the OAuth metadata for each, and the 401 challenge. It hands each request's token and route to the Warden, writes the request on the connection the Warden gives it, and relays the answer. It holds no secret and no credential. It listens on loopback only.
- **A reverse proxy** on port 443, with a certificate from a public CA, that **requires OpenAI's client certificate** (D4).

Then come four things outside VAREK that VAREK can't see or set (D8): an identity provider that issues tokens for each route, the network step that makes the MCP server reachable only from VAREK, the app in ChatGPT's workspace settings, and keeping every other way to the server off. They are steps here, and none of them can be skipped.

**From OpenAI's pages.** This guide names ChatGPT's settings as OpenAI's pages "Connecting custom MCP servers in ChatGPT" (help.openai.com, updated about December 17, 2026), "Authentication", "IP egress ranges" and "Secure MCP Tunnel" (developers.openai.com) did on December 21, 2026. Points they don't settle are marked *(to confirm)*; the live run (D14) settles them. If a name in the settings differs, the setting's meaning is what matters here.

## What is decided, and what isn't (D13)

| What | Through VAREK | What VAREK does |
|---|---|---|
| A call to a custom MCP server connected with VAREK's route URL, from a chat, a workspace agent, deep research or company knowledge | yes | Decides it as `mcp:SERVER#METHOD/NAME` on the server's own URL, with its arguments (D5). Allowed: forwarded with the credential. Refused: never forwarded. |
| `initialize`, `tools/list`, `ping`, notifications and every other method | yes | Decided like a call. A method no rule allows is refused (403, -32000). |
| A request with no token, or a token the Warden doesn't accept | yes | 401 with the challenge, so ChatGPT signs the user in again. Nothing is decided or forwarded. |
| A body over 1 MiB | yes | Refused unread (413) |
| The same server, also connected directly (not through VAREK) | **no** | Nothing. Don't connect it directly, and make it unreachable except from VAREK (section 5). |
| OpenAI's built-in apps and connectors (Gmail, SharePoint, Slack and others), including those with Managed Authorization | **no** | Nothing |
| Web search, code execution, file uploads | **no** | Nothing |
| GPT Actions (OpenAPI, not MCP) | **no** | Nothing |
| Codex | where it uses the same custom MCP servers *(to confirm)* | As above |
| What the tool returns | passed back | Not decided (D6). Its status, length and SHA-256 are recorded. |

Keep the tools you can't decide here off in ChatGPT's settings for the groups this covers (section 6).

## 1. What you need

- A Linux host for VAREK, with `make install` done (`PREFIX=/opt/varek`).
- A DNS name for it, such as `varek.example.com`, on public IPv4, with port 443 reachable from OpenAI. OpenAI publishes its outbound addresses at `https://openai.com/chatgpt-connectors.json`. They can change, and they identify OpenAI's network, not your workspace, so they are an extra fence at most.
- A certificate for that name from a public CA.
- **OpenAI's client CA**: the "OpenAI Connectors mTLS" CA certificates from OpenAI's mTLS page, saved as `/etc/varek/openai-connectors-ca.pem`. ChatGPT presents a client certificate that chains to it, with the SAN dnsName `mtls.prod.connectors.openai.com`.
- An **identity provider** that issues JWT access tokens and lets ChatGPT register as a client (section 2).
- Your MCP servers, each reached by VAREK at one HTTPS URL (a gateway), and the credential each takes.
- A ChatGPT **Business, Enterprise or Edu** workspace, and someone who can create and publish its apps (an admin or owner, or a member given "Create plugins with MCPs").

## 2. The identity provider

ChatGPT signs each user in at your identity provider (OAuth 2.1, the authorization code with PKCE) and sends the user's access token with every request. VAREK checks each token in C (D3):

- signed by a key of the issuer's `jwks_uri` (from `ISSUER/.well-known/openid-configuration`), found by its `kid`;
- `iss` is the policy's `issuer=`, byte for byte (Auth0's ends in `/`);
- `aud`, or a `resource` claim, holds **the route's own URL** (a string or a list), so a token for one route can't be used on another;
- `exp`, `nbf` and `iat` within 300 s of skew, and a `sub`;
- with `clients=`, the token's `azp` or `client_id` is one of them.

The route is the policy's `base=`, `/`, the server's host, `:PORT` unless it is 443, then its path: `https://jira-mcp.internal/mcp` under `https://varek.example.com` is **`https://varek.example.com/jira-mcp.internal/mcp`**. `vdp_check POLICY chatgpt-routes` prints each (section 3). ChatGPT sends the route as `resource=` when it asks for a token (RFC 8707). The provider must put it in `aud`.

ChatGPT registers itself as a client by a Client ID Metadata Document (CIMD), dynamic registration (DCR), or a client you create for it. Which client ID it ends up with is for `clients=` *(to confirm in the live run; leave `clients=` out until then)*.

What each provider needs, as its documentation describes it *(each to confirm in the live run)*:

- **Auth0.** An API per route, its **Identifier** the route URL (the token's `aud`). Turn on dynamic client registration (Settings > Advanced > "OIDC Dynamic Application Registration") and the resource parameter (the tenant's "Resource Parameter Compatibility Profile"), so `resource=` selects the API. The issuer is `https://TENANT.auth0.com/`, with its `/`.
- **Keycloak.** A realm for it; the issuer is `https://HOST/realms/REALM`. Allow dynamic registration for ChatGPT (Clients > Client registration), and give the clients a default client scope with an **Audience** mapper that adds the route URL to `aud`. With more than one route, one mapper per route puts all of them in `aud`, so a token is good on each; to keep tokens to one route, give each route its own realm and policy. A Keycloak beside VAREK may be `issuer=https://localhost:PORT/...` (D12).
- **Okta.** A custom authorization server (not the org server, whose tokens are not for you to check), its **Audience** the route URL. The issuer is `https://ORG.okta.com/oauth2/SERVER`. A server has one audience, so each route needs its own authorization server, and so its own policy, front and Warden. Register ChatGPT as an OIDC web application, or by DCR where your Okta allows it.
- **Microsoft Entra ID.** An app registration whose **Application ID URI** is the route (its domain verified in the tenant), with a scope, and ChatGPT as a client you create for it: Entra has no DCR or CIMD. Leave the manifest's `accessTokenAcceptedVersion` unset (1): a v1.0 token's `aud` is the Application ID URI, the route, while a v2.0 token's is the application's client ID, which VAREK won't take. The v1.0 issuer is `https://sts.windows.net/TENANT/`. Entra is the least certain fit here: try it in the dry run first.

**The host must reach the issuer**: at the start, `warden-secrets` fetches the discovery document and keys over HTTPS. A token signed with a key it doesn't know fetches them again, at most once a minute. If the keys can't be fetched, the Warden still starts, and refuses every token (401).

## 3. The users and the policy

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin varek-chatgpt
```

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin varek-secrets
```

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin varek-proxy
```

`varek-chatgpt` runs the front. `varek-secrets` runs `warden-secrets`, which checks each token and holds the credentials, apart from the Warden. `varek-proxy` runs `warden-proxy`, which reads and decides each call and speaks TLS to your servers. If you already run VAREK with credentials or a proxy, they are there.

A ChatGPT policy has one `hook chatgpt` line, a `mcp gateway` line per server, the credentials, and `mcp` rules only. **For the first stage (section 7) it has no credentials and no rules**, because a dry run is refused with a policy that names credentials:

```
require warden 1.57
hook chatgpt issuer=https://example.us.auth0.com/ base=https://varek.example.com
mcp gateway https://jira-mcp.internal/mcp
```

- `issuer=` is your provider's issuer, exactly as its tokens' `iss`.
- `base=` is VAREK's public URL, with no `/` at the end. It may have a path (`https://varek.example.com/chatgpt`), and the routes are under it.
- `clients=ID,...` (optional, after `base=`): the client IDs ChatGPT registered as. A token from any other client of the provider is refused.
- `user-header=X-NAME` (optional, last): VAREK sends the server the verified user's `sub` in this header. The server can then log or act on the user without ever seeing the user's token. The front can't set it: a request carrying it is refused.

Install it as `/etc/varek/chatgpt.policy`, owned by root, mode 644, and check it:

```bash
/opt/varek/tools/vdp_check /etc/varek/chatgpt.policy lint
```

```bash
/opt/varek/tools/vdp_check /etc/varek/chatgpt.policy chatgpt-routes
```

The second prints each route and its server, a line each. **Each route is one app in ChatGPT** (section 6), and the URL each token must be for (section 2).

Once enforcing (stage 2), the policy names each server's credential and its rules. A rule names the server by its own URL, as any gateway rule does, so one policy reads the same for a local agent through the gateway and for ChatGPT (D5):

```
credential jira from file:/etc/varek/creds/jira audience=https://jira-mcp.internal/mcp opaque
allow mcp https://jira-mcp.internal/mcp initialize credential=jira
allow mcp https://jira-mcp.internal/mcp notifications/initialized credential=jira
allow mcp https://jira-mcp.internal/mcp tools/list credential=jira
allow mcp https://jira-mcp.internal/mcp tools/call search_issues credential=jira
allow mcp https://jira-mcp.internal/mcp tools/call create_issue arg /project in ["ENG","OPS"] credential=jira
step_up mcp https://jira-mcp.internal/mcp tools/call delete_issue credential=jira approvers=eng-leads
```

A refused `tools/call` comes back to ChatGPT as the tool's error, "VAREK refused TOOL: WHY (varek:RUN:SEQ)", so the model can tell the user why (D7). ChatGPT can't wait for a person, so a `step_up` call is refused at once and its grant proposed. Once the grant is approved, the user asks again and the call is allowed. A `defer` is refused at once.

## 4. The Warden, the front and the reverse proxy

### The Warden and the front

`make install` puts two systemd units in `/opt/varek/tools/systemd/`:

- `varek-chatgpt-warden.service` runs the Warden as root, in the dry run (`--dry-run`), on `/run/varek-chatgpt/warden.sock`. Its stream goes to `/var/lib/varek/chatgpt/hooks.PID.jsonl`, with a new segment each UTC day. It answers only the front's user (`--hooks-front-uid`). It starts `warden-proxy` as `varek-proxy` and `warden-secrets` as `varek-secrets`. Your servers' certificates are checked against the system's CA bundle; give `--trust-bundle FILE` for an internal CA. Names are resolved by the system's resolver; give `--dns-server ADDR` for another. To sign the stream, add `--sign-key`.
- `varek-chatgpt-front.service` runs `varek hooks serve --platform chatgpt` as `varek-chatgpt`, on `127.0.0.1:8552`. It reads the routes from the Warden's policy (`--routes-from`). It logs one JSON line per request to `/var/log/varek-chatgpt/front.jsonl`, with no body and no token.

```bash
cp /opt/varek/tools/systemd/varek-chatgpt-warden.service /opt/varek/tools/systemd/varek-chatgpt-front.service /etc/systemd/system/
```

```bash
systemctl daemon-reload && systemctl enable --now varek-chatgpt-warden varek-chatgpt-front
```

After changing the policy, restart both, the Warden first: the front reads the routes only when it starts.

**Time (D8).** The Warden has `--deadline-ms` to check a token and hand on a connection, 1,000 by default (100 to 3,000): past it, the front answers 503 and nothing is forwarded. The server then has `--upstream-timeout` to answer, 60 s by default (1 to 3,600): past it with no answer, the front answers 504 with a JSON-RPC error. An answer that has started streaming is cut off there. ChatGPT states no limit of its own *(to confirm)*. If the Warden isn't running, every request gets 503 ("its Warden is not running"): **VAREK down means the tools are down.**

**One host, no systemd.** `varek hooks serve --platform chatgpt --policy FILE --streams DIR` starts the Warden itself and stops it with the front. That is how the tests and a trial run it. A Warden option the front doesn't name goes through `--warden-arg`, in its `=` form: `--warden-arg=--trust-bundle --warden-arg=/etc/varek/internal-ca.pem`.

### What the front serves

For each route, say `/jira-mcp.internal/mcp`:

- `POST /jira-mcp.internal/mcp`: the MCP endpoint (streamable HTTP). JSON or SSE answers are relayed as the server sends them. Only `Content-Type`, `Accept`, `Mcp-Session-Id` and `MCP-Protocol-Version` are written on, each once and printable; the body is written with its `Content-Length`, read whole if it came chunked.
- `GET /.well-known/oauth-protected-resource/jira-mcp.internal/mcp`: the route's protected-resource metadata (RFC 9728), naming the route as its `resource` and your issuer as its `authorization_servers`.
- With no token, or one the Warden refuses: **401** with `WWW-Authenticate: Bearer resource_metadata="https://varek.example.com/.well-known/oauth-protected-resource/jira-mcp.internal/mcp"`, and `error="invalid_token"` for a refused token. The reason is in the Warden's record, named by its number, never told to the caller.
- Any other path: 404. Any other method on a route: 405 (`Allow: POST`). A query, two of an allowed header, or an empty body: 400. Over 1 MiB: 413.

### nginx

```nginx
server {
    listen 443 ssl;
    server_name varek.example.com;
    ssl_certificate     /etc/letsencrypt/live/varek.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/varek.example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    # D4: OpenAI's client certificate. "optional" so that the metadata, which
    # is public, can be fetched without one; every route requires it below.
    ssl_client_certificate /etc/varek/openai-connectors-ca.pem;
    ssl_verify_client optional;
    ssl_verify_depth 3;

    # the front refuses a body over 1 MiB itself (413), as a JSON-RPC error
    client_max_body_size 2m;
    # a user's token may be 16 KiB, and nginx's own limit is 8 KiB a header
    large_client_header_buffers 4 32k;

    location /.well-known/oauth-protected-resource/ {
        limit_except GET { deny all; }
        proxy_pass http://127.0.0.1:8552;
    }
    location / {
        if ($ssl_client_verify != SUCCESS) { return 403; }
        proxy_pass http://127.0.0.1:8552;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;              # SSE answers stream through
        proxy_read_timeout 70s;           # over --upstream-timeout
    }
}
```

nginx checks the chain to OpenAI's connectors CA. It has no variable for the certificate's SAN; the chain to that CA, which issues only OpenAI's connector certificates, is the check that binds. Envoy can also match the SAN (`match_typed_subject_alt_names`, `mtls.prod.connectors.openai.com`). Don't log the `Authorization` header: it is a user's bearer token.

### Caddy

```caddy
varek.example.com {
    tls {
        client_auth {
            mode verify_if_given
            trusted_ca_cert_file /etc/varek/openai-connectors-ca.pem
        }
    }
    request_body {
        max_size 2MB
    }
    @metadata path /.well-known/oauth-protected-resource/*
    handle @metadata {
        reverse_proxy 127.0.0.1:8552
    }
    @nocert expression {tls_client_subject} == ""
    handle @nocert {
        respond 403
    }
    handle {
        reverse_proxy 127.0.0.1:8552 {
            flush_interval -1
        }
    }
}
```

### Check it from outside

Run it from a host outside your network, with the route:

```bash
python3 -I /opt/varek/tools/varek_hooks.py check --platform chatgpt https://varek.example.com/jira-mcp.internal/mcp --issuer https://example.us.auth0.com/
```

(`varek hooks check --platform chatgpt` is the same command.) It checks:

- the URL is https on port 443, and a route;
- **a request without OpenAI's client certificate is refused** (D4): the handshake fails, or the reverse proxy answers 400, 403, 421, 495 or 496.

You don't hold OpenAI's client certificate, so the rest is checked against the front itself. On VAREK's host, add `--front http://127.0.0.1:8552`, and it also checks, through the front:

- the route's metadata names the route and the issuer (`--issuer`, if given);
- with no token, 401 and the challenge naming the metadata;
- with a token no one signed, 401 `invalid_token`;
- with `--token FILE` (mode 600, a user's access token for this route), `initialize` is answered by your server. That needs a rule allowing `initialize`, or the dry run.

The certificate's days left (more than 14) are checked when the URL itself can be reached: with `--no-mtls` (the Secure MCP Tunnel, or a reverse proxy before you require the certificate), or with `--client-cert` and `--client-key` that the reverse proxy accepts (a test CA you add beside OpenAI's while testing). `--connect HOST:PORT` reaches the reverse proxy at another address under the URL's name, and `--ca-file` trusts a private CA.

It exits 0 only if all pass. It can't see ChatGPT's settings or your network, and says so: those are sections 5 and 6.

## 5. The network step (D8)

**The one way past every rule is to reach the server some other way.** So:

1. **The MCP server is reachable from VAREK's host only.** A firewall on the server, a security group, or a network policy: allow its port from VAREK's address, refuse everyone else. For example, on the server's host:

   ```
   nft add rule inet filter input tcp dport 443 ip saddr != 10.0.0.5 drop
   ```

   with 10.0.0.5 VAREK's address. Check it from another host: a connection must fail.
2. **Only VAREK holds the server's credential.** Make a credential for VAREK alone, keep it in the file the policy's `credential` line names (mode 600, owned by root), and revoke any other token the server accepts for the same actions. The user's token never reaches the server (D3); the server sees VAREK's credential, and the user in `user-header=` if you set it.
3. **The server is not also connected in ChatGPT directly** (section 6).

VAREK can't check any of these from outside. `varek hooks check` reminds you of them.

## 6. The app in ChatGPT's settings

For each route, an admin (or a member with "Create plugins with MCPs") creates a custom app in the workspace's settings *(the exact menu names: to confirm)*:

1. **Create a custom MCP server app**, named for the server.
2. **The MCP server URL:** the route, `https://varek.example.com/jira-mcp.internal/mcp`.
3. **Authentication: OAuth.** ChatGPT reads the route's metadata, finds your identity provider, and registers (CIMD or DCR), or takes the client you made for it. Each user signs in at your provider the first time.
4. **Publish it** for the workspace. The tool list is a snapshot taken now; refresh it after the server's tools change. VAREK passes `tools/list` through unchanged (D9): a tool the policy refuses still shows, and is refused when called.
5. **Who may use it** (RBAC, on Enterprise and Edu): the group for the stage you are in (section 7).
6. **Tool control and confirmations** stay ChatGPT's and still apply. VAREK doesn't change a tool's `readOnlyHint` or `destructiveHint`.

Then the rest of D13: **don't connect any of these servers directly**, and turn off the built-in apps and connectors you haven't decided to allow for the same groups.

**The Secure MCP Tunnel** (D4 (b)): `tunnel-client` on VAREK's host, forwarding to the front on `127.0.0.1:8552`, with no inbound port. Whether it passes the user's `Authorization` header is not stated *(to confirm)*. Until the live run shows it does, use the reverse proxy.

## 7. The three stages (D11)

ChatGPT has no shadow mode. VAREK's dry run is the way to try it first.

### Stage 1: VAREK's dry run, a week, with no rules

The Warden runs with `--dry-run` (as the unit ships), under the policy of section 3 with no rules and **no credentials**: the dry run is refused with a policy that names them. Every call with a good token is forwarded, and each one the policy would refuse is recorded as refused, with `"enforced":false`. A bad token still gets 401. So in this stage the server must take VAREK's calls without a credential from VAREK: point it at a staging copy, or at a server whose network step (section 5) is done and that needs no credential of its own for the week. Give the app to a small group (section 6).

After a week, draft rules from the stream. A run's segments, in order, are one stream:

```bash
cd /var/lib/varek/chatgpt && cat $(ls -v hooks.PID.jsonl*) > /root/week.jsonl
```

```bash
varek policy suggest /root/week.jsonl -o /root/chatgpt.draft.policy
```

The draft's header says "ChatGPT's custom MCP servers, dry run (not enforcing)". **Read every rule.** The draft writes down what ChatGPT's users did, not whether they should have. Narrow the rules with argument matchers, turn the risky ones into `step_up`, and add `credential=` to each rule and the `credential` lines. Then check it:

```bash
/opt/varek/tools/vdp_check /root/chatgpt.draft.policy lint
```

### Stage 2: enforcing on one server, for one group

Install the reviewed policy as `/etc/varek/chatgpt.policy`, with the server's credential, remove `--dry-run` from `varek-chatgpt-warden.service`, and restart both units. Keep the app to one group in ChatGPT's settings.

A refused call now never reaches the server. The user sees the model's account of VAREK's reason *(how ChatGPT shows it: to confirm)*. Read the refusals:

```bash
varek refusals /var/lib/varek/chatgpt/hooks.PID.jsonl
```

Each names the method and tool, the server, why (the policy line, or no rule), what ChatGPT got (the tool's error, or a 403), the reference `varek:RUN:SEQ`, the `chatgpt_request` and the user's `sub`. Add rules for what should have been allowed, and repeat until the refusals are the ones you mean.

### Stage 3: the other servers and groups

Add each server's `mcp gateway` line, credential and rules, restart, and create its app (section 6), first for the group, then for the rest. Do the network step (section 5) for each.

## 8. Running it

- **The front's log** has one line per request:
  - `answered`, with the route, the status, `by` (`warden` when the server's answer was relayed, `front` for its own: the deadline, a Warden that isn't running, 413, 502, 504), the `chatgpt_request` number, the bytes each way, the SHA-256 of the answer relayed (`response_sha256`, the same as the Warden's `proxy_close`), and the time;
  - `unauthorized`, a 401, by the front (two `Authorization` headers, or one that isn't `Bearer`) or by the Warden (no token, or one it refuses), with the `chatgpt_request` whose record says which check failed;
  - `metadata`, a metadata document served;
  - `refused`, with the status (400, 404, 405) and why.

  A burst of `unauthorized` is either someone posting to the URL, or tokens out of step with the policy (the issuer, or the route in `aud`).
- **The Warden's stream** has one `chatgpt_request` record per request: its answer and rule, the route and server, the token's issuer, `sub`, `email`, client, `exp` and the SHA-256s of its `jti` and of the token, never the token. The call's `net.mcp` record carries the decision, the `chatgpt_request` number, the `sub`, and `_meta`'s `openai/subject` and `openai/session`. Its `proxy_close` carries the server's status and the answer's SHA-256.
- **Keys.** Your provider rolls its signing keys. A token signed with a new key fetches them again, at most once a minute. Nothing needs restarting.
- **The audit.** Give the audit the policy, the key the stream is signed with (if you added `--sign-key`), and the stream's segments in order (`hooks.PID.jsonl`, then `.jsonl.2`, `.jsonl.3`, a segment each UTC day):

  ```bash
  python3 /opt/varek/tools/varek_audit.py --policy /etc/varek/chatgpt.policy --checker /opt/varek/tools/vdp_cert_check \
      --pubkey /etc/varek/stream.key.pub /var/lib/varek/chatgpt/hooks.PID.jsonl /var/lib/varek/chatgpt/hooks.PID.jsonl.2
  ```

  It checks each call as any gateway call: its certificate, each grant's use, each refusal asked of the policy again, the arguments and narrowing read again. It also checks `run_start` against the policy's `hook chatgpt` line, its gateways and their routes; each request's answer against its rule and route; that a refused token has no user and no connection, and a forwarded one the policy's issuer, a client of `clients=` and a token not expired; that each connection is a forwarded request's, dialed only to its route's server, with at most one call, by that request's user; that each close has the server's status and the answer's SHA-256; and that no request is missing. It ends `varek_audit: PASS`, or, for a dry run, `VERIFIED: DRY RUN, NOT ENFORCED` (exit 3).
- **To a SIEM.** `varek_ocsf.py --follow /var/lib/varek/chatgpt/hooks.PID.jsonl --policy ... --checker ... -o events.jsonl` follows the stream across its segments. Each call becomes an OCSF API Activity event: your provider's user (`sub` and email) is its actor, ChatGPT is the application, with the client's ID, and your MCP server is its destination. Each request is an event too, allowed when forwarded and denied otherwise, so a burst of refused tokens shows in the SIEM.

## Trying it on one host, without OpenAI

`tests/v1570_chatgpt.py` in the source tree runs all of it as root, with stand-ins: an OIDC provider over TLS on localhost, with its own keys, whose tokens are signed in Python; the v1.43 MCP server stand-in over TLS behind a test DNS server and CA; a reverse proxy that asks for a client certificate from a stand-in OpenAI CA; and the front and the Warden, both as the units run them and as one command. `tests/soak_shared/soak_j.sh` runs the same stand-ins for hours, a stand-in ChatGPT posting through the reverse proxy every interval, and `soak_check_j.py` judges the run (`tests/soak_shared/README.md`).

## Known limits

- **Only the servers routed through VAREK** are decided (the table above). VAREK can't see whether a server is also connected directly, or reachable some other way (section 5).
- **No rules by user** in v1.57. Each record names the user, and `user-header=` tells the server.
- **Responses are not decided** (D6). A tool that returns secrets returns them to ChatGPT.
- **No holds:** `step_up` is refused at once and its grant proposed; the user asks again once it's approved.
- **A request over 1 MiB is refused** *(to confirm against real sizes)*.
- **The dry run can't hold credentials**, so stage 1 needs a server that takes VAREK's calls without one.
- **The routes are read when the front starts.** Restart it after changing the policy's gateways.
- **Preview** until the live run passes in a ChatGPT workspace (D14).
