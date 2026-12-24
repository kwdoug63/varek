# Gemini Enterprise's calls to your MCP servers, decided by VAREK

VAREK v1.58. The design, with its decisions (D1 to D14), is [docs/security/v1.58-gemini-enterprise.md](../security/v1.58-gemini-enterprise.md).

**First: is your identity provider one VAREK can use?** VAREK checks a user's access token itself, so the token must be a **signed JWT** from a provider that publishes its keys (OpenID Connect discovery). Okta, Auth0, Microsoft Entra ID and Keycloak can issue such tokens. **Google's own sign-in can't be used**: its access tokens are opaque strings that nobody but Google can check. If Google is your only identity provider, stop here: you need another one for this, even if its users then sign in with Google. An Okta org's built-in authorization server and an Auth0 login with no `audience` don't give a JWT meant for you to check, either (section 2 says what to use).

Gemini Enterprise calls tools on **custom MCP servers**: an administrator enters a server's HTTPS URL, and Gemini calls its tools from Google's network, with the user's OAuth token. This guide puts VAREK at that URL. Gemini connects to VAREK, and VAREK forwards each call your policy allows to your real MCP server, with the credential only VAREK holds. A call the policy refuses never reaches the server. Each call gets a certificate and a record naming the user.

It covers both of Google's products: the **classic Gemini Enterprise app**, set up in the Google Cloud console, and the **new Gemini** on the Enterprise, Enterprise Plus and Pay-as-you-go plans, set up in the Gemini admin console.

The setup has three parts:

- **The Warden** (`warden POLICY --decide-hooks SOCKET`), with no agent, on a Linux host. It checks each user's token, decides each call exactly as a gateway call, and forwards the ones it allows through `warden-proxy`, adding the credential. It writes the stream.
- **The front** (`varek hooks serve --platform gemini`), on the same host. It is the MCP server Gemini talks to: one route per `mcp gateway` line. It holds no secret and no credential, and listens on loopback only.
- **The door** in front of them (section 5), one of:
  - **(a) A Google Cloud Run service** that only your own Gemini service agent may call, reaching VAREK's host privately through your VPC. Use it when VAREK runs on Google Cloud.
  - **(b) A reverse proxy** on port 443 with a public certificate, when VAREK runs on another cloud or on premises. The user's token is then the only check on who is calling.

Then come the things VAREK can't see or set: your identity provider, the network step that makes the MCP server reachable only from VAREK, Google's settings, and keeping every other way to the server off. They are steps here, and none of them can be skipped.

**From Google's pages.** This guide names Google's settings as these pages did on December 24, 2026: [the classic app's custom MCP server page](https://docs.cloud.google.com/gemini/enterprise/docs/connectors/custom-mcp-server/set-up-custom-mcp-server), [the new Gemini's](https://docs.cloud.google.com/gemini-enterprise/client/enterprise/admin/custom-mcp-server), and Google Cloud Run's pages on [service-to-service authentication](https://docs.cloud.google.com/run/docs/authenticating/service-to-service) and [Direct VPC egress](https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc). Points they don't settle are marked *(to confirm)*; the live run (D13) settles them. If a name in the settings differs, the setting's meaning is what matters here.

## What is decided, and what isn't (D14)

| What | Through VAREK | What VAREK does |
|---|---|---|
| A call to a custom MCP server connected with VAREK's route URL, from the classic app or the new Gemini | yes | Decides it as `mcp:SERVER#METHOD/NAME` on the server's own URL, with its arguments (D5). Allowed: forwarded with the credential. Refused: never forwarded. |
| `initialize`, `tools/list`, `ping`, notifications and every other method | yes | Decided like a call. A method no rule allows is refused (403, -32000). |
| A request with no token, or a token the Warden doesn't accept | yes | 401. Nothing is decided or forwarded. |
| A body over 1 MiB | yes | Refused unread (413) |
| The same server, also connected directly (not through VAREK) | **no** | Nothing. Don't connect it directly, and make it unreachable except from VAREK (section 6). |
| Google's own connectors (Gmail, Drive, BigQuery and others) | **no** | Nothing |
| Third-party connectors | **no** | Nothing |
| Data store retrieval (search over indexed content) | **no** | Nothing |
| Web search, browser actions, code run in a task | **no** | Nothing |
| A2A agents | **no** | Nothing |
| What the tool returns | passed back | Not decided (D6). Its status, length and SHA-256 are recorded. |

Turn off what you can't decide here, for the groups this covers.

## 1. What you need

- A Linux host for VAREK, with `make install` done (`PREFIX=/opt/varek`).
- For door (a): a Google Cloud project, with VAREK's host on a VPC in it, and someone who can deploy to Google Cloud Run and change IAM.
- For door (b): a DNS name on public **IPv4**, with port 443 reachable from Google, and a certificate from a public CA. Google asks for the **complete chain** (use `fullchain.pem`), with an RSA key or an ECDSA P-256 one.
- An **identity provider** that issues JWT access tokens (above), with a client registered for Gemini (section 2).
- Your MCP servers, each reached by VAREK at one HTTPS URL (a gateway), and the credential each takes. Gemini speaks Streamable HTTP only, not the older SSE transport.
- An administrator of the classic app or of the new Gemini.

## 2. The identity provider

Register **Gemini as an OAuth client** (a confidential web application, with a client secret):

- **Redirect URI:** `https://vertexaisearch.cloud.google.com/oauth-redirect`, for both products.
- **Grants:** the authorization code, with PKCE if the provider has it, and refresh tokens. The new Gemini won't verify a connection whose provider returns no refresh token.

Register it **for Gemini only**. VAREK takes tokens from the clients the policy names and no others. That is what ties a token to your Gemini, so a client shared with another application weakens it.

VAREK checks each token in C (D3):

- it is signed by a key of the issuer's `jwks_uri` (from `ISSUER/.well-known/openid-configuration`), found by its `kid`;
- `iss` is the policy's `issuer=`, byte for byte (Auth0's ends in `/`);
- its audience: with no `audience=` in the policy, `aud` or `resource` holds **the route's own URL**, so a token for one route can't be used on another. With `audience=VALUE`, `aud` holds that value, and a token is good on every route of the policy;
- its client, named in `azp`, `client_id`, `cid` or `appid`, is one of the policy's `clients=`. A token in which two of these differ is refused;
- `exp`, `nbf` and `iat` within 300 s of skew, and a `sub`.

What each provider needs, as its documentation describes it *(each to confirm in the live run)*:

| Provider | `issuer=` | `audience=` | Client claim | What to set |
|---|---|---|---|---|
| **Okta** | `https://ORG.okta.com/oauth2/SERVER` | the server's **Audience**, such as `api://varek` | `cid` | A **custom authorization server** (not the org server, whose tokens aren't for you to check). Allow the refresh token grant on the client. Scope `offline_access`. |
| **Auth0** | `https://TENANT.auth0.com/`, with its `/` | the API's **Identifier**, or leave it out and make one API per route with the route as its Identifier | `azp` | "Allow Offline Access" on the API. `&audience=IDENTIFIER` in Google's "Authorization URL Parameters": without it Auth0's token is opaque. |
| **Microsoft Entra ID** | `https://login.microsoftonline.com/TENANT/v2.0` | the API registration's **client ID** (a UUID): a v2.0 token's `aud` is always that | `azp` | Two registrations: an API with one scope and `accessTokenAcceptedVersion` 2 in its manifest, and Gemini's client. Scopes `api://API_ID/SCOPE offline_access`. |
| **Keycloak** | `https://HOST/realms/REALM` | what an **Audience** mapper adds to `aud`, or the route itself | `azp` | The mapper in a client scope that Gemini's client has by default. |

**The host must reach the issuer**: at the start, `warden-secrets` fetches the discovery document and keys over HTTPS. A token signed with a key it doesn't know fetches them again, at most once a minute. If the keys can't be fetched, the Warden still starts, and refuses every token (401).

**Google must reach it too**: Gemini exchanges the code and refreshes tokens from Google's network, so the token URL must be on the public internet.

## 3. VAREK's public URL

The policy names it, so settle it first:

- **Door (a):** `https://varek-gemini-door-PROJECT_NUMBER.REGION.run.app`. Google Cloud Run gives every service this URL, so it is known before the service exists. `gcloud projects describe PROJECT_ID --format='value(projectNumber)'` prints the number. **Don't put a custom domain or a load balancer in front of it**: Gemini sends its Google ID token only to a default `.run.app` URL.
- **Door (b):** your own name, such as `https://varek.example.com`.

A **route** is that URL, `/`, the server's host, `:PORT` unless it is 443, then its path. `https://jira-mcp.internal/mcp` behind `https://varek.example.com` is **`https://varek.example.com/jira-mcp.internal/mcp`**. Each route is one connection in Gemini.

With door (a), Google Cloud Run reserves some paths ending in `z` and decodes some percent-encoded characters before the door sees them. A server whose path has either needs door (b), or another path.

## 4. The policy, the Warden and the front

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin varek-gemini
```

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin varek-secrets
```

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin varek-proxy
```

`varek-gemini` runs the front. `varek-secrets` runs `warden-secrets`, which checks each token and holds the credentials. `varek-proxy` runs `warden-proxy`, which reads and decides each call and speaks TLS to your servers. If you already run VAREK with credentials or a proxy, the last two are there.

A Gemini policy has one `hook gemini` line, a `mcp gateway` line per server, the credentials, and `mcp` rules only. **For the first stage (section 8) it has no credentials and no rules**, because a dry run is refused with a policy that names credentials:

```
require warden 1.58
hook gemini issuer=https://example.okta.com/oauth2/aus1 base=https://varek-gemini-door-123456789012.us-central1.run.app audience=api://varek clients=0oa1gemini
mcp gateway https://jira-mcp.internal/mcp
```

- `issuer=` is your provider's issuer, exactly as its tokens' `iss`.
- `base=` is VAREK's public URL (section 3), with no `/` at the end.
- `audience=VALUE` (optional): section 2. `lint` notes one that several gateways share, because a token is then good on each of them.
- `clients=ID,...` (required): the client you registered for Gemini. Two, if you registered one per product.
- `user-header=X-NAME` (optional, last): VAREK sends the server the verified user's `sub` in this header. The server can then log or act on the user without ever seeing the user's token. Gemini can't set it: the front doesn't pass that header on.

Install it as `/etc/varek/gemini.policy`, owned by root, mode 644, and check it:

```bash
/opt/varek/tools/vdp_check /etc/varek/gemini.policy lint
```

```bash
/opt/varek/tools/vdp_check /etc/varek/gemini.policy gemini-routes
```

The second prints each route and its server, a line each.

Once enforcing (stage 2), the policy names each server's credential and its rules. A rule names the server by its own URL, so one policy's rules read the same for a local agent, ChatGPT and Gemini (D5):

```
credential jira from file:/etc/varek/creds/jira audience=https://jira-mcp.internal/mcp opaque
allow mcp https://jira-mcp.internal/mcp initialize credential=jira
allow mcp https://jira-mcp.internal/mcp notifications/initialized credential=jira
allow mcp https://jira-mcp.internal/mcp tools/list credential=jira
allow mcp https://jira-mcp.internal/mcp tools/call search_issues credential=jira
allow mcp https://jira-mcp.internal/mcp tools/call create_issue arg /project in ["ENG","OPS"] credential=jira
step_up mcp https://jira-mcp.internal/mcp tools/call delete_issue credential=jira approvers=eng-leads
```

A refused `tools/call` comes back to Gemini as the tool's error, "VAREK refused TOOL: WHY (varek:RUN:SEQ)", so the model can tell the user why (D7; *how Gemini shows it: to confirm*). A `step_up` call is refused at once and its grant proposed. Once the grant is approved, the user asks again and the call is allowed. A `defer` is refused at once. Gemini's own confirmation cards still appear, and VAREK leaves the tools' `readOnlyHint` and `destructiveHint` alone.

`make install` puts two systemd units in `/opt/varek/tools/systemd/`:

- `varek-gemini-warden.service` runs the Warden as root, **in the dry run** (`--dry-run`), on `/run/varek-gemini/warden.sock`. Its stream goes to `/var/lib/varek/gemini/hooks.PID.jsonl`, with a new segment each UTC day. It answers only the front's user. Your servers' certificates are checked against the system's CA bundle; give `--trust-bundle FILE` for an internal CA. To sign the stream, add `--sign-key`.
- `varek-gemini-front.service` runs `varek hooks serve --platform gemini` as `varek-gemini`, on `127.0.0.1:8553`. It reads the routes from the Warden's policy. It logs one JSON line per request to `/var/log/varek-gemini/front.jsonl`, with no body and no token.

```bash
cp /opt/varek/tools/systemd/varek-gemini-warden.service /opt/varek/tools/systemd/varek-gemini-front.service /etc/systemd/system/
```

```bash
systemctl daemon-reload && systemctl enable --now varek-gemini-warden varek-gemini-front
```

After changing the policy, restart both, the Warden first: the front reads the routes only when it starts.

**Time (D8).** The Warden has `--deadline-ms` to check a token and hand on a connection, 1,000 by default (100 to 3,000): past it, the front answers 503 and nothing is forwarded. The server then has `--upstream-timeout` to answer, 60 s by default (1 to 3,600): past it with no answer, the front answers 504. How long Gemini itself waits isn't stated *(to confirm)*. If the Warden isn't running, every request gets 503: **VAREK down means the tools are down.**

**What the front serves**, for each route: `POST` is the MCP endpoint, its JSON or SSE answers relayed as the server sends them, with only `Content-Type`, `Accept`, `Mcp-Session-Id` and `MCP-Protocol-Version` written on. A request with no token, or one the Warden refuses, gets 401 with the reason in the Warden's record, never told to the caller. The front also serves the route's protected-resource metadata (RFC 9728) and names it in the 401, because MCP asks for it. Google's pages don't say that Gemini reads it (D9). Any other path is 404, any other method on a route 405, a body over 1 MiB 413.

## 5. The door

### (a) Google Cloud Run

The door is nginx with one configuration, in `/opt/varek/tools/gemini-door/`. Google Cloud Run checks the caller's Google ID token before a request reaches it. It then passes the request on, the user's token still in `Authorization`, over TLS to VAREK's host, whose certificate it checks. It holds no secret and decides nothing.

**On VAREK's host**, make a certificate for this one connection, and give nginx a listener on the host's private address (10.0.0.5 here):

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 -subj /CN=varek-host.internal -addext subjectAltName=DNS:varek-host.internal -keyout /etc/varek/varek-host.key -out /etc/varek/varek-host.pem
```

```nginx
server {
    listen 10.0.0.5:8443 ssl;
    server_name varek-host.internal;
    ssl_certificate     /etc/varek/varek-host.pem;
    ssl_certificate_key /etc/varek/varek-host.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    # a user's token may be 16 KiB, and nginx's own limit is 8 KiB a header
    large_client_header_buffers 4 32k;
    # the front refuses a body over 1 MiB itself (413), as a JSON-RPC error
    client_max_body_size 2m;

    location / {
        proxy_pass http://127.0.0.1:8553;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;              # SSE answers stream through
        proxy_read_timeout 70s;           # over --upstream-timeout
    }
}
```

The certificate lasts 825 days. When it is renewed, deploy the door again with the new one.

**In Google Cloud Shell**, in the project of VAREK's VPC. Its owners and editors may call its Google Cloud Run services too, so keep them few. Set these to your own values:

```bash
PROJECT_ID=my-project REGION=us-central1 NETWORK=my-vpc HOST_IP=10.0.0.5 GEMINI_PROJECT_NUMBER=123456789012
```

`GEMINI_PROJECT_NUMBER` is the number of the project that hosts your **Gemini Enterprise app**, which may be another one.

```bash
gcloud config set project "$PROJECT_ID" && gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com
```

A subnet for the door alone, so that a firewall rule can name it (Google Cloud Run needs a /26 or larger):

```bash
gcloud compute networks subnets create varek-gemini-door --network="$NETWORK" --region="$REGION" --range=10.10.0.0/26
```

Port 8443 of VAREK's host is open to that subnet and to nobody else. These two rules name the host by a network tag, `varek-gemini`, which you add to it (`gcloud compute instances add-tags HOST --tags=varek-gemini --zone=ZONE`):

```bash
gcloud compute firewall-rules create varek-gemini-door --network="$NETWORK" --direction=INGRESS --priority=900 --action=ALLOW --rules=tcp:8443 --source-ranges=10.10.0.0/26 --target-tags=varek-gemini
```

```bash
gcloud compute firewall-rules create varek-gemini-others --network="$NETWORK" --direction=INGRESS --priority=1000 --action=DENY --rules=tcp:8443 --source-ranges=0.0.0.0/0 --target-tags=varek-gemini
```

A service account for the door with no role at all, instead of the project's default one:

```bash
gcloud iam service-accounts create varek-gemini-door
```

The build runs as the project's default compute service account, which needs one role for it:

```bash
gcloud projects add-iam-policy-binding "$PROJECT_ID" --member="serviceAccount:$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')-compute@developer.gserviceaccount.com" --role=roles/run.builder
```

Copy the directory `gemini-door` from VAREK's host (or from the source tree, `varek/v1_4/tools/gemini-door`), and put `varek-host.pem` in it. **Only the certificate, never `varek-host.key`:** the whole directory is uploaded. Then deploy:

```bash
gcloud run deploy varek-gemini-door --source=gemini-door --region="$REGION" --no-allow-unauthenticated --service-account="varek-gemini-door@$PROJECT_ID.iam.gserviceaccount.com" --set-env-vars="VAREK_ADDR=$HOST_IP:8443" --network="$NETWORK" --subnet=varek-gemini-door --vpc-egress=private-ranges-only --timeout=120
```

`--no-allow-unauthenticated` is what makes it a door. Let the Gemini service agent in, and nobody else:

```bash
gcloud run services add-iam-policy-binding varek-gemini-door --region="$REGION" --member="serviceAccount:service-$GEMINI_PROJECT_NUMBER@gcp-sa-discoveryengine.iam.gserviceaccount.com" --role=roles/run.invoker
```

That is the classic app's service agent, as Google's page gives it. The new Gemini's page says "the service agent" without its address *(to confirm)*.

```bash
gcloud run services get-iam-policy varek-gemini-door --region="$REGION"
```

This must list that one member, and no `allUsers` or `allAuthenticatedUsers`. Leave the service's ingress at its default (all): Gemini calls it from Google's network. (The classic app can also reach a service whose ingress is internal, through Google's Agent Gateway.)

If the deploy fails in the build with a permission error, wait two minutes for the role above to take effect and try again ([Google's page on deploying from source](https://docs.cloud.google.com/run/docs/deploying-source-code)). If it fails because the container didn't start, `VAREK_ADDR` is missing. A 502 from the service means that the door can't reach VAREK's host, or that the host has another certificate than the door was built with.

### (b) A reverse proxy with a public certificate

On AWS, Azure, another cloud or on premises:

```nginx
server {
    listen 443 ssl;
    server_name varek.example.com;
    ssl_certificate     /etc/letsencrypt/live/varek.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/varek.example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    # a user's token may be 16 KiB, and nginx's own limit is 8 KiB a header
    large_client_header_buffers 4 32k;
    # the front refuses a body over 1 MiB itself (413), as a JSON-RPC error
    client_max_body_size 2m;

    location / {
        proxy_pass http://127.0.0.1:8553;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;              # SSE answers stream through
        proxy_read_timeout 70s;           # over --upstream-timeout
    }
}
```

Google presents no client certificate, and its pages list no addresses for these calls. **Anyone on the internet can reach this URL, and the user's token is the only check.** A caller with no token from your provider, for your client and audience, gets 401 and nothing is decided or forwarded. Two things make it stronger:

- **Fixed addresses, for the classic app.** With "Route egress through Agent Gateway" selected, the app's calls can leave from reserved static addresses of your own VPC. Then allow only those at the firewall.
- **Door (a) in front of a VAREK elsewhere.** The door needs only a private path to VAREK's host. A VPN or an interconnect from your VPC to another cloud or your premises gives it one.

Don't log the `Authorization` header in either door: it is a user's bearer token.

### Check it

On VAREK's host, for each route:

```bash
python3 -I /opt/varek/tools/varek_hooks.py check --platform gemini https://varek-gemini-door-123456789012.us-central1.run.app/jira-mcp.internal/mcp --policy /etc/varek/gemini.policy --front http://127.0.0.1:8553
```

(`varek hooks check --platform gemini` is the same command. It also runs from any other machine, without `--front`, and with `--issuer` and any `--audience` in place of `--policy`.) It checks:

- the URL is https on port 443, and a route of the policy;
- **door (a): Google Cloud Run refuses a call with no Google ID token, and one with an ID token Google didn't sign, before either reaches VAREK** (D4);
- through the front: the route's metadata, 401 with no token, and 401 with a token no one signed;
- the identity provider's discovery document names the policy's issuer.

Then it **prints the values to enter in Google's console** (section 7).

To check the whole path through door (a), give it a Google ID token of an account that may call the service. In Google Cloud Shell, as an owner of the door's project, `gcloud auth print-identity-token` prints one, good for an hour. Save it in a file (mode 600) and add `--id-token FILE`. With `--token FILE` (mode 600, a user's access token), `initialize` must be answered by your server. That needs a rule allowing `initialize`, or the dry run.

It exits 0 only if all pass. It can't see Google's settings or your network, and says so: those are sections 6 and 7.

## 6. The network step

**The one way past every rule is to reach the server some other way.** So:

1. **The MCP server is reachable from VAREK's host only.** A firewall on the server, a security group, or a network policy: allow its port from VAREK's address, refuse everyone else. Check it from another host: a connection must fail.
2. **Only VAREK holds the server's credential.** Make a credential for VAREK alone, keep it in the file the policy's `credential` line names (mode 600, owned by root), and revoke any other token the server accepts for the same actions. The user's token never reaches the server; the server sees VAREK's credential, and the user in `user-header=` if you set it.
3. **The server is not also connected in Gemini directly** (section 7), and not imported from Google's Agent Registry.

VAREK can't check any of these from outside. `varek hooks check` reminds you of them.

## 7. The connection in Google's settings

`varek hooks check` prints each value. The fields have the same names in both products, but for the first:

| Field | Value |
|---|---|
| MCP Server URL (classic), Server URL (new) | the route |
| Authorization URL | the provider's, with no `?` in it |
| Authorization URL Parameters | `&audience=VALUE`, for a provider that reads it (Auth0); empty for the others |
| Token URL | the provider's |
| Client ID, Client Secret | the client you registered for Gemini. VAREK never needs the secret. |
| Scopes | `offline_access`, and what the provider needs for this audience |
| Enable PKCE Support | on, if the provider supports it |
| Use HTTP Basic Authentication | on, unless the provider takes the client secret only in the request body |

**The classic app**, in the Google Cloud console:

1. An organization policy blocks custom MCP data stores until an administrator overrides it. It must also allow the domains of the server URL, the authorization URL and the token URL. `varek hooks check` lists them.
2. **Gemini Enterprise > Apps >** your app **> Connected Data Stores > New data store > Custom MCP Server > Add MCP server.** Choose OAuth 2.0, enter the values, and click **Verify Auth**.
3. When it is Active: **Actions > Reload custom actions**, select the tools, and **Enable actions**. All are off until then, and 100 at most can be on.

**The new Gemini** (a Google preview), in the Gemini admin console:

1. **Library > Connectors > Add MCP Server.** Choose OAuth 2.0, enter the values, click **Verify** and sign in. Create stays off until it says Verified, which needs a refresh token.
2. **Manage access** on the connector: who may use which tools.

VAREK passes `tools/list` through unchanged: a tool the policy refuses still shows, and is refused when called. Leave such tools off in Google's settings too.

Then: **don't connect any of these servers directly**, and turn off the connectors you haven't decided to allow for the same people.

## 8. The three stages

### Stage 1: VAREK's dry run, a week, with no rules

The Warden runs with `--dry-run` (as the unit ships), under the policy of section 4 with no rules and **no credentials**. Every call with a good token is forwarded, and each one the policy would refuse is recorded as refused, with `"enforced":false`. A bad token still gets 401. So in this stage the server must take VAREK's calls without a credential from VAREK: point it at a staging copy, or at a server whose network step (section 6) is done and that needs no credential of its own for the week. Give the connection to a small group.

After a week, draft rules from the stream. A run's segments, in order, are one stream:

```bash
cd /var/lib/varek/gemini && cat $(ls -v hooks.PID.jsonl*) > /root/week.jsonl
```

```bash
varek policy suggest /root/week.jsonl -o /root/gemini.draft.policy
```

The draft's header says "Gemini's custom MCP servers, dry run (not enforcing)". **Read every rule.** The draft writes down what Gemini's users did, not whether they should have. Narrow the rules with argument matchers, turn the risky ones into `step_up`, and add `credential=` to each rule and the `credential` lines. Then check it:

```bash
/opt/varek/tools/vdp_check /root/gemini.draft.policy lint
```

### Stage 2: enforcing on one server, for one group

Install the reviewed policy as `/etc/varek/gemini.policy`, with the server's credential, remove `--dry-run` from `varek-gemini-warden.service`, and restart both units. Keep the connection to one group.

A refused call now never reaches the server. Read the refusals:

```bash
varek refusals /var/lib/varek/gemini/hooks.PID.jsonl
```

Each names the method and tool, the server, why (the policy line, or no rule), what Gemini got (the tool's error, or a 403), the reference `varek:RUN:SEQ`, the `gemini_request` and the user's `sub`. Add rules for what should have been allowed, and repeat until the refusals are the ones you mean.

### Stage 3: the other servers and groups

Add each server's `mcp gateway` line, credential and rules, restart, and connect it (section 7), first for the group, then for the rest. Do the network step (section 6) for each.

## 9. Running it

- **The front's log** has one line per request:
  - `answered`, with the route, the status, `by` (`warden` when the server's answer was relayed, `front` for its own: the deadline, a Warden that isn't running, 413, 502, 504), the `gemini_request` number, the bytes each way, the SHA-256 of the answer relayed, and the time;
  - `unauthorized`, a 401, by the front (two `Authorization` headers, or one that isn't `Bearer`) or by the Warden, with the `gemini_request` whose record says which check failed;
  - `metadata`, a metadata document served;
  - `refused`, with the status (400, 404, 405) and why.
- **The Warden's stream** has one `gemini_request` record per request: its answer and rule, the route and server, the token's issuer, `sub`, `email`, client, `exp` and the SHA-256s of its `jti` and of the token, never the token. The call's `net.mcp` record carries the decision, the `gemini_request` number and the `sub`. Its `proxy_close` carries the server's status and the answer's SHA-256.
- **A 401 on every call** is most often the audience or the client. The Warden's record says which check failed.
- **Keys.** Your provider rolls its signing keys. A token signed with a new key fetches them again, at most once a minute. Nothing needs restarting.
- **The audit.** Give the audit the policy, the key the stream is signed with (if you added `--sign-key`), and the stream's segments in order (`hooks.PID.jsonl`, then `.jsonl.2`, `.jsonl.3`, a segment each UTC day):

  ```bash
  python3 /opt/varek/tools/varek_audit.py --policy /etc/varek/gemini.policy --checker /opt/varek/tools/vdp_cert_check \
      --pubkey /etc/varek/stream.key.pub /var/lib/varek/gemini/hooks.PID.jsonl /var/lib/varek/gemini/hooks.PID.jsonl.2
  ```

  It checks each call as any gateway call: its certificate, each grant's use, each refusal asked of the policy again, the arguments and narrowing read again. It also checks:
  - `run_start` against the policy's `hook gemini` line, its audience and clients included, and its gateways and their routes;
  - each request's answer against its rule and route, with none missing;
  - that a refused token has no user and no connection, and a forwarded one the policy's issuer, a client of `clients=` and a token not expired;
  - that each connection is a forwarded request's, dialed only to its route's server, with at most one call, by that request's user;
  - that nothing of a call's `_meta` is recorded.

  It ends `varek_audit: PASS`, or, for a dry run, `VERIFIED: DRY RUN, NOT ENFORCED` (exit 3). "N connection(s) ended before a request was read" is not a fault: the front was given a connection and sent no whole request on it, for example because it was restarted. Nothing was decided or forwarded.
- **To a SIEM.** `varek_ocsf.py --follow /var/lib/varek/gemini/hooks.PID.jsonl --policy ... --checker ... -o events.jsonl` follows the stream across its segments. Each call becomes an OCSF API Activity event: your provider's user (`sub` and email) is its actor, Gemini is the application, with the client's ID, and your MCP server is its destination. Each request is an event too, allowed when forwarded and denied otherwise, so a burst of refused tokens shows in the SIEM.

## Trying it on one host, without Google

`tests/v1570_chatgpt.py ... gemini` in the source tree (`make test-v1580`) runs all of it as root, with stand-ins: an identity provider over TLS, an MCP server over TLS, a stand-in Google Cloud Run that asks for an ID token, and the front and the Warden, as the units run them and as one command. Behind the stand-in it runs real nginx, with the door's own configuration and both of this guide's. `tests/soak_shared/soak_k.sh` runs the stand-ins for hours, a stand-in Gemini posting through the stand-in Google Cloud Run every interval, and `soak_check_k.py` judges the run (`tests/soak_shared/README.md`).

A trial can also run without systemd: `varek hooks serve --platform gemini --policy FILE --streams DIR --warden-socket PATH` starts the Warden itself and stops it with the front.

## Known limits

- **Only the servers routed through VAREK** are decided (the table above).
- **No identity provider with opaque access tokens**, Google's own sign-in included.
- **With door (b), the user's token is the only check** on who is calling.
- **One `audience=` covers every route of the policy.** Leave it out, or give each server its own policy, front and Warden, to keep a token to one server.
- **No rules by user** in v1.58. Each record names the user, and `user-header=` tells the server.
- **Responses are not decided** (D6). A tool that returns secrets returns them to Gemini.
- **No holds:** `step_up` is refused at once and its grant proposed; the user asks again once it's approved.
- **The dry run can't hold credentials**, so stage 1 needs a server that takes VAREK's calls without one.
- **The routes are read when the front starts.** Restart it after changing the policy's gateways.
- **Preview** until the live run passes with a real Gemini (D13).
