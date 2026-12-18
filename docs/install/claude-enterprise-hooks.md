# Claude Enterprise's inference hooks, decided by VAREK

VAREK v1.55. The design, with its decisions (D1 to D13), is [docs/security/v1.55-claude-enterprise.md](../security/v1.55-claude-enterprise.md).

Claude Enterprise can send each tool call Claude is about to make to an outside service, and wait for allow or deny. This guide makes VAREK that service. Each call is decided by your policy's `mcp` rules, with a certificate and a signed record, before it runs at Anthropic.

The setup has three parts on one Linux host:

- **The Warden** (`warden POLICY --decide-hooks SOCKET`), with no agent. It decides each call and writes the stream.
- **The front** (`varek hooks serve`). It checks each request's signature and time, and asks the Warden. It listens on loopback only.
- **A reverse proxy** on port 443, with a certificate from a public CA. It hands `/hook` to the front.

Then come four settings in Claude Enterprise that VAREK can't see or set (D8). They are steps here, and none of them can be skipped.

**Screenshots.** D8 asks for a screenshot of each setting. They come from the live run in an Enterprise organization (D13). Until then, this guide names each setting as Anthropic's pages "Configure Inference hooks" and "Develop an Inference hooks integration" did on December 17, 2026. If a name in the console differs, the setting's meaning is what matters here.

## What is decided, and what isn't (D12)

| What | Sent to the hook | What VAREK does |
|---|---|---|
| A connector or MCP server Anthropic connects to itself (`third_party`, `verified_origin: true`) | yes | Decides the call on the server's origin, `https://mcp.crm.example.com:443/`, by its tool name and arguments |
| A connector Anthropic doesn't connect to itself (`verified_origin` false or absent) | yes | Decides it on `https://HOST.unverified.hooks.invalid:443/`. A rule for the real origin doesn't match it. |
| Anthropic's own tools: web search, web fetch, code execution and its sub-calls (`platform`) | yes, each sub-call in its own frame | Decides each on `https://platform.hooks.invalid:443/` |
| Tools of an Anthropic application (`application`) | yes | Decides each on `https://application.hooks.invalid:443/` |
| Tools that run on the member's machine, such as Claude Code's `Bash` and `Read` (`client`) | yes | Decides whether Claude may call it, on `https://client.hooks.invalid:443/`. It doesn't see what the process then does on the machine; for that, run `varek run -- claude` there too. |
| A call whose `tool_info` VAREK can't map (no or unknown type, an origin with a path) | yes | Refuses it (UNKNOWN, `hook_unmapped`) |
| Prompts | yes, with "Check prompts and tool calls" | Allows them unread, and counts them (`hook_prompts`) |
| Connection tests (`config-test`) | yes | Allows them, and counts them |
| Files | only with "Check files" on | Refuses every one (D5): keep "Check files" off |
| Another organization's frames | if sent here | Refuses each, before any rule (D4) |
| Traffic made with an API key | **no** | Nothing: neither Anthropic's hook nor VAREK sees it |
| Claude in Slack | **no** | Nothing |
| Members outside the selected roles | **no** | Nothing: choose "All members" |
| The share of traffic "Requests inspected (%)" leaves out | **no** | Nothing: choose 100% |
| What the overview's Availability section says is not sent | **no** | Nothing |

One verdict covers a whole frame. If one call in it is refused, every call in it is stopped, those VAREK would allow included.

## 1. What you need

- A Linux host for VAREK, with `make install` done (`PREFIX=/opt/varek`).
- A DNS name for it, such as `hooks.example.com`, that resolves on public IPv4. Port 443 must be reachable from Anthropic. Redirects are not followed, and tunnels are refused.
- A certificate for that name from a public CA. The reverse proxy below can get one from Let's Encrypt.
- The Owner or Primary Owner of the Claude Enterprise organization, for the settings.
- The organization's ID, a UUID. It is the `tenant_id` of every frame. If you don't know it, see "The organization's ID" in section 7.

## 2. The users and the secret

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin varek-hooks
```

```bash
install -d -m 0700 -o varek-hooks -g varek-hooks /etc/varek/hooks
```

The signing secret starts with `whsec_`. Claude Enterprise shows it when the Owner saves the hook (section 5). Write it to `/etc/varek/hooks/current.secret`, owned by `varek-hooks`, mode 600. Never put it on a command line or in the environment.

```bash
install -m 0600 -o varek-hooks -g varek-hooks /dev/null /etc/varek/hooks/current.secret
```

Then paste the secret into that file with an editor. The front refuses a secret file that others can read, that another user owns, that is a link, that isn't a `whsec_` secret, or whose key is under 16 bytes. Each refusal names the fix.

## 3. The policy

A hook policy names its organization in one line, and holds `mcp` rules only. For the first stage (section 6) it has no rules:

```
require warden 1.55
hook claude tenant=0b6c2f1e-4a1d-4c5e-9f00-1234567890ab
```

The UUID is in lowercase with its dashes. Install it as `/etc/varek/hooks.policy`, owned by root, mode 644, and check it:

```bash
/opt/varek/tools/vdp_check /etc/varek/hooks.policy lint
```

Rules come later, from what the dry run saw. They look like any `mcp` rule:

```
allow mcp https://mcp.crm.example.com:443/ tools/call crm_search arg /query prefix "acct-"
allow mcp https://platform.hooks.invalid:443/ tools/call web_search
step_up mcp https://mcp.crm.example.com:443/ tools/call crm_update approvers=sales-ops
```

A `step_up` call is refused and its grant proposed, whatever its `mode=`: a hook can't wait for a person. Once the grant is approved, the member asks Claude again, and the call is allowed (D6).

## 4. The Warden, the front and the reverse proxy

### The Warden and the front

`make install` puts two systemd units in `/opt/varek/tools/systemd/`:

- `varek-hooks-warden.service` runs the Warden as root, in the dry run (`--dry-run`), on `/run/varek-hooks/warden.sock`. Its stream goes to `/var/lib/varek/hooks/hooks.PID.jsonl`, with a new segment (`.jsonl.2`, `.jsonl.3`, ...) each UTC day. It answers only the front's user (`--hooks-front-uid`). The socket's directory must belong to root (or the Warden's user) and be writable by no one else, as `/run/varek-hooks` is; elsewhere, such as `/tmp`, the Warden refuses to start. It runs as root so that it can start its frame parser, `warden-hooks`, as user 65534 under seccomp. To sign the stream, add `--sign-key`.
- `varek-hooks-front.service` runs `varek hooks serve` as `varek-hooks`, on `127.0.0.1:8550`, path `/hook`. It logs one JSON line per request to `/var/log/varek-hooks/front.jsonl`, with no body, signature or secret.

```bash
cp /opt/varek/tools/systemd/varek-hooks-warden.service /opt/varek/tools/systemd/varek-hooks-front.service /etc/systemd/system/
```

```bash
systemctl daemon-reload && systemctl enable --now varek-hooks-warden varek-hooks-front
```

These units are checked with `systemd-analyze verify`. The test suite doesn't run them under systemd: it runs the same commands directly.

**The deadline.** The front answers `deny` itself ("VAREK could not decide in time") when the Warden hasn't answered by `--deadline-ms`. A slow decision is then a refusal, not a failure, and it doesn't trip Anthropic's circuit breaker. **Keep `--deadline-ms` 1,000 under the timeout the Owner sets.** For Anthropic's default of 5,000 ms, that is 4,000, the front's default. The second is for the reverse proxy and the network: the front's clock starts when it reads the request, after the proxy has read it.

**One host, no systemd.** `varek hooks serve --policy FILE --streams DIR` starts the Warden itself and stops it with the front. That is how the test suite and a trial run it. A Warden option the front doesn't name goes through `--warden-arg`, in its `=` form so its leading dashes aren't read as the front's own: `--warden-arg=--sign-key --warden-arg=/etc/varek/stream.key`.

### nginx

```nginx
server {
    listen 443 ssl;
    server_name hooks.example.com;
    ssl_certificate     /etc/letsencrypt/live/hooks.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/hooks.example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    # A frame up to 64 MiB is decided. Over it, the front answers deny itself,
    # which a 413 from nginx would not be (Anthropic counts any status but 200 as a failure).
    client_max_body_size 65m;

    location = /hook {
        proxy_pass http://127.0.0.1:8550;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_connect_timeout 1s;
        proxy_read_timeout 10s;
    }
    location / {
        return 404;
    }
}
```

### Caddy

Caddy gets and renews the certificate itself.

```caddy
hooks.example.com {
    request_body {
        max_size 65MB
    }
    handle /hook {
        reverse_proxy 127.0.0.1:8550
    }
    respond 404
}
```

The front accepts a body sent with `Content-Length` or chunked. It refuses a request with both, or with two of either (400), so a request can't be read one way by the proxy and another by the front.

### Check it from outside

Run it on the VAREK host, as the front's user, so it can read the secret. Run it again from a host outside your network, with a copy of the secret: that shows Anthropic can reach the URL too.

```bash
sudo -u varek-hooks python3 -I /opt/varek/tools/varek_hooks.py check https://hooks.example.com/hook --secret /etc/varek/hooks/current.secret --tenant 0b6c2f1e-4a1d-4c5e-9f00-1234567890ab
```

(`varek hooks check` is the same command.) It posts a signed connection test, as Anthropic does, and checks six things:

- the URL is https on port 443;
- the answer is 200 `allow`;
- the certificate has more than 14 days left;
- the round trip leaves at least 1,000 ms of the timeout (`--timeout-ms`, default 5,000);
- a request with a wrong signature gets 401;
- an unsigned request gets 401.

It exits 0 only if all six pass. It can't see the organization's settings, and says so: those are section 5.

## 5. The settings in Claude Enterprise (D8)

The Owner opens **Settings > Data and privacy > Inference hooks**. Each step below is required. Anthropic's defaults are Allow on failure and 100% of requests, and VAREK can't see or change any of these settings.

1. **Endpoint URL:** `https://hooks.example.com/hook`.
2. **Timeout:** 5,000 ms, or what you choose. Then set `--deadline-ms` to 1,000 under it.
3. **On failure: "Block the request".** The default on first save is Allow. With Allow, when VAREK is down or unreachable, calls run uninspected. With Block, they are stopped.
4. **"Check prompts and tool calls": on**, and **"Validate tool calls": on.** Validate tool calls works only while Check prompts and tool calls is on.
5. **"Requests inspected (%)": 100.** Under 100, the rest is sent nowhere, even under Block.
6. **Members: "All members".** "Only selected roles" leaves everyone else uninspected.
7. **"Check files": off.** VAREK refuses every file (D5), so with it on, every file a member sends is stopped.
8. **"Enforce verdicts":** off for stages 1 and 2, and on for stage 3 (section 6).
9. **Save.** Anthropic sends a connection test. VAREK allows it, and the save succeeds. Copy the `whsec_` secret shown into `/etc/varek/hooks/current.secret` (section 2). If the secret wasn't there yet, the connection test got 401: write it, then save again.

Check the settings again after any change in the organization: the circuit breaker, a new role or a new product can change what is sent. VAREK can't see that.

## 6. The three stages (D10)

### Stage 1: VAREK's dry run, a week, with no rules

The Warden runs with `--dry-run` (as the unit ships), under the policy of section 3 with no rules. Every frame is answered `allow`. Each call the policy would refuse is recorded as refused, with `"enforced":false`. This shows the tool names and input keys exactly as Claude Enterprise sends them, which Anthropic says "can vary by product and over time" (D2).

After a week, draft rules from the stream. A run's segments, in order, are one stream. PID is the Warden's, in the first file's name:

```bash
cd /var/lib/varek/hooks && cat $(ls -v hooks.PID.jsonl*) > /root/week.jsonl
```

```bash
varek policy suggest /root/week.jsonl -o /root/hooks.draft.policy
```

If the Warden restarted during the week, each run has its own `hooks.PID.jsonl*` files. Draft from each, and merge the rules by hand.

The draft's header says "Claude Enterprise hooks, dry run (not enforcing)". Each suggested rule carries how often it was seen and when. **Read every rule.** The draft writes down what members did, not whether they should have. Narrow the rules with argument matchers, and turn the risky ones into `step_up`. Then check the result:

```bash
/opt/varek/tools/vdp_check /root/hooks.draft.policy lint
```

### Stage 2: Anthropic's shadow mode, a week, with VAREK's real verdicts

Install the reviewed policy as `/etc/varek/hooks.policy`. Remove `--dry-run` from `varek-hooks-warden.service`, then restart it. In Claude Enterprise, keep **"Enforce verdicts" off**.

VAREK now answers its real verdicts, and Anthropic blocks nothing. The organization's activity feed shows what would have been denied, with each `reference_id` (`varek:RUN:SEQ`) naming the record of the call VAREK refused. VAREK can't tell whether a deny was enforced, so its records say `"enforced":"by_platform"`. Read the refusals:

```bash
varek refusals /var/lib/varek/hooks/hooks.PID.jsonl
```

Add rules for what should have been allowed, and run stage 2 again until the refusals are the ones you mean.

### Stage 3: enforcing

In Claude Enterprise, turn **"Enforce verdicts" on**. A refused call is stopped, and the member sees VAREK's reason: "VAREK refused TOOL: WHY", at most 500 characters. Nothing else changes on the VAREK host.

## 7. Running it

- **The secret's rotation.** When the Owner rotates the secret, Anthropic switches at once, but requests signed with the old secret can arrive for about a minute. So:
  1. Write the old secret to `/etc/varek/hooks/previous.secret` (owned by `varek-hooks`, mode 600), and the new one to `current.secret`.
  2. Run `systemctl reload varek-hooks-front` (SIGHUP).
  3. Two minutes later, remove `previous.secret` and reload again.

  The front's log says how many secrets it holds (`secrets_reloaded`, `keys`). A reload that would read a bad file is refused, and the front keeps the secrets it had (`secrets_reload_refused`).
- **The front's log** has one line per request:
  - `answered` says who answered (`warden`, or `front` for its own deny: the deadline, a Warden that isn't running, a body over 64 MiB);
  - `refused` gives the status (400, 401, 404, 405, 411), why, the `webhook-id` and the peer.

  A burst of 401s is either someone posting to the URL or a secret out of step.
- **Retries.** The Warden keeps each answer for 10 minutes under its `webhook-id`. A retry gets the same answer, and nothing is decided or recorded twice.
- **The organization's ID.** Each frame's `hook_frame` record carries the `tenant` it sent. Another organization's frames are refused before any rule, with `hook_tenant`, so a policy with a wrong UUID refuses Anthropic's connection test. Read the tenant there, and correct the policy.
- **The audit.** Give the audit the policy, the key the stream is signed with, and the stream's segments in order. The stream goes on in a new segment each UTC day: `hooks.PID.jsonl`, then `.jsonl.2`, `.jsonl.3` and so on.

  ```
  python3 /opt/varek/tools/varek_audit.py --policy /etc/varek/hooks.policy --checker /opt/varek/tools/vdp_cert_check \
      --pubkey /etc/varek/stream.key.pub /var/lib/varek/hooks/hooks.PID.jsonl /var/lib/varek/hooks/hooks.PID.jsonl.2
  ```

  It checks each call's certificate, each grant's use and each refusal, as for any run. It also reads each call's address again from its `tool_info`, checks each answer against its calls, and checks that no `webhook-id` was decided twice and no grant was spent by a denied request. It ends `varek_audit: PASS`, or, for a dry run, `VERIFIED: DRY RUN, NOT ENFORCED` (exit 3).
- **To a SIEM.** `varek_ocsf.py --follow /var/lib/varek/hooks/hooks.PID.jsonl --policy ... --checker ... -o events.jsonl` follows the stream across its segments. Each call becomes an OCSF API Activity event, with the person, session and application the platform named as its actor.

## Known limits

- VAREK can't see or enforce the organization's failure setting, mode, percentage or roles (section 5).
- What Claude Enterprise doesn't send isn't decided (the table above).
- One verdict per frame: a refusal stops every call in it.
- No holds: `step_up` is always refused and proposed, and the member asks again once it's approved.
- Rules don't decide by user or by product in v1.55.
- Prompts are allowed unread. Files are refused.
- Tool names and input keys are Anthropic's, and can change. A change is refused, not passed.
- A connector is decided by its origin, not its path: two servers on one origin share their rules.
- Preview until the live run passes in an Enterprise organization (D13).
