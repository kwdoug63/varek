# Tool calls at Google's Agent Gateway, decided by VAREK

VAREK v1.60. The design, with its decisions (D1 to D15), is [docs/security/v1.60-agent-gateway.md](../security/v1.60-agent-gateway.md).

Agent Gateway is the point in Google Cloud that an agent's outbound calls pass through. This guide has it ask VAREK about each call to your MCP servers before the call leaves. VAREK decides the whole call, arguments included, and the gateway sends on exactly the bytes VAREK decided. A refused call never reaches the server. Each call gets a certificate and a record naming the agent.

Nothing changes in the agent or the MCP server, and VAREK holds no credential of theirs.

**Which guide?** This one is for agents on Google's **Agent Runtime**, whose gateway Google manages. For MCP servers you add to Gemini Enterprise by URL, use [gemini-enterprise.md](./gemini-enterprise.md).

The setup has four parts:

- **The Warden** (`warden POLICY --decide-hooks SOCKET`), with no agent, on a Linux host in your VPC. It decides each call exactly as it does a local agent's, and writes the stream.
- **The service** (`varek-extproc`), on the same host. Agent Gateway asks it about each call. It holds each request until all of it has come, asks the Warden, and answers. It decides nothing itself.
- **Two settings in Google Cloud**: an authorization extension that names the service, and an authorization policy that sends it your servers' calls. `varek hooks check` writes both from VAREK's policy.
- **Google's Identity-Aware Proxy (IAP)**, enforcing on the same gateway. VAREK is asked only about its policy's servers. IAP is what keeps an agent from going anywhere else.

**Where this comes from.** The network and gateway steps are the ones VAREK's own test ran at a real Agent Gateway on December 27, 2026. Google's settings are named as its pages did that week: [setting up a gateway](https://docs.cloud.google.com/gemini/platform/govern/gateways/set-up-agent-gateway), [delegating authorization](https://docs.cloud.google.com/gemini/platform/govern/gateways/delegate-authorization), [Agent Runtime](https://docs.cloud.google.com/gemini/platform/scale/runtime/agent-gateway-runtime-deploy) and [access policies](https://docs.cloud.google.com/gemini/platform/govern/policies/configure-iam-policies-uap). VAREK itself then ran there the same day, set up by these steps, and every call went as this guide says (D14). The one point marked *(to confirm)* concerns the classic Gemini Enterprise app.

## What is decided, and what isn't (D15)

| | Decided by VAREK |
|---|---|
| An Agent Runtime agent's calls to the policy's MCP servers, through its gateway | Yes |
| The classic Gemini Enterprise app's calls to MCP servers imported from Agent Registry | Yes, preview |
| Its custom MCP servers set to use the gateway | Yes, preview *(to confirm)* |
| Its custom MCP servers connected by URL alone | No. Use v1.58 |
| The new Gemini plans | No. Use v1.58 |
| A2A agents, REST and gRPC calls, calls to models | No |
| Tools that run inside the agent's own process | No. They never reach the gateway |
| Agents on GKE, Google Cloud Run or outside Google Cloud | Not supported yet (D2) |
| What a tool returns | No. It passes through VAREK's memory, and VAREK keeps none of it (D10) |

## 1. What you need

- **An agent on Agent Runtime** with the identity type `AGENT_IDENTITY`, and a Google-managed gateway in Agent-to-Anywhere mode for its outbound calls. An agent created without that identity type has to be deployed anew: Google's page says that updating it doesn't change the type.
- **A Linux host for VAREK** in a VPC of yours, in the gateway's region. It must reach `https://www.gstatic.com`, where Google publishes the keys VAREK checks the agent's name with. A host with no public address needs a NAT for that.
- **Your MCP servers**, each at one HTTPS URL on port 443. A policy takes 16 at most.
- **Rights in the gateway's project** to change its network, its gateway and IAP. The commands below that start with `gcloud` run in Google Cloud Shell or with your own `gcloud`.

## 2. The host

Build VAREK and install it. `varek-extproc` is built apart from the rest, with Go:

```bash
make -C varek/v1_4 varek-extproc
```

```bash
make -C varek/v1_4 install PREFIX=/opt/varek
```

Two users with no login: one runs the service, the other `warden-secrets`, which checks the agent's name.

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin varek-agentgw
```

```bash
useradd --system --no-create-home --shell /usr/sbin/nologin varek-secrets
```

A secret, which Google's gateway will send with every question. The service answers nobody without it:

```bash
install -d -m 0755 /etc/varek && (umask 077; openssl rand -hex 32 > /etc/varek/agentgw.secret) && chown varek-agentgw /etc/varek/agentgw.secret
```

**What the secret is worth.** Anyone who may view the extension in Google Cloud can read it, so keep those people few. Someone who has it, and can reach the service, can ask for verdicts and put false entries in the record. They can't make a tool call with it.

## 3. The policy

```
require warden 1.60
hook agent-gateway gateway=projects/my-project/locations/us-central1/agentGateways/egress
mcp gateway https://crm-mcp.example.com/mcp
allow mcp https://crm-mcp.example.com/mcp initialize
allow mcp https://crm-mcp.example.com/mcp notifications/initialized
allow mcp https://crm-mcp.example.com/mcp tools/list
allow mcp https://crm-mcp.example.com/mcp tools/call get_*
allow mcp https://crm-mcp.example.com/mcp tools/call update_contact arg /region in ["EU","US"]
step_up mcp https://crm-mcp.example.com/mcp tools/call merge_contacts approvers=crm-leads
deny mcp https://crm-mcp.example.com/mcp tools/call delete_*
```

- **`gateway=`** is the gateway's full name in Google Cloud. A question from another gateway is refused.
- **Each `mcp gateway` line** is a server, by the URL the agent calls, path included. VAREK refuses any other path of that server.
- **Rules** are the ones a local agent's gateway takes. What no rule allows is refused.
- **`credential`, `drop` and `set` are refused** when the policy loads. The agent brings its own sign-in to the server, and a call goes on unchanged or not at all.

Leave the rules out at first if you don't know them yet: the dry run (section 7) shows what the agents call. Install the policy as `/etc/varek/agentgw.policy`, owned by root, mode 644, and check it:

```bash
/opt/varek/tools/vdp_check /etc/varek/agentgw.policy lint
```

Then start the two units:

```bash
cp /opt/varek/tools/systemd/varek-agentgw-warden.service /opt/varek/tools/systemd/varek-agentgw-front.service /etc/systemd/system/
```

```bash
systemctl daemon-reload && systemctl enable --now varek-agentgw-warden varek-agentgw-front
```

- `varek-agentgw-warden` runs the Warden **in the dry run** (`--dry-run`), as shipped. Its stream goes to `/var/lib/varek/agentgw/hooks.PID.jsonl`, with a new segment each UTC day. To sign it, add `--sign-key FILE`.
- `varek-agentgw-front` runs the service on port 443 as `varek-agentgw`. It makes its own TLS certificate each time it starts, and writes it, without the key, to `/run/varek-agentgw-front/cert.pem` for `varek hooks check`. Google's gateway doesn't check the certificate, so another one would add nothing there.

## 4. The network

Google's gateway reaches the service through a **network attachment** in your VPC, by a name in a private DNS zone. Set these to your own values. `HOST_IP` is VAREK's host, and `GATEWAY_RANGE` a free range for the gateway alone:

```bash
PROJECT_ID=my-project REGION=us-central1 NETWORK=my-vpc HOST_IP=10.0.0.5 GATEWAY_RANGE=10.10.0.0/28
```

A subnet for the gateway, so that a firewall rule can name it, and the attachment:

```bash
gcloud compute networks subnets create varek-agentgw --project="$PROJECT_ID" --network="$NETWORK" --region="$REGION" --range="$GATEWAY_RANGE"
```

```bash
gcloud compute network-attachments create varek-agentgw --project="$PROJECT_ID" --region="$REGION" --subnets=varek-agentgw --connection-preference=ACCEPT_AUTOMATIC
```

Port 443 of VAREK's host is open to that subnet and nobody else. The rules name the host by a network tag, `varek-agentgw`, which you add to it (`gcloud compute instances add-tags HOST --tags=varek-agentgw --zone=ZONE`):

```bash
gcloud compute firewall-rules create varek-agentgw-gateway --project="$PROJECT_ID" --network="$NETWORK" --direction=INGRESS --priority=900 --action=ALLOW --rules=tcp:443 --source-ranges="$GATEWAY_RANGE" --target-tags=varek-agentgw
```

```bash
gcloud compute firewall-rules create varek-agentgw-others --project="$PROJECT_ID" --network="$NETWORK" --direction=INGRESS --priority=1000 --action=DENY --rules=tcp:443 --source-ranges=0.0.0.0/0 --target-tags=varek-agentgw
```

**Neither the secret nor the firewall rule is optional (D6).** The service's name, in a private zone:

```bash
gcloud dns managed-zones create varek-agentgw --project="$PROJECT_ID" --description="VAREK's service for Agent Gateway" --dns-name=varek.internal. --visibility=private --networks="$NETWORK"
```

```bash
gcloud dns record-sets create authz.varek.internal. --project="$PROJECT_ID" --zone=varek-agentgw --type=A --ttl=60 --rrdatas="$HOST_IP"
```

The gateway needs a **connectivity template** with that attachment and DNS peering for that zone. This is the one VAREK's test used:

```yaml
name: projects/PROJECT_NUMBER/locations/us-central1/agentConnectivityTemplates/varek
accessPath: AGENT_TO_ANYWHERE
deploymentModel: CENTRALIZED
egressNetworkConfig:
  networkAttachment: projects/PROJECT_NUMBER/regions/us-central1/networkAttachments/varek-agentgw
  dnsPeeringConfig:
    domains:
    - varek.internal.
    targetNetwork: projects/my-project/global/networks/my-vpc
  vpcEgress: PRIVATE_RANGES_ONLY
```

It is imported with `gcloud network-services agent-connectivity-templates import`, and the gateway names it in `agentConnectivityTemplate`. The gateway's own service agent, `service-PROJECT_NUMBER@gcp-sa-agentgateway.iam.gserviceaccount.com`, needs the roles `agentgateway.serviceAgent`, `compute.networkViewer` and `dns.reader`. Google's [setup page](https://docs.cloud.google.com/gemini/platform/govern/gateways/set-up-agent-gateway) has each step, and says how to change a gateway you already have.

## 5. The extension and the policy in Google Cloud

On VAREK's host, as root:

```bash
varek hooks check --platform agent-gateway authz.varek.internal --policy /etc/varek/agentgw.policy --secret /etc/varek/agentgw.secret --out /root/agentgw
```

It does two things.

**It asks the running service three questions**, as the gateway would: a call without the secret must end in an error, one from another gateway must be refused, and one with the right gateway must be answered in time. If the host itself can't look the name up, add `--connect 127.0.0.1:443`. The check sends the secret only to a service that shows the certificate in `/run/varek-agentgw-front/cert.pem`. To run it on another host, copy that file there and name it with `--ca-file`.

**It writes the files Google Cloud imports**, and prints the command for each:

- `varek-extension.yaml`, the authorization extension: the service's name, the secret, `failOpen: false`, and the only headers Google should send.
- `varek-policy.yaml`, the authorization policy: which calls VAREK is asked about. With more than 10 servers there is a second one, `varek-2-policy.yaml`, because Google allows 10 hosts in each.

Import them as printed, the extension first. The extension's file holds the secret: delete the copies once it is imported.

**Don't edit these files by hand.** Three things in them close gaps that VAREK's test found at the real gateway:

- **`failOpen: false`.** With `true`, every call goes through whenever VAREK can't be asked. VAREK can't see this setting.
- **The hosts are prefixes, in any case.** With the exact name, an agent that wrote `:443` after it got past VAREK.
- **No path is named.** With one, calls to the server's other paths went through without VAREK being asked.

After changing a server in the policy, restart the Warden, run the command again and import the files again. Until you do, a new server's calls aren't sent to VAREK.

**VAREK must be the only extension that changes requests on this gateway.** Google doesn't say in which order several run, so another one could change a call after VAREK decided it.

## 6. Identity-Aware Proxy

**VAREK is asked only about the servers in its policy.** In VAREK's test, a call to any other address went through when VAREK's policy was the gateway's only one, and when IAP was in its dry run. So the gateway needs IAP too, **enforcing**, allowing each agent only the servers and models it needs.

[Google's page](https://docs.cloud.google.com/gemini/platform/govern/gateways/delegate-authorization) has the steps: an extension with `service: iap.googleapis.com`, `failOpen: false` and `iapPolicyVersion: "V2"`, and a policy with `policyProfile: REQUEST_AUTHZ`. Then:

- **Grant access in a Unified Access Policy**, with the permission `iap.googleapis.com/resources.egressViaIAP`. Under `V2`, Google says, ordinary IAM roles such as `roles/iap.egressor` open nothing. An organization policy that is on by default, `constraints/iam.managed.disableAccessPolicyBinding`, stops you from binding one until you turn it off.
- **Name each MCP server**, registered in Agent Registry, in the policy's condition: `destination.agent_registry.mcp_server.name == 'projects/PROJECT_ID/locations/REGION/mcpServers/ID'`.
- **Never allow every unregistered destination.** An agent also needs its model and some Google addresses. Google's [Agent Runtime page](https://docs.cloud.google.com/gemini/platform/scale/runtime/agent-gateway-runtime-deploy) lists them. Name each one.
- **Start with IAP's own dry run** (`iamEnforcementMode: "DRY_RUN"`), then remove that line. Until it is gone, IAP stops nothing.

IAP is asked first. A call it refuses never comes to VAREK, and isn't in VAREK's stream. In VAREK's live run, with one server granted, the agent got a 403 from Google for the other server, and for another path of the granted one. Google's gateway took about four minutes to start enforcing.

## 7. The dry run, then enforcing

**The dry run.** As shipped, the Warden lets every call go on and records what it would have refused, with `"enforced":false`. The one exception is a question from another gateway than the policy's, which is refused. Leave it for a week of ordinary work, then see what would have been refused:

```bash
varek refusals /var/lib/varek/agentgw/hooks.PID.jsonl
```

A run's segments, in order, are one stream. Draft rules from it:

```bash
cd /var/lib/varek/agentgw && cat $(ls -v hooks.PID.jsonl*) > /root/week.jsonl
```

```bash
varek policy suggest /root/week.jsonl -o /root/agentgw.draft.policy
```

**Read every rule.** The draft writes down what the agents did, not whether they should have. Narrow the rules with argument matchers, and turn the risky ones into `step_up`.

**Enforcing.** Install the reviewed policy, remove `--dry-run` from `varek-agentgw-warden.service`, and restart:

```bash
systemctl daemon-reload && systemctl restart varek-agentgw-warden
```

**Then have the agent make one call that must be refused**, to a tool no rule allows. This is the only check that sees the whole path: the agent, the gateway, its policy, VAREK. The call must fail in the agent, and `varek refusals` must show it. If it goes through, the gateway isn't asking VAREK. Run `varek hooks check` again and go through its list.

**What the agent sees (D11).** A refused `tools/call` comes back as the tool's error, "VAREK refused TOOL: WHY (varek:RUN:SEQ)", so the model can say why. Anything else is a JSON-RPC error with an HTTP status: 403, 404 for an address the policy doesn't name, 405 for a method that isn't POST, 413 for a body that is too big. A `step_up` call is refused at once and its grant proposed. Once the grant is approved, the agent asks again and the call is allowed. A `defer` is refused at once.

## 8. Running it

- **VAREK down means the tools are down.** If the host, the service or the Warden stops, each call to the policy's servers fails with a 500 and nothing reaches the server. Run the units under a monitor.
- **Time.** The Warden has 1,000 ms to decide (`-deadline-ms`, 100 to 1,900). In VAREK's tests it took a few milliseconds. Google's gateway doesn't enforce its own 2 s limit, so the service's is the one that counts.
- **The service's log**, `/var/log/varek-agentgw/front.jsonl`, has a line for each request: allowed or refused, or the error and why. It holds no body, no token and no secret. `not_the_gateway` means calls came without the secret: an extension with an old one, or somebody else.
- **The Warden's stream** has a decision record for each call and an `agent_gateway_request` record for each request: the answer and its rule, the address, the agent and the trace ID, which Google's gateway log has too. A body is recorded by its length and SHA-256.
- **The agent's name (D9).** Google signs a header that names the agent. VAREK checks it and records the name, `principal://agents.global.org-…/reasoningEngines/…`. **So the stream holds your organization's number, the project's and the agent's ID.** If the header is missing or doesn't check out, the call is decided all the same, and the record says why the agent wasn't verified. No rule depends on the name, because Google's pages don't describe this header and it could change.
- **The audit.** Give it the policy, the key the stream is signed with (if you added one) and the segments in order:

  ```bash
  python3 /opt/varek/tools/varek_audit.py --policy /etc/varek/agentgw.policy --checker /opt/varek/tools/vdp_cert_check --pubkey /etc/varek/stream.key.pub /var/lib/varek/agentgw/hooks.PID.jsonl /var/lib/varek/agentgw/hooks.PID.jsonl.2
  ```

  It checks each allowed call's certificate, and asks the policy again about each refusal. It also checks that every request has one answer, that the answer fits its rule and address, that the call and the request name the same agent, and that none is missing. It ends `varek_audit: PASS`, or, for a dry run, `VERIFIED: DRY RUN, NOT ENFORCED` (exit 3).
- **To a SIEM.** `varek_ocsf.py --follow` and `varek export` follow the stream across its segments. The verified agent is the event's AI agent, Agent Gateway the application, your MCP server the destination. Each request is an event too, so refused addresses show in the SIEM.
- **Another secret.** Copy the file to `/etc/varek/agentgw.secret.old` with the same owner and mode, write the new one, and run `systemctl reload varek-agentgw-front`. Both are now accepted. Run `varek hooks check` with `--out` again and import the extension. Google's gateway takes a while to use it (under two minutes in VAREK's live run), and until then the service's log has an `old_secret` line for each minute with such a call. Once calls come and no such line does, delete the old file and reload once more. No call is lost. If you delete it too soon, every call fails until the gateway has the new one.

## Trying it without Google

`make test-v1600` in the source tree runs all of it as root on one host. With `VAREK_ENVOY=image` it puts a real Envoy in the gateway's place, set up from the files `varek hooks check` writes.

## Known limits

- **Only the policy's servers are decided** (the table above). IAP has to cover everything else.
- **Settings VAREK can't see:** `failOpen`, IAP's dry run, another extension on the gateway. `varek hooks check` lists them, and none of them shows in the stream.
- **1 MiB a request.** Google's gateway refuses large ones itself, somewhere between 300 KB and 900 KB.
- **Compressed requests, JSON-RPC batches, requests with trailers and calls without TLS are refused.**
- **Responses aren't decided** (D10). A tool that returns secrets returns them to the agent.
- **No rules by agent** in v1.60. Each record names the agent.
- **No holds:** `step_up` is refused at once, and the agent asks again once it is approved.
- **Agents on GKE and Google Cloud Run** use another kind of gateway, untested and not supported yet (D2).
- **Google's own log doesn't show VAREK's refusals of tool calls.** A refused `tools/call` is answered with HTTP 200, so that the agent can read why. Google's gateway log then says `ALLOWED` for VAREK's policy, though the call never reached the server. Read VAREK's stream (`varek refusals`) for refusals, and tie the two together by the trace ID.
- **The classic Gemini Enterprise app** hasn't been tried at a gateway with VAREK.
