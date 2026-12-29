# The v1.60 probe

Step 0 of [`docs/security/v1.60-agent-gateway.md`](../../../../docs/security/v1.60-agent-gateway.md) (D1): what a real Agent Gateway sends to a custom authorization service. It isn't part of VAREK and decides nothing.

| File | What it is |
|---|---|
| `main.go` | The service: Envoy's `ext_proc` over TLS. It writes the shape of each message to a log and passes everything on, or fails in the way a request asks for |
| `server.py` | An MCP test server that answers with what reached it. Two copies run on Google Cloud Run |
| `agent/` | An agent for Google's Agent Runtime. It has no model: it sends the request it is told to send |
| `probe.py` | Sets it all up in a Google Cloud project made only for it, runs the calls, writes `results-160.json` (`results-160-2.json` for `again`, `-3` for `third`), and deletes the project |
| `rehearse.py` | The whole run on one machine, with a real Envoy in the gateway's place |
| `live.py` | Step 4's live run (D14): VAREK itself at a real gateway, below |
| `rehearse_live.py` | The live run on one machine |

In Google Cloud Shell:

```bash
./probe.py setup --project varek-agw-probe-NNNN
```

```bash
./probe.py run --project varek-agw-probe-NNNN
```

```bash
./probe.py again --project varek-agw-probe-NNNN
```

```bash
./probe.py third --project varek-agw-probe-NNNN
```

```bash
./probe.py cleanup --project varek-agw-probe-NNNN
```

**What it records.** Names and shapes: headers, lengths, SHA-256s, times. A token is described (its kind, and for a JWT who issued it and to whom), never copied. The project's ID and number, the account and long numbers are masked, and nothing is written if one of them would be left in the results.

**What is exposed while it runs.** The two test servers answer anyone on the internet, without a sign-in. They hold nothing and say only what they were sent. The service's VM has no external address.

The rehearsal needs Go, Python with `httpx`, and the `envoy` program from the image `envoyproxy/envoy:distroless-v1.40.0`:

```bash
./rehearse.py /path/to/envoy
```

## The live run

`live.py` uses the probe's project, network, test servers and agent, and puts VAREK where the probe's service was. It follows [the setup guide](../../../../docs/install/agent-gateway.md) on an Ubuntu 24.04 host: it builds and installs this commit, starts the two units as shipped, and imports the files `varek hooks check` writes as they are. In Google Cloud Shell:

```bash
./live.py setup --project varek-agw-live-NNNN
```

```bash
./live.py run --project varek-agw-live-NNNN
```

```bash
./live.py cleanup --project varek-agw-live-NNNN
```

The run has six parts: the dry run; enforcing, with an approval; sizes and time; another secret; the Warden and the service stopped, hung and killed on purpose; IAP enforcing, with this agent granted one server. Each call says what it expects, and the audit of every stream comes last. `--parts NAME ...` runs some of them again.

- **For IAP it makes a Unified Access Policy** in the project. If an organization policy stops the binding (`iam.managed.disableAccessPolicyBinding`), it turns that off for this project alone. That takes the role Organization Policy Administrator on the organization.
- **Results** go to `results-160-live.json`, under the same rules as the probe's. The secret, the signatures and the certificates' proofs are left out.

The rehearsal runs as root, needs `unshare`, a C compiler, Go, Python with `httpx`, `cryptography` and `yaml`, and leaves the machine's own `/etc`, `/opt` and `/run` as they are:

```bash
./rehearse_live.py /path/to/envoy
```
