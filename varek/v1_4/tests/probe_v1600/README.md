# The v1.60 probe

Step 0 of [`docs/security/v1.60-agent-gateway.md`](../../../../docs/security/v1.60-agent-gateway.md) (D1): what a real Agent Gateway sends to a custom authorization service. It isn't part of VAREK and decides nothing.

| File | What it is |
|---|---|
| `main.go` | The service: Envoy's `ext_proc` over TLS. It writes the shape of each message to a log and passes everything on, or fails in the way a request asks for |
| `server.py` | An MCP test server that answers with what reached it. Two copies run on Google Cloud Run |
| `agent/` | An agent for Google's Agent Runtime. It has no model: it sends the request it is told to send |
| `probe.py` | Sets it all up in a Google Cloud project made only for it, runs the calls, writes `results-160.json` (`results-160-2.json` for `again`, `-3` for `third`), and deletes the project |
| `rehearse.py` | The whole run on one machine, with a real Envoy in the gateway's place |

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
