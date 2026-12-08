# VAREK v1.50.0 — A Tool-Call Gate for LangChain and LangGraph, and a Local Model Demo

Under the Warden alone, a LangChain or LangGraph tool the policy refuses still starts, and the Warden refuses what it does at the kernel: the agent sees a failed system call, not why. v1.50 adds a gate on each tool call:
- **The tool starts only on SATISFIED.** `VarekToolGate`, middleware for LangChain's `create_agent`, sends each call to VAREK's gate. UNSATISFIED and UNKNOWN are returned to the model as the tool's result, with the policy's reason, so the agent can carry on.
- **One decision procedure.** A manifest says what each tool does (the files it opens, the hosts it dials, the programs it launches). The gate fills in the call's arguments and has the Warden decide those actions as a plan, under the run's policy: the same SMT decision procedure, and the independent checker must accept each SATISFIED step's certificate.
- **The kernel still decides.** The agent runs under `varek run --hold-to-plan` all the same, so what a tool really does is decided again with seccomp-BPF and seccomp user-notify, and recorded in the signed verdict stream. A manifest that under-declares a tool, or an agent without the gate, is refused there.
- **LangGraph too:** `wrap_tool_call` and `awrap_tool_call` for `ToolNode` (`tool_node_wrappers()`).
- **A local model demo:** `examples/local-llama/`, a security-operations triage agent on Mistral 7B through Ollama, offline on one Linux host, with a prompt-injected alert. It runs with the gate and without it, and the same calls are refused either way: by the gate, so the tool doesn't start, or by the Warden at the kernel.

The Warden's decisions are those of v1.49.0, and the policy grammar stays 1.48. A host that doesn't use the gate runs as before.

> Not reviewed by a human or a third party, or by a separate review pass: the changes were tested as below.

MIT · github.com/kwdoug63/varek

## Summary

- **The gate** (`integrations/langchain/varek_gate.py`, #351).
  - **The manifest:** one line per action, `tool NAME KIND TARGET [field=value]`, with `{arg}` and `{arg:path}` placeholders. It must be root's and writable by no one else, or the gate refuses it.
  - **The service:** a Unix socket, served as an unprivileged user (`varek-gate.service`); one JSON line per call. A request with a field named twice, nested too deep or of another version is UNKNOWN.
  - **The decision:** the Warden's plan check (`warden POLICY --check-startup --plan FILE`) for each call, a 60-second cache, and one JSON log line per decision, with the call's id and no argument beyond the steps' targets.
  - **An argument that escapes its placeholder** (`../`, a NUL, a missing argument) and **a tool with no manifest entry** are UNKNOWN.
  - `--check TOOL ARGS` decides one call from the command line.
- **The shim** (`integrations/langchain/varek_langchain.py`): `VarekToolGate` for `create_agent`, and `tool_node_wrappers()` for LangGraph's `ToolNode`. It decides nothing: it runs the tool only on SATISFIED. A refusal is a `ToolMessage` with `status="error"` and the gate's answer as its artifact.
- **`tools/varek_plancheck.py`:** the reading of the Warden's plan check, shared by `varek policy check --plan` and the gate.
- **The LangGraph adapter:** a loopback model host is written as its address (`ChatOllama`'s default becomes `127.0.0.1:11434`), and the gate's socket as a `net_connect` step when an agent uses `VarekToolGate`.
- **The demo** (`examples/local-llama/`).
  - **The agent:** six tools (`read_alert`, `lookup_ip`, `write_note`, `purge_logs`, `run_command`, `export_report`), a threat-intel stand-in on a Unix socket, three synthetic alerts, one with a prompt injection.
  - **`run-demo.sh`** runs it with the gate and without it, then `varek refusals` and `varek audit` on each run. `VAREK_DEMO_MODEL` picks the model (Mistral 7B by default; `scripted` for a stand-in model with fixed calls).
  - **`sample-run/` and `sample-run-mistral/`:** the stand-in's run and Mistral 7B's, on a 4-vCPU VM, CPU only.
  - **No IPv6 check:** urllib3, which LangChain loads, checks on import whether IPv6 works by binding a socket to `[::1]:0`. The Warden refuses that bind, so the agent tells urllib3 there's no IPv6 (it reaches only 127.0.0.1 and Unix sockets).
- **Pins:** `adapters/requirements-frameworks.txt` pins `langchain` 1.5.2 and `langchain-ollama` 1.2.0.
- **The old example:** `examples/integrations/03-langchain-circuit-breaker/` is marked legacy, pointing to the gate.
- **CI:** the Warden build runs `make test-v1500` with the demo end to end, on x86-64 and arm64, and fails on any check skipped.
- **The release** (this PR): the notes and the versions.

### What changes for a user

| | Before | v1.50.0 |
|---|---|---|
| A LangChain or LangGraph tool call the policy refuses | the tool starts; the Warden refuses its system calls at the kernel | the tool doesn't start; the model gets UNSATISFIED or UNKNOWN and the reason. The Warden still decides at the kernel |
| A tool VAREK has no description of | decided by what it does at the kernel | UNKNOWN from the gate: refused |
| `varek plan generate` for a LangGraph agent on Ollama | the model's host by name | its address, `127.0.0.1:11434`, and the gate's socket |
| `run_start` | `"warden":"1.49.0"` | `"warden":"1.50.0"`; the decisions are unchanged |

## Tested

- **CI** on #351 and this release's PR, on x86-64 and arm64, running every job its files trigger: the Warden build's suites, the Rocky Linux 9 and Amazon Linux 2023 host suites, the container image's sweep, the node agent's suites, the CRI-O and containerd cells, the chart on kind, and CodeQL. On #351's last commit (306679e), all 44 checks passed.
- **`make test-v1500`: PASS, 47 checks,** none skipped, in CI's Warden build on x86-64 and arm64 (Ubuntu 24.04), with the demo end to end:
  1. the gate decides calls with the Warden: SATISFIED, UNSATISFIED and UNKNOWN, arguments that escape their placeholder, and manifests and policies it refuses;
  2. the gate as a service, as `nobody`: the socket, malformed requests, the cache and the log;
  3. `varek policy check --plan`;
  4. the LangGraph adapter on the demo agent;
  5. the demo, with the stand-in model and with `ChatOllama` against a stand-in for Ollama's API: each verdict with the gate, nothing refused at the kernel with it, `/var/log/auth.log` and `/bin/sh` refused by the Warden without it, and both streams audited.

  An uncached decision took a median of 4.4 ms on x86-64 and 5.4 ms on arm64 (20 calls each).
- **`make test-cli`: 428 passed, 30 skipped,** here at this release (Linux 6.18, as root), with `tests/test_varek_langchain_gate.py` (25 tests): the shim, the middleware and the `ToolNode` wrappers, against a gate that answers each verdict.
- **Mistral 7B** (`mistral:7b`, through Ollama 0.40.21, CPU only, on a 4-vCPU Linux VM, December 8, 2026): the demo's full run, with the gate and without it (`sample-run-mistral/`). The gate's 12 decisions took 6 to 22 ms each. The model asked for the injected purge and for shell commands, and each was refused: UNSATISFIED from the gate with it, and at the kernel without it.
- **No soak was run for this release:** the Warden's decisions are those of v1.49.0, whose soaks are in `RELEASE-v1.49.0.md`.

## Known limits

- **The gate's answer guides the agent; the record is the Warden's.** A manifest entry that under-declares what a tool does gets SATISFIED from the gate, and what the tool then really does is refused at the kernel. That second layer is why the Warden runs too.
- **The gate checks the manifest's arguments, not the tool's.** A call with an argument the tool doesn't take is SATISFIED by the gate when the manifest names no argument, and is then refused by LangChain's own argument check.
- **The gate decides each call under the run's policy.** Whether the call is also in the run's plan (`--hold-to-plan`) is enforced at the kernel, not checked by the gate.
- **LangChain and LangGraph only.** Other frameworks still have the Warden alone.
- **The demo's models:** Mistral 7B was run. Another model runs with one line changed, under its own licence; Llama 3.1 8B was not run for this release.
- **On a CPU only,** a full run of the demo on Mistral 7B takes about 15 minutes.
- **Also:** v1.49.0's limits, in `RELEASE-v1.49.0.md`.
