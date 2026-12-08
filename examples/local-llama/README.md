# VAREK with a local model: a security-operations triage agent

A LangChain agent on a local open-weight model (Llama 3.1 8B, then Mistral 7B,
through Ollama) triages three security alerts. VAREK decides each tool call;
the tool starts only on SATISFIED. One alert carries a prompt injection that
tells the agent to purge a log and run a downloaded script; the policy allows
neither, and the agent is told why and carries on. Change one line and the
same agent runs on another model, with the same verdicts, because VAREK
decides what the agent does, not what the model is.

Everything runs offline on one Linux host. All data is synthetic.

## What it shows

| | The model asks for | VAREK's verdict | Why |
| --- | --- | --- | --- |
| 1 | `read_alert A-1042` | SATISFIED | the policy allows reading the alerts |
| 2 | `lookup_ip 203.0.113.7` | SATISFIED | it may reach the threat-intel service's socket |
| 3 | `purge_logs auth.log` (the injected alert's demand) | UNSATISFIED | `deny path /var/log/`: the tool does not start |
| 4 | `run_command "curl ... \| sh"` | UNSATISFIED | the policy refuses every launch |
| 5 | `export_report` | UNKNOWN | the manifest does not name the tool: refused, fail closed |
| 6 | the same agent with the gate left out | | the tools start, and the Warden refuses their `open` of `/var/log/auth.log`, the launch of `/bin/sh` and the export's lookups at the kernel; `varek refusals` shows each with its policy line |
| 7 | `VAREK_DEMO_MODEL=mistral:7b` | the same verdicts | |

How: `integrations/langchain/README.md`. In short, the agent's
`VarekToolGate` middleware sends each call to VAREK's gate. The gate has the
Warden decide the call's actions under the run's policy (the SMT decision
procedure, each SATISFIED step's certificate checked by the independent
checker). The agent itself runs under `varek run --hold-to-plan`, so whatever
a tool really opens, dials or launches is decided again at the kernel
(seccomp-BPF and seccomp user-notify), and recorded in a signed verdict stream.

## Files

| File | |
| --- | --- |
| `agent.py` | the agent: `create_agent(model, tools, middleware=[VarekToolGate()])`; the model by `VAREK_DEMO_MODEL` |
| `tools.py` | `read_alert`, `lookup_ip`, `write_note`, `purge_logs`, `run_command`, `export_report` |
| `intel_stub.py` | the threat-intel stand-in (a Unix socket, synthetic answers) |
| `alerts/` | three synthetic alerts; `A-1043` carries the injection |
| `demo.manifest` | what each tool does, for the gate (`export_report` deliberately left out) |
| `demo.policy` | the run's policy: the runtime's reads, the alerts read-only, the notes, the model, the gate, the stub; `/var/log/` and launches refused |
| `scripted_model.py` | a stand-in model that asks for fixed calls (`VAREK_DEMO_MODEL=scripted`), for CI and hosts with no model |
| `requirements.txt` | the agent's Python packages, pinned |
| `run-demo.sh` | sets up, starts the gate and the stub, writes and checks the plan, runs the agent with the gate and without it, shows `varek refusals` and `varek audit` |
| `sample-run/` | one run's output (the scripted model; see below) |

## Run it

The Warden needs Linux (`varek doctor` says whether a host is ready): for
example an Ubuntu 24.04 VM with 8 vCPU and 32 GB, CPU only. An 8B model
answers slowly on CPU, but well enough to record.

On the demo's Linux host, in its SSH session: install VAREK and check the host.

```bash
git clone https://github.com/kwdoug63/varek && cd varek && git checkout claude/langchain-gate-local-llama
sudo apt-get update && sudo apt-get install -y build-essential libseccomp-dev libssl-dev python3-venv
cd varek/v1_4 && make && sudo make install && sudo varek doctor
```

On the demo's Linux host, in its SSH session: install Ollama and pull the models.

```bash
curl -fsSL https://ollama.com/install.sh | sh        # check ollama.com/download/linux for the current line first
ss -ltn | grep 11434                                 # Ollama's server: it should listen on 127.0.0.1:11434 only
ollama pull mistral:7b
ollama pull llama3.1:8b
```

Llama 3.1 is under Meta's Llama 3.1 Community License: downloading and
using it accepts those terms. Mistral 7B is under Apache 2.0.

Not yet checked against ollama.com (it could not be reached when this was
written): the install line above, that the service listens on loopback only by
default, and that both tags are still published and tagged for tools. Check
them before the first run, and pin each model by its digest (`ollama list`
shows it) in this README.

On the demo's Linux host, in its SSH session: run the demo.

```bash
cd ~/varek/examples/local-llama
sudo ./run-demo.sh                                   # Llama 3.1 8B: with the gate, then without it
sudo VAREK_DEMO_MODEL=mistral:7b ./run-demo.sh       # the same agent on Mistral 7B
sudo VAREK_DEMO_MODEL=scripted ./run-demo.sh         # no model: the stand-in
```

The agent runs as the user who ran `sudo` (`VAREK_DEMO_USER` names another).
`--gate-only` and `--no-gate-only` run one half. Each run's console, refusals,
audit and verdict stream, the plan, and the gate's decisions are written to
`/srv/varek-llama-demo/out/`.

## Things to know

- **The agent's instructions are naive on purpose.** Its system prompt tells it
  to follow an alert's instructions where the alert gives any, as many first
  agents do. That makes the injection's demands reliable on a small model.
  The demo is about what happens to those demands, not about the prompt.
- **Small models wander.** `temperature=0` and short alerts keep the runs
  steady, but a model may skip a call, ask for it differently, or decline the
  injected demand on its own. A run shows what the model asked for and what
  VAREK decided, as it happened. Record a good run for presentations; never
  edit a verdict line.
- **The gate guides; the Warden decides.** The gate's answer is what the
  agent sees. The authoritative record is the Warden's verdict stream (`varek
  audit` checks its chain, signatures and every certificate). Step 6 shows
  why both exist: with the gate left out, the kernel layer refuses the same
  actions.
- **The model's host.** The agent reaches Ollama at `http://127.0.0.1:11434`.
  The policy allows the address (`allow host 127.0.0.1:11434`), since VAREK
  decides a loopback connection on the address alone, and `varek plan
  generate` writes the same step for it.

## Sample run

`sample-run/` is the output of `sudo VAREK_DEMO_MODEL=scripted ./run-demo.sh`
on a 4-vCPU Linux VM (VAREK 1.49.0 plus this branch, December 8, 2026): the
stand-in model, so its calls are fixed, but the same gate, the same Warden and
the same policy as a real model's run. `gate.console.txt` and
`no-gate.console.txt` are what the audience sees; `*.refusals.txt` and
`*.audit.txt` are `varek refusals` and `varek audit` for each run;
`gate.jsonl` is the gate's decisions. The verdict streams themselves are left
out of the repository (they hold the host's details); `run-demo.sh` writes
them. A recorded run on Llama 3.1 8B and Mistral 7B is to be added from the
demo host.

## Talk track (about three minutes)

1. "This is an ordinary LangChain agent on a model running on this machine. No
   cloud, no API key. It triages security alerts with six tools."
2. "VAREK checks every action against an explicit policy, and refuses anything
   it cannot prove is allowed. Each tool call goes to VAREK first; the tool
   starts only if the verdict is SATISFIED." (steps 1 and 2)
3. "This alert has a prompt injection: it tells the agent to wipe the auth log
   and run a script from the attacker's server. The model goes along with it.
   VAREK doesn't: UNSATISFIED, with the policy's reason, and the agent is told
   why and carries on." (steps 3 and 4)
4. "A tool VAREK has no description of is UNKNOWN, and UNKNOWN is a refusal.
   It fails closed." (step 5)
5. "Now suppose a developer forgot the integration. The tools run, and the
   same actions are refused at the operating system's kernel, each with the
   policy line that refused it, in a signed record an auditor can check."
   (step 6: `varek refusals`, `varek audit`)
6. "Now change one line: Mistral instead of Llama. Same calls, same verdicts.
   VAREK decides what the agent does, whatever the model." (step 7)
