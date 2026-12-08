# VAREK's tool-call gate for LangChain and LangGraph (v1.50)

An agent built with LangChain or LangGraph sends each tool call to VAREK, and
the tool starts only when VAREK's verdict is SATISFIED. UNSATISFIED and
UNKNOWN are refused: the tool is not run, and the model gets the verdict and
its reason as the tool's result, so the agent can carry on.

```python
from varek_langchain import VarekToolGate
agent = create_agent(model, tools, middleware=[VarekToolGate()])
```

`examples/local-llama/` is a complete agent on a local open-weight model,
with a script that runs it under the Warden.

## How it works: one gate, a thin shim per framework

1. **The gate** (`varek_gate.py`) is a small local service. The framework's
   shim sends it each call (the tool's name and arguments, one JSON line over
   a Unix socket). The gate looks the tool up in a **manifest**, which says
   what the tool does (the files it opens, the hosts it dials, the programs it
   launches, the MCP calls it makes). It fills in the call's arguments and
   writes those actions as a plan, one step per action. Then it has the Warden
   decide that plan under the run's policy, as `varek run --plan` decides a plan
   when a run starts (`warden POLICY --check-startup --plan FILE`). That is the
   same SMT decision procedure, and the independent checker must accept each
   SATISFIED step's certificate. The answer is SATISFIED, UNSATISFIED or
   UNKNOWN, with each step's reason.
2. **The shim** (`varek_langchain.py`) asks the gate and obeys. It decides
   nothing: it runs the tool only on SATISFIED.
3. **The Warden** still decides at the kernel. The agent runs under
   `sudo varek run --plan agent.plan --hold-to-plan`, where every file open,
   connect and launch the tool really makes is paused with seccomp-BPF and
   seccomp user-notify and decided against the policy. If the manifest is
   wrong, the shim is removed, or the model's code tries something else, the
   kernel still refuses it.

**The limit, plainly:** the gate's answer guides the agent. The record is
the Warden's signed verdict stream. A manifest entry that under-declares what
a tool does gets SATISFIED from the gate, and what the tool then really does
is refused at the kernel (`varek refusals` shows it). That second layer is
why the Warden runs too.

The gate decides each call under the run's **policy**. Whether a call is also
covered by the run's **plan** (`--hold-to-plan`) is enforced by the Warden at
the kernel, not checked by the gate.

## The manifest

One file, owned by root and writable by no one else (the gate refuses
anything else), given with `--manifest`. One action per line:

```
# tool NAME  KIND  TARGET  [FIELD=VALUE ...]
tool read_alert   file_open    /srv/varek-llama-demo/alerts/{alert_id}.json  open=read
tool lookup_ip    net_connect  unix:/run/varek-llama-demo/intel.sock
tool write_note   file_open    /srv/varek-llama-demo/notes/{name}.md         open=O_WRONLY|O_CREAT|O_TRUNC
tool save_report  file_open    /srv/reports/{rel:path}                       open=O_WRONLY|O_CREAT|O_TRUNC
tool run_command  process_exec /bin/sh
tool add_numbers  none
```

- KIND and the fields are the plan format's (`v1_6/plan_parser.h`, plan 1.35):
  `file_open` (`open=read`, or `O_RDONLY`/`O_WRONLY`/`O_RDWR` and flags joined by
  `|`, as the tool opens the file: Python's `open(p, "w")` is
  `O_WRONLY|O_CREAT|O_TRUNC`), `net_connect` (`HOST:PORT`, `[IPv6]:PORT`,
  `unix:/PATH`), `process_exec`, `mcp_call` (`method=`, `name=`), `subagent`,
  `credential`. A field the Warden does not read for the kind is refused when
  the manifest is loaded.
- A tool may have several lines (one per action). `tool NAME none` says it
  takes no action: the gate answers SATISFIED without asking the Warden, and
  whatever the tool does is decided by the Warden at the kernel.
- `{arg}` is the call's argument of that name, as **one name**: text of at most
  255 bytes, no `/`, no whitespace or control character, not `.` or `..`.
  `{arg:path}` is a **relative path**: normalised, no `..` part, at most 4095
  bytes. An argument that does not fit is UNKNOWN. This check gives the agent
  a correct early answer. Safety rests on the Warden, which decides the object
  the kernel resolves.
- **Fail closed:** a tool the manifest does not name is UNKNOWN, as is a call
  missing an argument its line needs.

## The gate

```sh
sudo python3 /opt/varek/integrations/langchain/varek_gate.py --policy agent.policy \
    --manifest tools.manifest --check read_alert '{"alert_id": "A-1042"}'      # one call, printed
```

As a service, `varek-gate.service` (copy it to `/etc/systemd/system/`, set the
policy, manifest and the agent's group). It runs as an unprivileged user of
its own: the Warden's check needs no root. Options:

| Option | Default | |
| --- | --- | --- |
| `--policy` | | the run's policy |
| `--manifest` | | what each tool does (root's) |
| `--socket` | `/run/varek-gate/gate.sock` (`VAREK_GATE_SOCKET`) | |
| `--socket-mode`, `--socket-group` | `0660` | the agent's user's group may ask; no one else |
| `--warden` | `$VAREK_HOME/warden` | |
| `--timeout` | 5 s | a Warden that does not answer in time: UNKNOWN |
| `--cache-seconds` | 60 | an answer is reused for the same policy (SHA-256) and the same call's plan (SHA-256); kept short, as names resolve over time |
| `--log` | | one JSON line per decision: time, tool, call id, verdict, the steps (kind, target, verdict, reason), the policy's SHA-256, ms. Arguments appear only as the steps' targets hold them |

The run's policy must allow the agent to reach the gate:
`allow host unix:/run/varek-gate/gate.sock`. `varek plan generate --from
langgraph` writes that step into the plan when the graph holds a
`VarekToolGate`.

A request and its answer:

```
{"v":1,"tool":"purge_logs","args":{"file":"auth.log"},"call_id":"call_3"}
{"v":1,"verdict":"UNSATISFIED","steps":[{"kind":"file_open","target":"/var/log/auth.log",
 "open":"O_WRONLY|O_CREAT|O_TRUNC","verdict":"UNSATISFIED","reason":"the policy refuses it"}],
 "policy_sha256":"...","cached":false,"ms":5.3}
```

The request is parsed strictly: one line of at most 64 KiB, no key twice,
`args` an object nested at most 4 deep, version 1. Anything else is UNKNOWN,
as is a Warden that cannot be started, times out, or prints something the gate
cannot read. The format is meant to sit behind an HTTP front later, for hosted
agent platforms.

**Measured:** an uncached decision took a median of 5.3 ms (20 calls; max 7.5
ms) on a 4-vCPU Linux VM (`make test-v1500` prints it). With Mistral 7B
answering on the same four CPUs (the local-llama demo, CPU only), its 12
decisions took 6 to 22 ms each. A cached one takes well under a millisecond.

## The shim

`VarekToolGate(socket_path=None, timeout=10.0, on_decision=None)`:
middleware for LangChain 1.x `create_agent`, sync and async
(`wrap_tool_call`, `awrap_tool_call`). `on_decision(tool, args, answer)` is
called with each answer, for display; an error in it changes nothing.

For LangGraph's `ToolNode` (a graph of your own, or `create_react_agent`):

```python
from varek_langchain import tool_node_wrappers
wrap, awrap = tool_node_wrappers()
ToolNode(tools, wrap_tool_call=wrap, awrap_tool_call=awrap)
```

A refusal is a `ToolMessage` with the call's `tool_call_id`, `status="error"`,
the gate's answer in `artifact["varek"]`, and content such as:

```
VAREK: UNSATISFIED. file_open /var/log/auth.log (write): the policy refuses it. This tool was not run.
```

A gate that cannot be reached, does not answer in time, or answers something
the shim cannot read is UNKNOWN, and the tool is not run.

Tested with langchain 1.5.2, langchain-core 1.8.3, langgraph 1.2.20 and
langgraph-prebuilt 1.1.3 (`adapters/requirements-frameworks.txt`). The shim
needs nothing beyond them and Python's standard library. Copy
`varek_langchain.py` beside the agent's code, or load it from
`/opt/varek/integrations/langchain/`.

## The plan adapter and local models

`varek plan generate --from langgraph` (v1.35) reads a LangChain 1.x
`create_agent` agent as it reads any compiled LangGraph graph
(`--entry agent.py:agent`). Since v1.50:

- A model at a loopback name is written as its address. `ChatOllama` at its
  default (`http://localhost:11434`) is `net_connect 127.0.0.1:11434`. The
  Warden decides a loopback connection on the address alone, so only a
  numeric rule (`allow host 127.0.0.1:11434`) allows it, and a run held to its
  plan is covered only by a step naming the address the agent dials. Give
  `ChatOllama` `base_url="http://127.0.0.1:11434"` all the same: the name's
  lookup is a call of its own.
- A `VarekToolGate` in the graph writes `net_connect unix:/run/varek-gate/gate.sock`
  (its socket).

## Tests

- `tests/test_varek_langchain_gate.py` (`make test-cli`, or `python -m pytest`
  on any OS): the manifest, the argument checks, request parsing; the shim
  against a fake gate (SATISFIED runs the tool; UNSATISFIED, UNKNOWN, a
  timeout, garbage, a closed connection and no gate do not, and each returns a
  ToolMessage with the call's id); an agent end to end through `create_agent`
  and through `ToolNode`; the adapter on a `ChatOllama` agent. With a built
  Warden on Linux, the gate decides real calls too.
- `tests/test_v1500.sh` (`make test-v1500`, as root): the gate with the
  Warden, as a service, `varek policy check --plan`, the adapter on the demo
  agent, and with `VAREK_TEST_DEMO=1` the demo end to end.

## Other frameworks (planned)

Each is a thin shim calling the same gate. The hook named here is the one
each framework documents today; check it before building on it:

- **CrewAI**: its tool-call hooks (a hook the framework calls with each tool call). It would replace the
  v1.1 notebook `06-crewai-gemini-ast-intercept.ipynb`.
- **OpenAI Agents SDK**: tool input guardrails. The plan adapter
  `openai_agents.py` already exists; the gate completes it at run time.
- **Microsoft AutoGen / Agent Framework**: function-call middleware. It would
  replace `08-autogen-local-executor-intercept.py`.
- **LlamaIndex**: a wrapper around `FunctionTool`.
- **Google ADK**: `before_tool_callback`.
- **Hugging Face smolagents**: it would replace
  `04-huggingface-smolagents-sandbox.ipynb`.
- **Approvals through the gate**: a tool whose step a `step_up` rule decides
  would propose a v1.42 grant, and the shim would answer "held for approval".
  Today the gate answers such a step UNKNOWN.
- **An HTTP front for the gate**, for hosted agent platforms.

**MCP tools.** Where a LangChain agent's tools come from an MCP server over
HTTP, VAREK already decides each `tools/call` by the tool and its arguments at
the egress proxy (v1.31, v1.48: `docs/security/v1.48-mcp-arguments.md`). That
is the stronger form: the decision is made outside the agent's process, on the
request itself.
