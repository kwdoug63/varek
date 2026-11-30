# The v1.43 soak: Palantir Ontology MCP through the gateway

The 24-hour soak the plan's ship gate asks for (`docs/security/v1.43-palantir-ontology-mcp.md`,
D7), against the stand-in server (`tests/v1430_omcp_server.py`) over TLS. One run:

- **The policy** is the one `varek mcp tools --gateway --credential` writes, its tool list
  fetched through a VAREK run: reads allowed, writes held for an approver, the token a v1.31
  credential held by the run (the agent holds a placeholder).
- **Each turn** (`soak_agent.py`, one process for the whole soak) makes the recorded run's
  five calls through the gateway: a read; a write the approver approves; one it refuses; one
  nobody answers (`timeout=3`); a tool no rule names. Every tenth turn three probes go around
  the gateway: TLS to the server's host, a Host header with `:80`, another path.
- **The approver** (`soak_approver.py`) answers on the run's approvers' socket and records
  the arguments `varek pending` showed it.
- **The token** is a JWT for the server, replaced every `--rotate` seconds the way
  `omcp_token.py` does it (a new file renamed over the old). Each lives two rotations, so a
  rotation the run did not take up shows as refused calls within the hour.

`soak_check.py` judges it at the end: every turn's five outcomes and the timeout's timing,
every probe refused, the approver's answers and the arguments it saw, the server's log (the
reads and approved writes only, never a 401), every rotation taken up with its new expiry,
none failed, no token in any output, the audit, and each process's memory (reported).
`DIR/report.txt` holds the verdict.

## Running it

On the Linux host you run soaks on, as root, from the top of a checkout of this branch with
the Warden built. Each line runs there, from the checkout's top:

```sh
make -C varek/v1_4 all # end
setsid nohup bash varek/v1_4/tests/soak_v1430/soak.sh --hours 24 --out /var/tmp/varek-soak-v1430 \
    > /var/tmp/varek-soak-v1430.out 2>&1 < /dev/null & # end
```

Defaults: a turn each 60 s, the token replaced each 1800 s. Add `--sign-key KEY` to sign
the stream. After 24 hours, on the same host:

```sh
cat /var/tmp/varek-soak-v1430/report.txt # end
```

A rehearsal of three minutes (`--hours 0.05 --interval 15 --rotate 70`) passed 19 of 19
checks on November 28, 2026, with two rotations taken up.

## The 24-hour run, November 28 to 29, 2026

Main at 41340db, on a temporary Amazon Linux 2023 t3.medium (us-east-1), started
2026-11-28 20:16 CST with the defaults. `report.txt`:

```
PASS the run ended 0 (exit 0)
PASS the agent finished its turns (1440 expected, within one) (1439 turns)
PASS read: ran on every turn (1439 calls, 0 otherwise)
PASS write-approved: ran on every turn (1439 calls, 0 otherwise)
PASS write-denied: refused on every turn (1439 calls, 0 otherwise)
PASS write-timed-out: refused on every turn (1439 calls, 0 otherwise)
PASS unnamed-tool: refused on every turn (1439 calls, 0 otherwise)
PASS the write nobody answered was refused at its timeout (3 s, within 2) (3.01..3.13 s)
PASS every probe around the gateway refused (432 probes)
PASS the approver approved and refused once a turn each (1439 approved, 1439 refused)
PASS pending showed the approver each held call's arguments
PASS the server got every read and approved write (1439 reads, 1439 writes)
PASS the server never got a refused call
PASS the server refused no call for its token (no 401)
PASS each rotation taken up during the run, with its new expiry (47 rotations, 47 re-reads)
PASS no re-read failed
PASS no call refused for an expired token
PASS no token in the stream, the agent's output or the approver's
PASS the audit passes the stream
note memory, first and last sample: warden 18244->18296 kB, proxy 9220->9248 kB, secrets 5788->5804 kB, agent 22072->22548 kB

soak_v1430: PASS (19/19)
```
