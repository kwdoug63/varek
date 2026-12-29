# VAREK parser

Reads VAREK's events as raw logs, one OCSF 1.9.0 event a line (JSON), and
writes one UDM event for each. VAREK decides what an AI agent may do on a
Linux host, and for the tool calls of Claude Enterprise, Copilot Studio,
ChatGPT Enterprise, Gemini Enterprise and Google's Agent Gateway. Each event
is a decision, an approval, a checkpoint or an audit of a run.

## Where the lines come from

`varek export --format ocsf RUN.jsonl` writes them. Any way of getting them
to Google Security Operations works, as long as each line stays as VAREK
wrote it. VAREK can send them itself, by a webhook feed or the Chronicle API:
[the setup guide](https://soberagents.ai/google-secops.html) has the steps.

## What is mapped

| VAREK's event | UDM |
| --- | --- |
| `time` | `metadata.event_timestamp` |
| the class and activity | `metadata.event_type`, `metadata.product_event_type` |
| the run and the position in it | `metadata.product_log_id` (`RUN/POSITION`) |
| the host | `principal.hostname`, which Google also puts in `principal.asset` |
| the agent, its process | `principal.application`, `principal.process.pid` |
| who it acts for | `principal.user.userid`; name and email when an identity provider signed them in |
| the file, process, address or URL | `target.*`; Google also puts its host or address in `target.asset` |
| the tool or operation called | `target.resource.name` |
| the decision | `security_result.action`: `BLOCK`, or `ALLOW` |
| the policy line and its text | `security_result.rule_name`, `rule_id`, `summary` |
| the verdict, and whether a dry run let it through | `security_result.description` |
| everything VAREK's rules group on | `additional`, in keys that start with `varek_` |

Event types: `FILE_OPEN`, `FILE_CREATION`, `FILE_MODIFICATION`,
`FILE_DELETION`, `FILE_READ`, `PROCESS_LAUNCH`, `NETWORK_CONNECTION`,
`NETWORK_HTTP`, and `GENERIC_EVENT` for the rest.

It is the event `varek export --format secops` sends as UDM, so VAREK's
detection rules and dashboard work with both. Two fields of that event are
left out, because the raw log has them: `ocsf_event` (the whole OCSF event)
and `varek_mcp_arguments` (a tool call's arguments).

A line that isn't a JSON object is dropped, with the tag
`TAG_MALFORMED_MESSAGE`. A member the parser doesn't know is ignored, and the
event is still written.
