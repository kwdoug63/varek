# VAREK v1.59.0 — A Data Feed and a Parser for Google Security Operations

Many security teams take logs into Google Security Operations (Google SecOps) only through a data feed. VAREK now has one. `varek export --format secops-feed` sends a run's events to a webhook feed in your own Google SecOps instance, as the OCSF lines VAREK already writes. A parser, in this repository, turns each line into the same event that `varek export --format secops` has sent since v1.46.0, so the same five detection rules and the same dashboard read both. The Warden reports 1.59.0. What it decides, its certificates, the independent checker and the grammar (1.58) are 1.58.0's. The design, its decisions and what was built are in [`docs/security/v1.59-secops-feed.md`](./docs/security/v1.59-secops-feed.md); setting it up is in [`docs/install/google-secops.md`](./docs/install/google-secops.md).

**The live run (D9): passed,** December 26, 2026, in Google's development instance. VAREK sent real runs by each of the four ways below: 5,428 events. All of them were found in Google SecOps, once each, with every field as VAREK wrote it. A feed turned off in the middle of an hour's run lost nothing, and each of the five rules raised its detection. The numbers are under Tested.

MIT · github.com/kwdoug63/varek

- **A webhook feed: `varek export --format secops-feed`.** It needs an address and two keys, and no sign-in to Google Cloud on VAREK's host. `varek secops setup` asks for all three without showing the keys, keeps them in a file only its owner can read, and offers to send one test event.
- **`logs:import`: `varek export --format secops --secops-content raw`.** The same lines, sent with a Google Cloud identity. There is no key to keep, so it also suits an organization that forbids API keys.
- **A parser: `integrations/secops/parser`.** You paste it into Google SecOps once, for a log type you name `VAREK`. Google keeps each event as VAREK wrote it, and can parse it again if the parser improves. The parser is laid out as Google's public repository of parsers asks.
- **Followed runs arrive sooner.** This is for every export with `--follow`, not only Google's (Fixed, below).

## Choosing how to send

| | What Google keeps | It needs |
|---|---|---|
| `--format secops-feed` | VAREK's OCSF events, as raw logs | The parser, an API key and the feed's secret key |
| `--format secops --secops-content raw` | The same | The parser and a Google Cloud identity |
| `--format secops`, as before | Finished UDM events, with nothing raw | A Google Cloud identity |
| `--format secops-feed --feed-content udm` | Finished UDM events, with nothing raw | A feed of the log type `UDM`, an API key and the feed's secret key |

**Use one of them for a run.** A run sent in two ways is counted twice.

## Summary

```
sudo varek secops setup
sudo varek export --format secops-feed
sudo varek export --format secops-feed --follow /var/log/varek/STREAM.log
```

**The keys (D6).** They are never on a command line, in an address, in a log or in a message. They come from `/etc/varek/secops-feed.conf`, mode 600, or from the environment. A settings file that others can read or change is refused. The feed's address must be `https`, on a Chronicle API host, and end in `:importPushLogs`. One with anything after that is refused, because Google also accepts the keys there and they would end up in logs.

**When Google refuses (D7).** The export retries what a retry can mend, and waits 30 seconds or more after a 429. A request that is too large is split. Otherwise the export stops with exit 1, says why, and names the position to resume from with `--from-position`. While a feed is turned off, Google refuses what it's sent and can't fetch it later. VAREK's own stream keeps it, and the resumed export sends it.

**When Google's answer is lost (D7).** The export sends the batch again, so nothing goes missing. If Google had taken it the first time, a feed and `--format secops` then have those events twice, with the same `metadata.product_log_id`. `logs:import` keeps one. The export ends by saying how many events that may be. The five rules count an event once by that id. The dashboard's totals count it twice.

**An accepted export means that Google has the lines, not that they were parsed (D7).** The last line says so, and the guide has a search that shows whether they were.

**The parser (D4).** It writes the event v1.46.0's export writes, with two values left out because the raw line has them: `ocsf_event` and `varek_mcp_arguments`. No rule or dashboard panel reads either. A field it doesn't know never makes it drop an event. Google doesn't support custom parsers. This one is VAREK's to maintain, and each release has the parser that goes with it.

**The log type (D3).** You make it in your own instance, and Google adds `_CUSTOM` to its name. VAREK has asked Google for a log type every customer has. The parser will be the same for it.

### Fixed

- **`--follow` held events back.** With any export that follows a run, one event waited up to 64 records and held back everything behind it, refusals too. It was the agent's own launch: the exporter waited for a result the Warden never writes for that one. With an agent that does little, a refusal could reach a SIEM only when the run ended. Each event now goes as its record comes. It had been so since v1.31.0. The events themselves are the same, byte for byte.
- **A redirect is no longer followed** by `varek export --format secops`. Python's library follows one by default, and would have sent the sign-in's token along. Nothing but Google's API should answer, so the export now stops and says so.

### What changes for a user

- **Nothing in what is decided or recorded.** Policies, rules, certificates and records are as in 1.58.0, except for the version number a record names. `tests/same_warden.py` holds the 118 files the Warden, its helpers and the checkers are built from to 1.58.0's.
- **`varek export --format secops`** works as before, apart from the redirect.
- **The door for Gemini on Google Cloud Run** (`tools/gemini-door`) is built on nginx 1.31 instead of 1.30. CI now tests the image itself. If you use the door, build and deploy it again when it suits you.
- **Security fixes for 1.57.x end with this release** ([`SECURITY.md`](./SECURITY.md)).

### Upgrading

Install 1.59.0 over 1.58.0. No policy changes, and `require warden 1.58` is still the highest. To send to Google SecOps, follow [`docs/install/google-secops.md`](./docs/install/google-secops.md): the log type, the parser, the feed or the identity, then the rules and the dashboard. If you already use `--format secops`, you can keep it. The images and charts are 1.59.0.

## Tested

- **Google's own engine ran the parser** (December 26, 2026, in Google's development instance, through the Chronicle API's `runParser`, which installs nothing). It answered all 184 sample events without an error. Its answers are in `integrations/secops/parser/google_answers.json`, and CI holds them to the parser, to the samples and to what `varek export --format secops` writes for the same events. They differ in one way: Google copies a `hostname` or `ip` into `asset`. The samples cover every class of event, dry runs, failed audits, approvals, labels, the four platforms, quotes, non-ASCII letters, a position past a billion, and text an agent chose to look like VAREK's own.
- **The parser against the export, on more events:** no difference on 19,829 events from 98 test runs, on the tests' own stand-in for Google's engine.
- **The ways to send:** a stand-in for Google, built from its published pages, gets a real run by each of them. What it received, put through the parser, is what `--format secops` sends. The tests also turn the feed off and on again, lose an answer, send a batch twice, refuse one as a duplicate, as too large and as too many, and send a redirect.
- **`--follow` before and after its fix:** the same events, byte for byte, on 85 streams with 1.2 million events.
- **No 24-hour soak (D10).** The soak looks for the Warden's memory growth and drift, and the Warden is 1.58.0's, whose soak passed on December 26, 2026.
- **The live run (D9)** (December 26, 2026, in Google's development instance, from a Google Cloud VM built from main):
  - **Four ways, 1,115 events each:** a webhook feed, `logs:import`, `events:import`, and a feed of the log type `UDM`. With four small runs for the rules, that is 4,514 events. Google took each run in 5 seconds or less. A search found all of them within 3 minutes and 20 seconds, with none lost, none there twice and no field different.
  - **An hour's run, followed:** 914 events. The feed was turned off about 10 minutes in, and on again some 6 minutes later. Google answered `HTTP 403` while it was off. The export named the position to resume from, and every event was found afterwards, once.
  - **The rules:** all five raised a detection for the run made for them, within 8 minutes of sending.
  - **The dashboard:** all eight panels drew the day's runs with the time range at 1 day. At its default of 7 days, the two panels in view had found no data, 8 and 23 minutes after the runs were sent. An hour and 38 minutes after, one click of Refresh drew all eight.
  - **The same request, twice:** Google answered `HTTP 200` both times. Of three events sent twice, a feed and `events:import` kept both copies, and `logs:import` kept one. Google's pages say that it refuses the second. The export's message about this (above) was added after the live run, and is tested on the stand-in, which now answers as Google did.
  - **Google's validation script** for its parser repository: all 184 sample events matched, "No failures found".
  - **The wait for a new parser:** Google's console called it active after a minute. A test event sent 40 minutes after it was submitted wasn't parsed. Those sent an hour and 46 minutes after it were.

## Known limits

- **The log type is one you make yourself** until Google adds `VAREK` for every customer. Google gives no date for that.
- **Google doesn't support custom parsers.** Ask VAREK for help with this one.
- **Lines sent before the parser is active** are kept but not parsed. Ask Google for a log replay. Through `logs:import`, sending them again doesn't help, because Google keeps one of two identical batches. Google says that a parser takes 15 to 30 minutes to become active. It took more than 40 in the live run, though the console already called it active. Send runs only once a test event has been found with VAREK's fields.
- **An event can be there twice** after an answer from Google was lost, or after a run was exported again. Count events by `metadata.product_log_id`, as the rules do. The dashboard doesn't.
- **Whoever has both of a feed's keys and its address** can send false events to that feed. They can't read anything. The run's own signed stream, on VAREK's host, is the evidence, and `varek audit` checks it.
- **A new event can be searched after some minutes:** up to 3 minutes and 20 seconds in the live run. The time is Google's.

Google SecOps and Google Cloud are products of Google. VAREK is made by Sober Agentic Infrastructure, Inc. Google hasn't endorsed VAREK or this parser.
