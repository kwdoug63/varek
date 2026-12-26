# VAREK's decisions in Google Security Operations

VAREK v1.59. The design, with its decisions (D1 to D12), is [docs/security/v1.59-secops-feed.md](../security/v1.59-secops-feed.md).

VAREK supervises an AI agent from outside it. It decides each action the agent takes that its policy covers, and records each decision in a stream that can be checked afterwards. This guide sends those records to Google Security Operations (Google SecOps). You can then search them, raise detections on them and see them on a dashboard, next to the rest of your security data.

**Checked in a live instance** on December 26, 2026: VAREK's own development instance of Google SecOps. Real runs were sent by each way in this guide, 5,428 events in all, and each was found once, with every field as VAREK wrote it. The [release notes](../../RELEASE-v1.59.0.md) have the numbers.

**What it costs you to set up:** a log type, a parser to paste in, and either a feed with two keys or a Google Cloud identity. Allow two hours, most of it waiting for Google to make the parser active.

The names of Google's settings are the ones its console showed on December 26, 2026. Google's pages use other names for some of them, and those are given in brackets: [log types](https://docs.cloud.google.com/chronicle/docs/event-processing/request-log-type), [webhook feeds](https://docs.cloud.google.com/chronicle/docs/administration/feed-management) and [parsers](https://docs.cloud.google.com/chronicle/docs/event-processing/configure-custom-parsers). Where the paths below say **SIEM Settings**, your console may say **Data Management**, as Google's pages do.

## 1. Choose how to send

| | What Google gets | It needs | Choose it when |
|---|---|---|---|
| **A webhook feed** (sections 2 to 4) | VAREK's OCSF events, as raw logs | VAREK's parser, an API key and the feed's secret key | The host has no Google Cloud identity |
| **`logs:import`** (sections 2, 3 and 5) | The same | VAREK's parser and a Google Cloud identity | The host runs on Google Cloud, or your organization forbids API keys. There is no key to keep |
| **UDM events** (section 6) | Finished events, with nothing raw kept | No parser | You want it working today, or don't want to look after a parser |

All three give the same UDM events, so the rules and the dashboard work with each. **Use one of them for a run.** A run sent in two ways is counted twice.

## 2. Make the log type

A parser belongs to a log type. Make one of your own:

1. In Google SecOps, open **Settings > SIEM Settings > Available Log Types**.
2. Click **Add New Log Type** (Create Custom Log Type).
3. For **Vendor/Product**, enter `Sober Agentic Infrastructure VAREK`. For **Log Type**, enter `VAREK`.
4. Click **Create Log Type**. Google adds `_CUSTOM`, so the log type is **`VAREK_CUSTOM`**.
5. Wait 10 minutes, as Google asks, before you use it.

## 3. Install the parser

The parser is one file, on the host at `/opt/varek/integrations/secops/parser/cbn/default_varek.conf`, and in [VAREK's repository](../../varek/v1_4/integrations/secops/parser/cbn/default_varek.conf).

1. Open **Settings > SIEM Settings > Parsers** and click **Add New Parser** (Create Parser).
2. For **Log Source**, select your `VAREK_CUSTOM` log type. If you are offered **Start with Raw Logs Only**, choose it. A new log type may show "No results found" there instead. Then click **Create**.
3. If it asks for a raw log, paste one line of `varek export --format ocsf`'s output.
4. Paste the whole file into **Parser Code** (Parser Code Terminal). Click **Show UDM Output** (Preview) and see that it makes one event, with no error.
5. Click **Validate**. On a new log type this fails with "No sample logs exist for this log type in the last 30 days", because Google has none of your logs yet. Google's way past it is to [skip the validation](https://docs.cloud.google.com/chronicle/docs/event-processing/bypass-log-validations): click **Skip log validation**, confirm, then **Submit**. For any other failure, don't skip it: ask VAREK.
6. **Wait before you send any runs.** Google says that a parser takes 15 to 30 minutes to reach all of its servers. In VAREK's live run it took more than 40, though the console called it **Active** after one. Raw logs that arrive earlier are kept, but aren't parsed. Send a test event first (section 4) and go on once it is found.

**When you update VAREK,** compare the file with the one you installed, and paste the new one if it changed. Google doesn't support custom parsers. This one is VAREK's to maintain.

## 4. Send through a webhook feed

**In Google SecOps, make the feed:**

1. Open **Settings > SIEM Settings > Feeds** and click **Add New Feed** (Add new).
2. For **Source type**, select **Webhook**. For **Log type**, select `VAREK_CUSTOM`. Click **Next**.
3. For **Split delimiter**, enter `\n`. Click **Next**, then **Add Feed** (Submit).
4. Click **Generate Secret Key** and keep it until the test event below has been found: Google shows it once.
5. Open the feed's three-dot menu, then **View feed**. On the **Details** tab, copy the whole **Endpoint Information** address. It ends in `:importPushLogs`.

**In the Google Cloud console, make the API key.** Use the project your Google SecOps instance is linked to, where the Chronicle API is enabled.

1. Open **APIs & Services > Credentials**, click **Create credentials** and choose **API key**.
2. Under **API restrictions**, restrict it to the **Chronicle API** only.

**On VAREK's host,** give it all three. It doesn't show the keys as you enter them:

```bash
sudo varek secops setup
```

It writes them to `/etc/varek/secops-feed.conf`, which only root can read, and offers to send a test event. It also prints the search that finds that event. Say yes. If the event can't be found after 10 minutes, the parser is most likely not in use yet. Wait half an hour, run the command again, and look for the new event. If that one can't be found either, see section 8.

**Send the last run:**

```bash
sudo varek export --format secops-feed
```

**Send a run as it goes,** with the path of its stream:

```bash
sudo varek export --format secops-feed --follow /var/log/varek/STREAM.log
```

Each export checks the run first. A run whose records don't hold up isn't sent. With `--follow` they are checked as they come, and the last event sent says whether the whole run passed.

## 5. Send through `logs:import`

This uses a Google Cloud identity, not keys. It needs the permission **`chronicle.logs.import`** on the instance. A custom role with only that permission is enough.

```bash
sudo varek export --format secops --secops-content raw --secops-project PROJECT --secops-customer-id CUSTOMER_ID --secops-region REGION
```

- On a Google Compute Engine VM, it signs in as the VM's service account. Elsewhere, set `GOOGLE_APPLICATION_CREDENTIALS` to a key file.
- `CUSTOMER_ID` is in **Settings > SIEM Settings > Profile**.
- `--secops-log-type` names another log type than `VAREK_CUSTOM`.
- There is no test event for this way. After installing the parser, send one short run first, and send the rest once it can be found (section 7).
- `--follow` works as in section 4.

## 6. Send UDM events, with no parser

- **With a Google Cloud identity:** section 5's command without `--secops-content raw`. The permission is `chronicle.events.import`.
- **With a webhook feed:** make section 4's feed with the log type **UDM**, then run `sudo varek secops setup --feed-content udm`.

## 7. See that it arrived

**An accepted export means that Google has the records. It doesn't mean that they were parsed.** Search for:

```
metadata.vendor_name = "Sober Agentic Infrastructure" AND metadata.product_name = "VAREK"
```

Events can take some minutes to be searchable. In the live run, 1,115 events sent at once were all found within 3 minutes and 20 seconds.

To find what VAREK refused, add `AND security_result.action = "BLOCK"`. Each event names its run, its place in the run, the policy line that decided it and the policy's SHA-256.

**Then add the detections and the dashboard.** They are in `/opt/varek/integrations/secops`, and its [README](../../varek/v1_4/integrations/secops/README.md) (sections 3 and 4) says how:

| Rule | Raises a detection for |
|---|---|
| `varek_action_refused` | An action VAREK refused |
| `varek_label_egress_refused` | A send refused while the agent held labelled data |
| `varek_audit_failed` | A run whose records don't hold up |
| `varek_approval_timeout` | An approval nobody gave in time |
| `varek_dry_run_let_through` | What a dry run let through that its policy refuses |

## 8. When something doesn't work

An export that Google stops taking ends with exit status 1. It says how many events were sent, and gives the command that sends the rest: `varek export --from-position N`, with the same options as before. VAREK's own stream stays on the host, so nothing is lost while a feed is off. But Google can't fetch what it refused: run that command once the feed is back.

| What you see | What to do |
|---|---|
| `HTTP 403` or `HTTP 400` from the feed | While a feed is off, Google answers `HTTP 403`, "The caller does not have permission". Check that the feed is enabled, that the secret key is the last one generated, and that the API key is allowed the Chronicle API. `sudo varek secops setup` takes new keys. |
| `HTTP 404` | The endpoint is wrong. Copy it again from the feed's **Details** tab. The console's own address doesn't work. |
| `HTTP 429` | Google asks to slow down. VAREK waits 30 seconds or more and tries again by itself. |
| "A redirect is not followed" | Something between the host and Google, such as a proxy, answers in Google's place. Allow the endpoint's host name directly. |
| The export is accepted, but the search finds nothing | The parser isn't in use yet, whatever the console says (section 3), or the feed has another log type. Search the raw logs for `VAREK`. If the lines are there, wait and send a new test event, then check the parser in **Settings > SIEM Settings > Parsers**. |
| The dashboard finds no data soon after a run was sent | Click **Refresh**: an opened dashboard shows its last result, which can be hours old. If it still finds nothing, set the time range to **1 day**, and refresh the longer one later. In the live run, 7 days still found nothing 23 minutes after the runs were sent, while 1 day drew. |
| Everything is counted twice | The run was sent in two ways, or exported twice. Send each run once, in one way. |
| "were sent again after Google gave no clear answer" | Nothing is missing, but those events may be there twice. Two copies have the same `metadata.product_log_id`. The rules count them once, and the dashboard twice. |

**Don't run the same export again** if it was accepted. Google answers as if all was well, but a feed and UDM events then have every event twice. `logs:import` kept one of two identical batches when we tried it. If a new parser should read old lines, ask Google for a log replay.

## 9. Keep it safe

- **What a stolen key can do:** whoever has the API key, the secret key and the endpoint can send false events to that feed. They can't read anything. The run's own stream on VAREK's host is the evidence, and `varek audit` checks it.
- **To replace the keys:** generate a new secret key in the feed, make a new API key, run `sudo varek secops setup`, then delete the old API key. The old secret key stops working when the new one is generated.
- **Where the keys are:** in `/etc/varek/secops-feed.conf`, mode 600. Instead of the file, you can set `SECOPS_FEED_URL`, `SECOPS_FEED_API_KEY` and `SECOPS_FEED_SECRET` in the environment. VAREK never puts them on a command line, in an address or in a message, and sends them to no host but the Chronicle API's.
- **What leaves the host:** what `varek export --format ocsf` holds. That is the names of files, hosts, programs and tools, the user a call was made for, and a tool call's arguments where the policy records them. If arguments may hold private data, record their hash instead (`record-args=hash`).

## 10. To remove it

Turn off the feed's **Feed Enabled** toggle or delete the feed, delete the API key, and remove the file:

```bash
sudo rm /etc/varek/secops-feed.conf
```

Google SecOps and Google Cloud are products of Google. VAREK is made by Sober Agentic Infrastructure, Inc., which is responsible for this guide and the parser. Google hasn't endorsed either.
