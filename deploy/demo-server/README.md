# The hosted VAREK demo

A web page where a visitor with an access code runs one of `varek demo`'s
three scenarios (Security Operations, Healthcare, Defense) on a real Linux
machine. The visitor watches the Warden decide each call. In Security
Operations they approve or deny the held call themselves, and at the end they
download the run's evidence and can audit it on their own machine.

Each scenario is illustrative: synthetic data, a scripted agent, no AI model.
The page says so before anything runs. The Warden, the kernel's
seccomp-BPF and seccomp user-notify, the signed log and the audit are real: it
is `varek demo`, run for the visitor.

## How it fits together

```
visitor ── HTTPS ──> Caddy (:443, Let's Encrypt, no access log)
                       └─> web.py (127.0.0.1:8080, user varek-demo, systemd-hardened)
                             │  sessions, access codes, limits, the page
                             └─ JSON over a Unix socket (0660 root:varek-demo)
                                  └─> runner.py (root)
                                        └─> varek demo <scenario> --out /srv/varek-demo/runs/<run>/out
```

* **runner.py** (root, `varek-demo-runner.service`) is the only part with
  privileges, since `varek demo` needs root. It takes three fixed requests:
  start a scenario, approve or deny a run's held call, and ping. Each request
  is checked against a fixed list: the scenario's name, a 32-hex run ID,
  `approve` or `deny`. Nothing a visitor types reaches a command line. The
  held call's IDs come from the run's own output, and the reason recorded is
  fixed ("approved by a visitor to the hosted demo"). When a run ends, the
  runner deletes the run's private signing key (`warden`), then packs the
  public evidence into `evidence.tar.gz` with `SHA256SUMS` and a
  `README.txt` that says how to audit it.
* **web.py** (`varek-demo-web.service`) runs as the unprivileged user
  `varek-demo`. Its systemd unit gives it no capabilities, a read-only
  system, and write access only to the codes folder. It serves the page,
  signs visitors in, and asks the runner for runs. A run belongs to the
  session that started it; any other session gets 404 for it.
* **codes.py** is `varek-demo-code`, which makes, lists and revokes access
  codes.
* **static/** is the page: plain HTML, CSS and JavaScript, with no outside
  scripts, fonts or trackers.

Run folders live in `/srv/varek-demo/runs`. They can't live in `/var/lib`,
`/var/log` or `/var/spool`: each scenario mounts a private tmpfs over those, so
a run's evidence folder there would vanish from the run. The runner refuses to
start with its folder under one of them.

## Access codes

A code is 16 random characters from Crockford's base32 (80 bits), written
`XXXX-XXXX-XXXX-XXXX`. When typed in, case and dashes don't matter, and O, I
and L are read as 0, 1 and 1. Only the code's SHA-256 is stored
(`/srv/varek-demo/codes/codes.json`, 0600, owned by `varek-demo`), so the
file can't be used to sign in. Each code has a number of runs and an expiry
date. A run that couldn't start, because the demo was busy, paused or out of
disk, isn't charged.

```
sudo varek-demo-code new --note "Acme, CISO"                 # 5 runs, 7 days
sudo varek-demo-code new --note "Conference" --count 20 --runs 3 --days 2
sudo varek-demo-code list                                    # ID, state, runs used, expiry, last used, note
sudo varek-demo-code revoke 3f9a1c2e                         # by the ID from list, or the code itself
```

`new` prints each code with its sign-in link (`https://DOMAIN/?code=CODE`).
The link signs the visitor in, then removes the code from the address bar. The
page sends no referrer, and Caddy keeps no access log. `list` shows the first
8 characters of each code's hash, never the code itself: a code is shown once,
when it is made.

## Limits

These are set in `/etc/varek-demo/config.json`. The defaults are in
`lib/demo_common.py`.

| setting | default | what it does |
|---|---|---|
| `max_concurrent` | 1 | runs at a time; anyone else is told it's busy, and the page retries every 15 s |
| `daily_cap` | 60 | runs per UTC day, for everyone together |
| `run_timeout_s` | 600 | a run still going after this is stopped |
| `keep_hours` | 24 | runs and their evidence are deleted after this |
| `min_free_mb` | 1024 | no new run while the disk has less free than this |
| `session_hours` | 8 | how long a sign-in lasts |
| `bad_codes_per_ip_hour` | 10 | wrong codes from one address before it waits an hour |
| `bad_codes_per_hour` | 200 | wrong codes from everyone before sign-in pauses for the hour |
| `default_runs`, `default_days` | 5, 7 | what `varek-demo-code new` gives a code |

To pause the demo at once, without stopping anything:
`sudo touch /etc/varek-demo/OFF`. A run already going finishes. The page says
the demo is paused. `sudo rm /etc/varek-demo/OFF` turns it back on.

## Setting it up

You need a fresh Ubuntu 24.04 machine with 2 vCPUs and 2 GB of memory or more,
a public address, and a DNS name pointing at it. As root, on the machine:

```
git clone https://github.com/kwdoug63/varek.git /opt/varek-src
cd /opt/varek-src
sudo deploy/demo-server/setup.sh --domain demo.example.org
sudo varek-demo-code new --note "first test"
```

`setup.sh` does the following:

1. installs the build's packages, Caddy, ufw and unattended-upgrades;
2. builds VAREK and installs it (`/opt/varek`, `/usr/local/bin/varek`);
3. runs `varek demo all` once as a check;
4. makes the `varek-demo` user and its folders;
5. installs and starts the two services;
6. points Caddy at the domain;
7. allows only SSH, HTTP and HTTPS through the firewall;
8. turns on automatic security updates.

Caddy gets the certificate on its own once the DNS record points to the
machine. Running `setup.sh` again updates what it installed and keeps the codes
and the configuration. To update, `git pull` in the checkout and run it again.

The two services log to the journal (`journalctl -u varek-demo-runner -u
varek-demo-web`). They log runs started and ended and decisions made, never a
code or a query string.

## Tests

* `python3 -m pytest -q deploy/demo-server/tests` covers the codes, the
  limits, sessions owning their runs, the origin and JSON checks, the runner's
  fixed requests and cleanup, and a whole run from sign-in to the evidence
  download. It runs in-process, with `tests/fake_varek.py` standing in for
  `varek` and no root.
* `sudo python3 deploy/demo-server/tests/real_run.py`, after
  `make -C varek/v1_4 all`, uses VAREK itself:
  * the Security Operations call is held, and approved through the web API;
  * the result is PASS;
  * the downloaded archive matches its `SHA256SUMS`, holds no private key,
    and passes `varek_audit.py`;
  * Healthcare and Defense pass.

CI runs both (`.github/workflows/warden-build.yml`, "the hosted demo
server").
