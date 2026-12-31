# Command line

Every command has `--help`. These options work with all of them:

| Option | Meaning |
|---|---|
| `--json` | print JSON on standard output; progress and messages go to standard error |
| `--state-dir DIR` | use another data directory (default `NETRA_STATE_DIR`, or `netra` in `XDG_STATE_HOME`, which is `~/.local/state` if not set) |

IDs may come from the matching `list` command or from `--json` output.

| Exit code | Meaning |
|---|---|
| 0 | done |
| 1 | failed |
| 2 | the command line was wrong |
| 3 | the scope or approval does not permit it |
| 4 | a scan ended before its plan was covered |

## A first scan

```sh
netra interfaces
netra scope preview --interface eth0 --target 192.168.1.0/28
netra scope approve --interface eth0 --target 192.168.1.0/28 --name Desk --authorized
netra scan --approval ID
netra endpoint list
```

`--authorized` is your statement that you may scan these targets. Netra records
it and cannot check it.

## Look around; sends no traffic

| Command | What it does |
|---|---|
| `netra version` | version, commit and platform |
| `netra doctor` | checks this installation |
| `netra interfaces` | network interfaces, and why some cannot be used |
| `netra profile list` | profiles with their exact ports |
| `netra adapter` | what can be done with an external scanner |

## Scope and scan

| Command | What it does |
|---|---|
| `netra scope preview` | shows exactly what a scan would do; sends nothing |
| `netra scope approve` | approves that; asks with `--ask`, or takes `--authorized` |
| `netra scope list` | approvals |
| `netra scope revoke APPROVAL` | withdraws one and stops what runs under it |
| `netra scan --approval ID` | runs an approved scan; Ctrl-C ends it and keeps the partial result |
| `netra job list` | scans of the running process |
| `netra job cancel JOB` | stops one |
| `netra import FILE` | reads Nmap XML as a separate run; see [ADAPTERS](ADAPTERS.md) |

`scope preview` and `scope approve` take `--interface`, `--target`, `--exclude`,
`--host NAME=ADDRESS`, `--profile`, `--ports`, `--methods`, `--rate`,
`--concurrency`, `--time-limit`, `--routed` and `--name`. Targets are private
IPv4 addresses or CIDR blocks; Netra does not look names up. `scope approve`
also takes `--valid-for` (8 hours by default, at most 30 days), `--by` and
`--reference`.

## Results

| Command | What it does |
|---|---|
| `netra run list`, `netra run show RUN` | past runs, their coverage and evidence |
| `netra run delete RUN --yes` | deletes a run |
| `netra device list`, `netra device show DEVICE` | devices |
| `netra device label DEVICE LABEL` | your label; `--reviewed` marks it as reviewed |
| `netra service list`, `netra service show SERVICE` | services and how they were identified |
| `netra service review SERVICE` | marks it as reviewed; `--undo` takes that back |
| `netra endpoint list`, `netra endpoint show ENDPOINT` | web endpoints and certificates |
| `netra changes` | what changed between comparable runs |
| `netra findings` | what deserves a look |
| `netra ack change ID`, `netra ack finding ID` | marks one as seen |
| `netra compare BEFORE AFTER` | compares any two runs that asked the same |
| `netra baseline RUN` | reports later differences from this run; `--clear NETWORK` ends that |

After a scan, Netra compares it with the latest run of the same scope name and
profile.

Lists take `--search`, `--network`, `--limit` and `--offset`.

## Applications

| Command | What it does |
|---|---|
| `netra app list`, `netra app show APP` | your directory, and one entry with its history |
| `netra app add --name NAME` | adds one; `--owner`, `--team`, `--tag`, `--description`, `--bookmark` |
| `netra app edit APP` | changes the given fields |
| `netra app link APP ENDPOINT` | says that an endpoint belongs to it; `--environment test` |
| `netra app unlink APP ENDPOINT` | takes that back; the endpoint stays |
| `netra app suggest` | endpoints that may belong together; links nothing |
| `netra app delete APP --yes` | deletes the entry; its endpoints stay |

## Dashboard and monitoring

| Command | What it does |
|---|---|
| `netra open` | opens the dashboard, starting Netra in the background if needed |
| `netra open --print` | prints a link that works once, within two minutes |
| `netra serve` | runs in this terminal instead; `--monitor` also runs schedules |
| `netra status` | whether Netra runs, and what it does |
| `netra stop` | ends the background process, monitoring and scans |
| `netra schedule add --approval ID --every 1h` | repeats an approved scan while monitoring runs; at least 15 minutes apart |
| `netra schedule list`, `netra schedule history` | schedules, and what they did or missed |
| `netra schedule enable SCHEDULE`, `netra schedule disable SCHEDULE` | switch one on or off |
| `netra schedule delete SCHEDULE --yes` | deletes one |
| `netra monitor start`, `netra monitor status`, `netra monitor stop` | monitoring itself |

Monitoring never starts by itself. It continues after the browser is closed and,
on most systems, after you log out. It ends with `netra monitor stop`,
`netra stop` or a restart of the computer, and each schedule pauses when its
approval ends. An approval holds for 8 hours unless you say otherwise, so a
daily schedule needs one with, for example, `--valid-for 7d`.

## Reports and storage

| Command | What it does |
|---|---|
| `netra report RUN...` | HTML, CSV or JSON (`--format`) to standard output or `--output FILE` |
| `netra storage usage` | how much is stored |
| `netra storage backup FILE` | writes a copy of the database |
| `netra storage restore FILE --yes` | replaces the database; approvals in it are revoked |
| `netra storage prune --older-than 90d --yes` | deletes old runs; nothing is deleted by itself |

Reports leave out addresses, names and owners unless you add `--addresses` or
`--names`. Hosts are then called `host-1` and so on, in a random order that
differs from report to report. Of server headers, only the names and versions of
well-known software stay. Read a report before you share it.

## Networks

| Command | What it does |
|---|---|
| `netra network list` | networks you scanned, with gateway and last scan |
| `netra network name NETWORK NAME` | says what you call one; many places use the same addresses |

`--network` takes that name, or the beginning of the ID.

## Places

A place is a site, such as an office. It holds the networks scanned there and
keeps their records apart from those of other sites.

| Command | What it does |
|---|---|
| `netra place list` | places, their networks, and whether you are connected to one |
| `netra place name PLACE NAME` | changes the name |
| `netra place move NETWORK PLACE` | puts a network with all its records in another place, or in a new one |
| `netra place remove PLACE` | removes a place that holds no scans |

`netra scope approve --place Office` says where a network belongs that was not
scanned before. Without it, the new place is called by its addresses. Lists take
`--place`, and so does `netra import`.

## Settings

| Command | What it does |
|---|---|
| `netra settings list` | saved settings and their defaults |
| `netra settings set SETTING VALUE` | changes one, for example `max_addresses 512` |
| `netra settings reset SETTING` | goes back to the default |

A running Netra uses changed settings after `netra stop`. Approvals keep their
number of addresses and timeouts; a lower rate slows them down as well. The settings are in `config.json` in the data directory:

```json
{ "port": 9878, "max_addresses": 256, "max_concurrent": 32, "attempts_per_second": 20,
  "connect_timeout": "1s", "probe_timeout": "3s", "run_timeout": "10m",
  "min_interval": "15m", "max_database_bytes": 2147483648 }
```

These are the defaults. The highest accepted values are 1024 addresses, 64
connections, 50 attempts per second, 5 s, 10 s and 1 h; the interval cannot be
less than 15 minutes.
