# Architecture

Netra is one Go program. It holds the command line, the local API, the
dashboard's files and an embedded SQLite database.

```
 command line      browser
      |               |  127.0.0.1 only
      |            api, auth
      +------ app -------+          workflows; the only door to the rest
              |
   policy  jobs  schedule  registry  compare  rules  report  adapter
              |
          discovery ---- protocol   what is asked, and how answers are read
              |
          transport ---- budget     the only way out, and its one limiter
              |
          platform                  interfaces, routes, neighbours (read only)
```

`storage`, `sanitize` and `model` serve all of them.

## How a scan is held to its approval

1. **Preview.** `policy` turns the request into a plan: exact addresses, ports,
   methods, source address and limits. It opens no connection. The plan has a
   digest.
2. **Approval.** The user states to be authorised and approves that digest. The
   approval ends after a set time.
3. **Check.** Before each connection, `transport` asks `policy` again: is this
   address, port and method in the plan, is the approval still valid, and are
   the interface, source address, route and gateway still the same? Anything
   else ends the run. The socket is bound to the approved interface and source.
4. **Limits.** All scans of the process share one limiter. Only one Netra
   process per data directory scans at a time.

Tests in `internal/archtest` fail if another package gains the ability to open
connections or to start programs.

## What is asked

A TCP connection. If a port is open, Netra listens for a greeting. If none
comes, it sends one `GET /` over TLS or plain HTTP, without cookies, without
following redirects, and reads at most 64 KiB. It never sends credentials or
service commands.

## Evidence and conclusions

Observations are stored as they were made, after secrets are removed. Devices,
services and endpoints are derived from them; labels, owners and links are kept
apart, as statements of the user. A port that did not answer, was not tested or
is only guessed from its number is shown as such, and two runs are compared only
where both asked the same question.

## Decisions

| Decision | Reason |
|---|---|
| Private IPv4 only; no VPN interfaces | the scope must stay on networks the user can point at |
| No DNS queries; host names are given as name=address | an answer from DNS must not choose a target |
| Nmap results are imported, Nmap is not run | it cannot be held to the check before each connection; see [ADAPTERS](ADAPTERS.md) |
| A network is known by interface, prefix, gateway and the gateway's hardware address | the same private addresses exist in many places |
| A place is a group of networks, kept beside the records and not in them | networks can be put together or apart later without touching what was observed |
| Reports hide addresses and names by default, and then keep only text known to be harmless | reports get shared, and services say all kinds of things about themselves |
| Owner and team are texts of an application, not records of their own | they are for people to read; the history keeps earlier values |
| An application's environment is part of each link, not a record of its own | one application often runs in several environments; a list of environments would add nothing |
| Settings apply after a restart | one shared limiter holds for the whole life of the process |
| The launch link reaches the browser in a private file | other users can read command lines |
| Records are JSON documents in SQLite tables | few queries, simple migrations |
