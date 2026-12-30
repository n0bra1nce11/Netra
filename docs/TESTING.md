# Testing

| Command | What it does |
|---|---|
| `make test` | all Go tests, uncached |
| `make race` | all Go tests with the race detector, uncached |
| `make vet`, `make fmt-check` | static checks |
| `make vuln` | known vulnerabilities in dependencies and the standard library |
| `make lab` | scans in an isolated network namespace, against a fixture that records every packet; needs `unshare`, `nsenter` and `ip`, not root |
| `make web-check` | the dashboard: types, lint, component tests, build, known vulnerabilities in packages |
| `make e2e` | the built program, its launcher and a real browser in the lab; `NETRA_BROWSER=/usr/bin/chromium` uses an installed Chromium |
| `make check` | formatting, vet, licence notices, tests, race tests, the lab, the dashboard and the browser tests |

Tests never contact a host they did not create. Code that would talk to a
target receives a fake network from the test.

Browser tests, the lab and measurements run in a network namespace of their own
that cannot reach any real network.

| Command | What it does |
|---|---|
| `make fuzz FUZZTIME=15m` | feeds every parser of untrusted input with generated data for that long |
| `make bench` | measures the program on synthetic data; see [BENCHMARKS](BENCHMARKS.md) |
| `make licenses-check` | the notices list exactly what is in the program |
| `make secrets` | searches files and history for credentials |
| `make release` | builds the archive twice from the commit and compares both |
| `make smoke` | installs and uses that archive in the lab as a new user would |
