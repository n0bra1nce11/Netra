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
| `make check` | formatting, vet, tests, race tests, the lab, the dashboard and the browser tests |

Tests never contact a host they did not create. Code that would talk to a
target receives a fake network from the test.
