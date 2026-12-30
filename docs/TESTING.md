# Testing

| Command | What it does |
|---|---|
| `make test` | all Go tests, uncached |
| `make race` | all Go tests with the race detector, uncached |
| `make vet`, `make fmt-check` | static checks |
| `make vuln` | known vulnerabilities in dependencies and the standard library |
| `make lab` | scans in an isolated network namespace, against a fixture that records every packet; needs `unshare`, `nsenter` and `ip`, not root |
| `make check` | formatting, vet, tests, race tests and the lab |

Tests never contact a host they did not create. Code that would talk to a
target receives a fake network from the test.
