# Netra

Netra shows which devices, services and web applications are on the networks you
look after, what changed, and which application each address belongs to. It runs
on your own computer and sends your data nowhere.

Scan only networks you own or are authorised to assess. Netra asks you to
confirm that before each approval; it cannot check it.

## What it does

- **Approved scans only.** You see the exact addresses, ports and methods before
  anything is sent, and approve that. A changed network or route ends the scan.
- **Finds web applications on any port you include**, with title, technology and
  certificate, and tells what it observed from what it inferred.
- **An application directory.** Name an owner, team and environment for the
  addresses people always ask about.
- **Changes over time.** Compares scans only where both looked, and says
  "unknown" instead of "gone" when it did not.
- **Monitoring** while you want it, for at most as long as your approval lasts.
- **Reports** as HTML, CSV or JSON, without addresses and names unless you ask.
- **A place for each site**, so that the records of an office and a home do not mix.
- **Command line and dashboard** with the same functions.

It does not exploit, guess passwords, scan public addresses or look for
vulnerabilities.

## Start

Linux on amd64. Get the archive from the releases page, then:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf netra-1.1.0-linux-amd64.tar.gz
cd netra-1.1.0-linux-amd64
./install-launcher.sh
~/.local/bin/netra open
```

No root, no services, nothing at login. To build it yourself, see
[INSTALLATION](docs/INSTALLATION.md).

## Documentation

| | |
|---|---|
| [Installation](docs/INSTALLATION.md) | install, update, remove |
| [Command line](docs/CLI.md) | every command, settings |
| [Limitations](docs/LIMITATIONS.md) | what Netra cannot do or know |
| [Architecture](docs/ARCHITECTURE.md) | how it is built, and why |
| [Security review](docs/SECURITY_REVIEW.md), [threat verification](docs/THREAT_MODEL_VERIFICATION.md) | what was examined and found |
| [Benchmarks](docs/BENCHMARKS.md) | measured performance |
| [External scanners](docs/ADAPTERS.md), [local API](docs/API.md), [testing](docs/TESTING.md), [purpose](docs/PRODUCT.md), [roadmap](docs/ROADMAP.md) | |

## Licence

GNU General Public License, version 3 only: [LICENSE](LICENSE). The licences of
the software inside Netra are in
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

Netra was developed with the help of AI tools. The reviews mentioned in the
documentation were made by AI reviewers, not by a human auditor.
