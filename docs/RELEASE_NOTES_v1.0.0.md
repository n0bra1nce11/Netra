Netra shows which devices, services and web applications are on the private
networks you look after, what changed, and which application each address
belongs to. It runs on your own computer and sends your data nowhere.

This is the first release.

## What it does

- Scans private IPv4 networks after you have seen and approved the exact
  addresses, ports and methods
- Finds web applications on any included port, with title, technology and
  certificate
- Keeps an application directory with owners, teams and environments
- Compares scans, and says "unknown" where one of them did not look
- Repeats approved scans while you want it to
- Exports HTML, CSV and JSON that hide addresses and names by default
- Offers the same functions in the dashboard and on the command line

## Install

Linux on amd64, kernel 5.7 or later. No root needed.

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf netra-1.0.0-linux-amd64.tar.gz
cd netra-1.0.0-linux-amd64
./install-launcher.sh
~/.local/bin/netra open
```

## Good to know

- Scan only networks you own or are authorised to assess. Netra records your
  statement and cannot check it.
- It finds what answers on the chosen TCP ports. No answer does not mean that
  nothing is there. A finding is not a vulnerability.
- The files have checksums but no signature.
- Browsers installed as a snap or flatpak need `netra open --print`.
- Netra was developed with the help of AI, and the reviews were made by AI
  reviewers. No human security auditor has examined this release.

More in `docs/LIMITATIONS.md` and `docs/SECURITY_REVIEW.md`.
