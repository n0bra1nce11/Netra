This version keeps the records of each site apart and makes the dashboard easier
to find your way in. Nothing was removed, former commands work as before, and
the safety checks are the same as in 1.0.0.

## What is new

- Each site you scan has a place of its own, such as Office or Home. Devices,
  services, applications, findings, changes, scans and schedules are shown for
  the chosen place only, and the dashboard opens at the one you are connected
  to. The first scan of a network asks for the name. All places can still be
  seen together
- A place can hold several networks, such as staff and guest Wi-Fi. Edit places
  changes names and moves networks. `netra place` and `--place` do the same on
  the command line
- The overview says where you are, whether you are connected there, what to do
  next, and what the last scan added
- A new look in the manner of a terminal: blue on black, monospaced, square and
  compact. Settings also offer the cooler colours of the night watch and a light
  theme, and a bar at the top shows a scan at work
- The overview has a map of the addresses that answered, findings by level, the
  most common open services and how complete each scan was
- The menu is grouped by what you want to do: Scan, My network and Review. Each
  page has a short description on hover, and findings and changes you have not seen are
  counted beside their names
- History is now two pages: Past scans, and Changes. Monitoring is called
  Scheduled scans, Topology is Network map and Exposure is Findings. Former
  addresses of pages still work
- A device leads to its services, web pages, findings and changes, and these
  lead back to it
- After a scan, the dashboard says how many devices answered, what changed and
  what to look at, with a link to each
- The dashboard uses the whole width of the window, with larger text
- Changes can be searched
- The address of a web page under Services opens that page in a new tab. A link
  beside it leads to the device

| Before | Now |
|---|---|
| Scans | New scan |
| History | Past scans, and Changes |
| Monitoring | Scheduled scans |
| Topology | Network map |
| Exposure | Findings |

## Update

Install it over the earlier version, then run `netra stop` and `netra open`.
Your data stays.

At the first start each network you have scanned becomes a place, called by its
name or addresses. Open the menu at the top left, then Edit places, to give them
names or to put networks of the same site together. Netra saves a copy of the
database before it changes it. Version 1.0.0 cannot open the changed database.

## Install

Linux on amd64, kernel 5.7 or later. No root needed.

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf netra-1.1.0-linux-amd64.tar.gz
cd netra-1.1.0-linux-amd64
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
  reviewers. No human security auditor has examined Netra.

More in `docs/LIMITATIONS.md` and `docs/SECURITY_REVIEW.md`.
