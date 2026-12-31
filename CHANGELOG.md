# Changelog

## 1.1.0

A dashboard that is easier to find your way in. Nothing was removed, and the
command line and stored data are the same.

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
- Changes can be searched
- The address of a web page under Services opens that page in a new tab. A link
  beside it leads to the device

## 1.0.0

First release.

- Previewed, approved and time-limited scans of private IPv4 networks
- Identification of services from their greetings, and of web applications on
  any included port, with certificates
- Inventory of devices, services and endpoints that keeps observations, guesses
  and your own statements apart
- Application directory with owners, teams, environments and history
- Comparison of runs, baselines, changes and findings
- Monitoring with schedules that run only while you want them
- Dashboard on 127.0.0.1, command line with JSON output
- Reports as HTML, CSV and JSON that hide addresses and names by default
- Import of Nmap XML
- Installer for one user without root
