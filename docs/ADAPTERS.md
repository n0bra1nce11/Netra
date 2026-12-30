# External scanners

Netra works without any external scanner. It can import the XML output of
[Nmap](https://nmap.org), which you install and run yourself; Netra neither
bundles nor starts it.

    netra import scan.xml

What an import does:

- It reads hosts, port states, and service names and versions. Script output,
  command lines and traces are skipped.
- It keeps private IPv4 addresses and says how many others it left out.
- It opens no connection and approves nothing.
- It is stored as a separate run marked `import`, with the times of the original
  scan. It never changes the live inventory and is never compared with a live
  scan: the file does not show which network it came from.
- A service Nmap looked up in its port table is marked `inferred`; one it probed
  is marked `observed`.

Limits: 32 MiB, 4096 hosts, 50 000 ports. Files with document type declarations
beyond the one Nmap writes, or with entities, are refused.

## Why Netra does not run Nmap

Before each connection, Netra checks the approval, the network and the route,
and takes a place in one shared budget. Nmap opens its own connections and has
no way to ask first. A wrapper could check the target list once at the start,
but could not stop traffic from taking a changed route in the middle of a scan.
The adapter therefore reports active scans as unavailable.
