# Known limitations

**Permission.** Netra records that you say you are authorised. It cannot check it.

**Coverage**
- Only TCP over private IPv4, and only the ports in the profile. A service on
  another port, over UDP or over IPv6 is not found.
- A firewall that answers with a reset or an ICMP rejection looks like a closed
  port. One that stays silent looks like an absent host.
- What a service or page says about itself can be false. Identification is a
  hint, never a vulnerability finding.
- A web server that answers status 400 without encryption gets no finding about
  that, because many servers answer so on a port meant for encryption.
- Changes between two scans that reverse themselves are not seen.

**Networks and routes**
- The route is checked before each connection and watched during it, but the
  kernel can change it between the check and the connection. The socket stays
  bound to the approved interface, so such a connection cannot leave through
  another one.
- If the gateway's hardware address disappears from the system's table during a
  scan, the scan goes on; if it changes, the scan ends.
- A route that changes only after the last attempt of a scan is not noticed.
- A network without a gateway is told apart only by interface and addresses.
- Only the default gateway is recognised by its hardware address. If targets are
  behind another router, its IP address, the interface and the source address
  are checked, but not whether the same device still holds that IP address.
- A preview and the start of a scan are refused until the gateway's hardware
  address is known. Any ordinary use of the network makes it known. A schedule
  leaves out that turn and counts it as missed.
- Places keep records apart on the screen. They are no protection: whoever can
  open Netra can see all of them.
- A new router makes a known site look like a new network. Put it in the same
  place when Netra asks.
- Imported results name no network. They are shown in a place only if you choose
  one for them.
- Virtual interfaces of VirtualBox and VMware are recognised by name.
- Without root, kernels before 5.7 cannot bind a connection to an interface;
  Netra then refuses to scan.

**Reports**
- With names shown and addresses hidden, page titles and your own words stay,
  except for addresses and the names of hosts in the report with three or more
  characters. Anything else in
  them that points to a host stays, too, such as part of a name in your own text.
- With addresses hidden, versions with four numbers, such as 1.21.4.1, are
  hidden too, because they look like addresses. If a host or interface is named
  like an ordinary word, that word is replaced in the reason why a run ended.
- Applications are not listed for imported results, which belong to no network.
- Someone who knows the network can recognise it by its ports, services and
  times of runs.

**This computer**
- Other programs of the same user can read Netra's data, and a compromised
  browser can use its session.
- While Netra is not running, another user of this computer can listen on its
  port and show a page that looks like it. That page gets no data and no valid
  session. Always enter through `netra open` or the menu entry.
- Secrets are recognised by their names and shapes. An unusual one can be
  stored. Treat the database as private.
- Labels, history of applications and approvals are not limited in number; the
  storage limit covers all of them together.

**Launcher**
- Browsers installed as a snap or flatpak cannot read the private file with the
  launch link. Use `netra open --print`.

**Release**
- Linux on amd64 only. Release files have checksums but no signature: a checksum
  shows that a download is intact, not who made it.
