# Installation

Netra runs on Linux on amd64. It is one program without other parts: no
database server, no Node, no root. A kernel of 5.7 or later is needed to hold
connections to the chosen interface without root.

## From a release

Download the archive and `SHA256SUMS` from the release page, then:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf netra-1.1.0-linux-amd64.tar.gz
cd netra-1.1.0-linux-amd64
./install-launcher.sh
```

This copies the program to `~/.local/bin/netra` and adds an icon and a menu
entry for your user. It starts nothing, and nothing runs at login. If
`~/.local/bin` is not in your `PATH`, use the full path in a terminal.

You can also run `./netra` from any directory and install nothing.

## From source

You need Go (the version in `go.mod`), Node 20.19 or later, and make:

```sh
make web build
scripts/install-launcher.sh
```

## First use

```sh
netra doctor     # looks at this computer; sends no traffic
netra open       # starts Netra in the background and opens the dashboard
netra stop       # ends it
```

A preview is refused while the hardware address of the network's gateway is
unknown, because Netra could not tell this network from another one with the
same addresses. Any ordinary use of the network, such as opening a web page,
makes it known.

**The browser shows an error for a file.** `netra open` hands the browser a
private file with a one-time link. Browsers installed as a snap or flatpak
cannot read it. Run `netra open --print` and open the printed link yourself. It
works once, within two minutes.

## Where things are

| What | Where |
|---|---|
| Program | `~/.local/bin/netra` |
| Menu entry and icon | `~/.local/share/applications/netra.desktop`, `~/.local/share/icons/hicolor/scalable/apps/netra.svg` |
| Data, settings, log | `~/.local/state/netra`, readable by you alone |

`NETRA_STATE_DIR` or `--state-dir` choose another data directory.

## Update and removal

To update, run `netra stop`, then the new release's `install-launcher.sh`.

```sh
./install-launcher.sh --uninstall
```

stops Netra and removes the program, icon and menu entry. It keeps your data.
Delete `~/.local/state/netra` yourself if you do not want it any more.
