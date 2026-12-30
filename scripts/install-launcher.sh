#!/bin/sh
# Installs Netra for this user: the program, an icon and a menu entry. It needs
# no root, starts nothing, and adds nothing that runs at login.
#
# usage: install-launcher.sh [path to netra]
#        install-launcher.sh --uninstall
set -eu
umask 022
fail() { echo "install-launcher: $*" >&2; exit 1; }

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
[ "$(id -u)" != 0 ] || fail "run this as the user who will use Netra, not as root"
case ${HOME:-} in
/*) ;;
*) fail "HOME is not set" ;;
esac
data=${XDG_DATA_HOME:-$HOME/.local/share}
case $data in /*) ;; *) data=$HOME/.local/share ;; esac
program=$HOME/.local/bin/netra
entry=$data/applications/netra.desktop
icon=$data/icons/hicolor/scalable/apps/netra.svg

# The paths go into the menu entry, where other characters have a meaning.
case $program$icon in
*[!A-Za-z0-9/._\ @+,:=-]*) fail "the home directory has characters a menu entry cannot hold; run the program directly instead" ;;
esac

# A file this script did not write is never run, replaced or removed. The entry
# holds the checksums of the other two.
sum() { sha256sum <"$1" | cut -d' ' -f1; }
ours() { # file
	[ -f "$1" ] && [ ! -L "$1" ] && [ -f "$entry" ] && [ ! -L "$entry" ] || return 1
	case $1 in
	"$entry") grep -q '^X-Netra-Launcher=1$' "$entry" ;;
	*) grep -q "^X-Netra-Sum-.*=$(sum "$1")\$" "$entry" ;;
	esac
}

if [ "${1:-}" = --uninstall ]; then
	[ $# = 1 ] || fail "--uninstall takes nothing else"
	ours "$entry" || fail "there is no launcher that this script installed"
	if ours "$program"; then
		"$program" stop || fail "Netra could not be stopped, so nothing was removed"
	fi
	for f in "$program" "$icon"; do
		if ours "$f"; then
			rm -f -- "$f"
		elif [ -e "$f" ] || [ -L "$f" ]; then
			echo "$f was changed after the installation, so it was left as it is."
		fi
	done
	rm -f -- "$entry"
	echo "Netra is removed. Your data stays in ${XDG_STATE_HOME:-$HOME/.local/state}/netra until you delete it."
	exit
fi
[ $# -le 1 ] || fail "usage: install-launcher.sh [path to netra] | --uninstall"

# In a release the program and the files lie beside each other; in the source
# tree they are in their own directories.
from=${1:-}
if [ -z "$from" ]; then
	for f in "$here/netra" "$here/../netra" "$here/../bin/netra"; do
		if [ -f "$f" ]; then from=$f; break; fi
	done
fi
[ -n "$from" ] && [ -f "$from" ] && [ -x "$from" ] || fail "no program found; give its path, or build it with: make web build"
pick() {
	for f in "$@"; do if [ -f "$f" ]; then echo "$f"; return; fi; done
	fail "a file of the release is missing: $1"
}
template=$(pick "$here/netra.desktop" "$here/../packaging/netra.desktop")
picture=$(pick "$here/netra.svg" "$here/../web/public/icon.svg")
"$from" version >/dev/null || fail "$from does not run on this computer"

for f in "$program" "$icon" "$entry"; do
	if { [ -e "$f" ] || [ -L "$f" ]; } && ! ours "$f"; then fail "$f exists already and is not from this script; move it away first"; fi
done

# Each file appears whole or not at all, and a running Netra keeps its program.
put() { # source, target, mode
	mkdir -p -- "$(dirname -- "$2")"
	tmp=$(mktemp "$2.XXXXXX")
	if cat -- "$1" >"$tmp" && chmod "$3" "$tmp" && mv -fT -- "$tmp" "$2"; then return; fi
	rm -f -- "$tmp"
	fail "$2 could not be written"
}
work=$(mktemp)
trap 'rm -f -- "$work" "$work.new"' EXIT
sed -e "s|@PROGRAM@|\"$program\"|" -e "s|@ICON@|$icon|" "$template" >"$work"
# If something fails half-way, the old sums still tell which files are ours.
old=$(grep '^X-Netra-Sum-' "$entry" 2>/dev/null | sort -u | tail -4) || old=
{
	echo 'X-Netra-Launcher=1'
	echo "X-Netra-Sum-Program=$(sum "$from")"
	echo "X-Netra-Sum-Icon=$(sum "$picture")"
} >>"$work"
cp -- "$work" "$work.new"
[ -z "$old" ] || echo "$old" | sed 's/^X-Netra-Sum-\(Old-\)*/X-Netra-Sum-Old-/' >>"$work"
put "$work" "$entry" 644
put "$picture" "$icon" 644
put "$from" "$program" 755
put "$work.new" "$entry" 644

socket="${NETRA_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/netra}/control.sock"
if [ -n "$old" ] && [ -S "$socket" ] && "$program" status 2>/dev/null | grep -q 'is running'; then
	echo "Netra still runs the earlier version. To use the new one: $program stop"
fi
echo "Netra is installed for this user. Start it from the menu, or with: $program open"
echo "Nothing runs until you do. Remove it with: $0 --uninstall"
