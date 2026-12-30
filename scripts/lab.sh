#!/bin/sh
# Runs a command inside an isolated network lab. Needs no root: everything is
# in new user, network and mount namespaces that vanish with the command, and
# nothing in it can reach the host's networks.
#
#   lab0 10.77.0.2/24 --- 10.77.0.1 (gateway), 10.77.0.5, 10.77.0.6
#                         10.88.0.0/24 (routed behind the gateway)
#
# usage: scripts/lab.sh command [args...]
set -eu
if [ "${NETRA_IN_LAB:-}" != 1 ]; then
	cd "$(dirname "$0")/.."
	command -v unshare >/dev/null && command -v ip >/dev/null && command -v nsenter >/dev/null || {
		echo "lab: needs unshare, nsenter and ip (util-linux, iproute2)" >&2; exit 1; }
	NETRA_LAB_DIR=$(mktemp -d); export NETRA_LAB_DIR
	trap 'rm -rf "$NETRA_LAB_DIR"' EXIT
	CGO_ENABLED=0 go build -o "$NETRA_LAB_DIR/fixture" ./internal/testnet/fixture
	NETRA_IN_LAB=1 unshare --user --map-root-user --net --mount --pid --fork --kill-child --mount-proc "$0" "$@"
	exit
fi
# /sys must show this namespace's interfaces, not the host's.
mount -t sysfs sysfs /sys
# Without IPv6 the kernel sends nothing of its own on a new link, so every
# packet counted in a test is Netra's.
echo 1 >/proc/sys/net/ipv6/conf/default/disable_ipv6
ip link set lo up
unshare --net sleep infinity &
peer=$!
while [ "$(readlink /proc/$peer/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.05; done
on_peer() { nsenter --target "$peer" --net "$@"; }
ip link add lab0 type veth peer name lab1 netns "$peer"
ip addr add 10.77.0.2/24 dev lab0
ip link set lab0 address 02:00:00:00:00:02 up
on_peer ip link set lo up
on_peer ip link set lab1 address 02:00:00:00:00:01
for a in 10.77.0.1/24 10.77.0.5/24 10.77.0.6/24 10.88.0.1/24 10.88.0.5/24; do on_peer ip addr add "$a" dev lab1; done
on_peer ip link set lab1 up
ip route add default via 10.77.0.1 dev lab0
export NETRA_FIXTURE="$NETRA_LAB_DIR/ctl" NETRA_LAB_PEER="$peer"
on_peer "$NETRA_LAB_DIR/fixture" "$NETRA_FIXTURE" >"$NETRA_LAB_DIR/ready" &
until grep -q ready "$NETRA_LAB_DIR/ready" 2>/dev/null; do sleep 0.05; done
"$@"
