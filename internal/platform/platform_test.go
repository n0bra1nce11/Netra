package platform

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/n0bra1nce11/Netra/internal/model"
)

func write(t *testing.T, root, name, s string) {
	t.Helper()
	p := filepath.Join(root, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInterfacesFixture(t *testing.T) {
	sys := t.TempDir()
	write(t, sys, "eth0/type", "1\n")
	write(t, sys, "wlan0/type", "1\n")
	write(t, sys, "wlan0/wireless/x", "")
	write(t, sys, "wg0/type", "65534\n")
	write(t, sys, "tap0/type", "1\n")
	write(t, sys, "tap0/tun_flags", "0x1002\n")
	write(t, sys, "ppp0/type", "512\n")
	write(t, sys, "lo/type", "772\n")
	write(t, sys, "tailscale0/type", "1\n")
	write(t, sys, "vx0/type", "1\n")
	write(t, sys, "vx0/uevent", "DEVTYPE=vxlan\n")
	write(t, sys, "br0/type", "1\n")
	write(t, sys, "br0/bridge/x", "")
	write(t, sys, "eth0/device/x", "")
	write(t, sys, "wlan0/device/x", "")
	for _, n := range []string{"corp0", "vboxnet0", "veth1"} {
		write(t, sys, n+"/type", "1\n")
	}
	up := net.FlagUp | net.FlagRunning
	addr := func(s string) []net.Addr {
		ip, n, _ := net.ParseCIDR(s)
		n.IP = ip
		return []net.Addr{n}
	}
	for _, c := range []struct {
		name  string
		flags net.Flags
		addrs []net.Addr
		kind  model.InterfaceKind
		scan  bool
		link  string
	}{
		{"eth0", up, addr("10.1.2.3/24"), model.KindEthernet, true, ""},
		{"eth0", up, addr("8.8.4.4/24"), model.KindEthernet, false, ""},
		{"eth0", up, addr("fe80::1/64"), model.KindEthernet, false, ""},
		{"eth0", 0, addr("10.1.2.3/24"), model.KindEthernet, false, ""},
		{"eth0", net.FlagUp, addr("10.1.2.3/24"), model.KindEthernet, false, ""},
		{"wlan0", up, addr("192.168.1.3/24"), model.KindWiFi, true, ""},
		{"br0", up, addr("172.17.0.1/16"), model.KindVirtual, true, "bridge"},
		{"wg0", up, addr("10.9.0.2/24"), model.KindTunnel, false, ""},
		{"tap0", up, addr("10.9.0.2/24"), model.KindTunnel, false, "tun"},
		{"ppp0", up, addr("10.9.0.2/24"), model.KindTunnel, false, ""},
		{"tailscale0", up, addr("10.9.0.2/24"), model.KindTunnel, false, ""},
		{"vx0", up, addr("10.9.0.2/24"), model.KindTunnel, false, "vxlan"},
		{"lo", up | net.FlagLoopback, addr("127.0.0.1/8"), model.KindLoopback, false, ""},
		{"gone0", up, addr("10.1.2.3/24"), model.KindUnknown, false, ""},
		{"corp0", up, addr("10.9.0.2/24"), model.KindTunnel, false, "gretap"},
		{"corp0", up, addr("10.9.0.2/24"), model.KindTunnel, false, "l2tpeth"},
		{"corp0", up, addr("10.9.0.2/24"), model.KindTunnel, false, "some-future-kind"},
		{"corp0", up, addr("10.9.0.2/24"), model.KindUnknown, false, ""},
		{"vboxnet0", up, addr("10.9.0.2/24"), model.KindVirtual, true, ""},
		{"veth1", up, addr("10.9.0.2/24"), model.KindVirtual, true, "veth"},
	} {
		got := describe(sys, net.Interface{Index: 2, Name: c.name, Flags: c.flags}, c.addrs, c.link)
		if got.Kind != c.kind || got.Scannable != c.scan || (got.Reason == "") != c.scan {
			t.Errorf("%s %v: kind %s scannable %v reason %q", c.name, c.addrs, got.Kind, got.Scannable, got.Reason)
		}
	}
}

func attr(typ uint16, v []byte) []byte {
	b := make([]byte, 4, 4+len(v)+3)
	binary.NativeEndian.PutUint16(b, uint16(4+len(v)))
	binary.NativeEndian.PutUint16(b[2:], typ)
	b = append(b, v...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func TestRouteContext(t *testing.T) {
	name := func(i int) (string, error) { return map[int]string{1: "lo", 2: "eth0"}[i], nil }
	owner := func(a netip.Addr) (string, bool) { return "eth0", a == netip.MustParseAddr("10.0.0.2") }
	idx := func(i uint32) []byte { return binary.NativeEndian.AppendUint32(nil, i) }
	hdr := func(typ byte) []byte { return []byte{2, 32, 0, 0, 254, 0, 0, typ, 0, 0, 0, 0} }

	b := append(hdr(1), attr(4, idx(2))...)
	b = append(b, attr(7, []byte{10, 0, 0, 2})...)
	b = append(b, attr(5, []byte{10, 0, 0, 1})...)
	r, err := parseRoute(b, netip.MustParseAddr("10.5.0.9"), name, owner)
	if err != nil || r.Interface != "eth0" || r.Source.String() != "10.0.0.2" || r.Gateway.String() != "10.0.0.1" || r.Direct() || r.Local {
		t.Errorf("%+v %v", r, err)
	}
	b = append(hdr(2), attr(4, idx(1))...)
	b = append(b, attr(7, []byte{10, 0, 0, 2})...)
	r, err = parseRoute(b, netip.MustParseAddr("10.0.0.2"), name, owner)
	if err != nil || !r.Local || r.Interface != "eth0" {
		t.Errorf("own address: %+v %v", r, err)
	}
	for what, typ := range map[string]uint16{"next hop of another family": 18, "encapsulation": 22} {
		b := append(append(hdr(1), attr(4, idx(2))...), attr(typ, []byte{10, 0, 0, 0})...)
		if r, err := parseRoute(b, netip.MustParseAddr("10.5.0.9"), name, owner); err == nil {
			t.Errorf("%s: accepted as %+v", what, r)
		}
	}
	for what, typ := range map[string]byte{"broadcast": 3, "multicast": 5, "blackhole": 6, "unreachable": 7, "prohibit": 8} {
		if _, err := parseRoute(append(hdr(typ), attr(4, idx(2))...), netip.MustParseAddr("10.0.0.255"), name, owner); err == nil {
			t.Errorf("%s route accepted", what)
		}
	}
	for _, bad := range [][]byte{nil, {1, 2}, append(hdr(1), 1, 0, 4, 0), append(hdr(1), 255, 0, 4, 0), hdr(1)} {
		if _, err := parseRoute(bad, netip.MustParseAddr("10.5.0.9"), name, owner); err == nil {
			t.Errorf("malformed route %v accepted", bad)
		}
	}
}

func TestNeighborStaleness(t *testing.T) {
	entry := func(state uint16, ip, mac []byte) []byte {
		b := []byte{2, 0, 0, 0}
		b = binary.NativeEndian.AppendUint32(b, 2)
		b = binary.NativeEndian.AppendUint16(b, state)
		b = append(b, 0, 1)
		b = append(b, attr(1, ip)...)
		if mac != nil {
			b = append(b, attr(2, mac)...)
		}
		return b
	}
	mac := []byte{2, 0, 0, 0, 0, 9}
	n, ok := parseNeighbor(entry(0x02, []byte{10, 0, 0, 9}, mac), 2, "eth0")
	if !ok || n.Stale || n.MAC != "02:00:00:00:00:09" || n.State != "reachable" {
		t.Errorf("reachable: %+v %v", n, ok)
	}
	n, ok = parseNeighbor(entry(0x04, []byte{10, 0, 0, 9}, mac), 2, "eth0")
	if !ok || !n.Stale || n.State != "stale" {
		t.Errorf("stale: %+v %v", n, ok)
	}
	for what, c := range map[string]struct {
		b   []byte
		idx int
	}{
		"failed":          {entry(0x20, []byte{10, 0, 0, 9}, nil), 2},
		"incomplete":      {entry(0x01, []byte{10, 0, 0, 9}, nil), 2},
		"no arp":          {entry(0x40, []byte{224, 0, 0, 1}, mac), 2},
		"other interface": {entry(0x02, []byte{10, 0, 0, 9}, mac), 3},
		"short":           {[]byte{2, 0}, 2},
	} {
		if n, ok := parseNeighbor(c.b, c.idx, "eth0"); ok {
			t.Errorf("%s entry accepted: %+v", what, n)
		}
	}
}

func TestDefaultGateway(t *testing.T) {
	const h = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	s := h + "eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\neth0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	if g := defaultGateway(s, "eth0"); g != netip.MustParseAddr("10.0.0.1") {
		t.Errorf("gateway %v", g)
	}
	if g := defaultGateway(s, "wlan0"); g.IsValid() {
		t.Errorf("gateway of another interface: %v", g)
	}
	if g := defaultGateway("garbage\nx y\n", "eth0"); g.IsValid() {
		t.Error("gateway from garbage")
	}
}

// The real provider only reads kernel state, so it is safe to run anywhere.
func TestSystemProviderReads(t *testing.T) {
	p := New()
	ifs, err := p.Interfaces(context.Background())
	if err != nil || len(ifs) == 0 {
		t.Fatalf("%v %v", ifs, err)
	}
	r, err := p.Route(context.Background(), netip.MustParseAddr("127.0.0.1"))
	if err != nil || !r.Local {
		t.Errorf("loopback route: %+v %v", r, err)
	}
	if _, err := p.Neighbors(context.Background(), ifs[0].Name); err != nil {
		t.Error(err)
	}
	if _, err := p.Route(context.Background(), netip.MustParseAddr("::1")); err == nil {
		t.Error("IPv6 route accepted")
	}
}
