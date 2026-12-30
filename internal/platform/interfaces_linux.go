package platform

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// System is the Linux provider.
type System struct{ sysfs, procRoute string }

// New returns the provider for the running system.
func New() *System { return &System{sysfs: "/sys/class/net", procRoute: "/proc/net/route"} }

// Interfaces implements Provider.
func (s *System) Interfaces(context.Context) ([]model.Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	out := make([]model.Interface, 0, len(ifs))
	for _, i := range ifs {
		addrs, err := i.Addrs()
		if err != nil {
			continue // the interface went away between the two calls
		}
		out = append(out, describe(s.sysfs, i, addrs))
	}
	return out, nil
}

// ARP hardware types, from linux/if_arp.h.
const (
	arpEther    = "1"
	arpLoopback = "772"
)

func describe(sysfs string, i net.Interface, addrs []net.Addr) model.Interface {
	m := model.Interface{Name: i.Name, Index: i.Index, MAC: i.HardwareAddr.String(),
		Up: i.Flags&net.FlagUp != 0 && i.Flags&net.FlagRunning != 0, Prefixes: []netip.Prefix{}}
	private := false
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() {
			m.HasIPv6 = true
			continue
		}
		ones, _ := n.Mask.Size()
		if n.Mask != nil && len(n.Mask) == net.IPv6len && ones >= 96 {
			ones -= 96
		}
		p := netip.PrefixFrom(ip, ones)
		if !p.IsValid() {
			continue
		}
		m.Prefixes = append(m.Prefixes, p)
		private = private || ip.IsPrivate()
	}
	m.Kind = kindOf(sysfs, i)
	switch {
	case m.Kind == model.KindLoopback:
		m.Reason = "loopback interface"
	case m.Kind == model.KindTunnel:
		m.Reason = "VPN and tunnel interfaces are not supported"
	case m.Kind == model.KindUnknown:
		m.Reason = "the interface type is unknown"
	case !m.Up:
		m.Reason = "the interface is down or not connected"
	case !private:
		m.Reason = "the interface has no private IPv4 address"
	}
	m.Scannable = m.Reason == ""
	return m
}

// tunnelNames catches tunnels that present themselves as Ethernet.
var tunnelNames = []string{"tun", "tap", "wg", "ppp", "tailscale", "zt", "nordlynx", "proton", "utun", "ipsec", "vti", "gre", "sit", "ip6tnl", "cscotun", "gpd", "vpn"}

var tunnelTypes = []string{"tun", "wireguard", "vxlan", "geneve", "gretap", "ppp", "ipvlan-l3", "vti", "xfrm"}

func kindOf(sysfs string, i net.Interface) model.InterfaceKind {
	if i.Flags&net.FlagLoopback != 0 {
		return model.KindLoopback
	}
	dir := filepath.Join(sysfs, i.Name)
	typ, err := os.ReadFile(filepath.Join(dir, "type"))
	if err != nil {
		return model.KindUnknown
	}
	exists := func(n string) bool { _, err := os.Stat(filepath.Join(dir, n)); return err == nil }
	uevent, _ := os.ReadFile(filepath.Join(dir, "uevent"))
	devtype := ""
	for l := range strings.Lines(string(uevent)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "DEVTYPE="); ok {
			devtype = v
		}
	}
	switch strings.TrimSpace(string(typ)) {
	case arpLoopback:
		return model.KindLoopback
	case arpEther:
	default: // none, PPP, IPIP, GRE and the like have no Ethernet header
		return model.KindTunnel
	}
	for _, t := range tunnelTypes {
		if devtype == t {
			return model.KindTunnel
		}
	}
	if exists("tun_flags") {
		return model.KindTunnel
	}
	for _, p := range tunnelNames {
		if strings.HasPrefix(strings.ToLower(i.Name), p) {
			return model.KindTunnel
		}
	}
	switch {
	case exists("wireless") || devtype == "wlan":
		return model.KindWiFi
	case exists("bridge") || devtype == "bridge" || (!exists("device") && exists("uevent")):
		return model.KindVirtual
	}
	return model.KindEthernet
}
