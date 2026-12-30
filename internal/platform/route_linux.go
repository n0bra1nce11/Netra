package platform

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// Route implements Provider with an RTM_GETROUTE query, the equivalent of
// "ip route get". It honours policy routing, which /proc/net/route does not.
func (s *System) Route(ctx context.Context, target netip.Addr) (model.RouteContext, error) {
	if !target.Is4() {
		return model.RouteContext{}, errors.New("only IPv4 routes are supported")
	}
	if err := ctx.Err(); err != nil {
		return model.RouteContext{}, err
	}
	msg, err := queryRoute(target)
	if err != nil {
		return model.RouteContext{}, fmt.Errorf("route to %s: %w", target, err)
	}
	return parseRoute(msg, target,
		func(i int) (string, error) {
			f, err := net.InterfaceByIndex(i)
			if err != nil {
				return "", err
			}
			return f.Name, nil
		}, ownerOf)
}

func queryRoute(target netip.Addr) ([]byte, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	tv := syscall.Timeval{Sec: 1}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}
	const seq = 1
	size := syscall.NLMSG_HDRLEN + syscall.SizeofRtMsg + 8
	b := binary.NativeEndian.AppendUint32(nil, uint32(size))
	b = binary.NativeEndian.AppendUint16(b, syscall.RTM_GETROUTE)
	b = binary.NativeEndian.AppendUint16(b, syscall.NLM_F_REQUEST)
	b = binary.NativeEndian.AppendUint32(b, seq)
	b = binary.NativeEndian.AppendUint32(b, 0)
	b = append(b, syscall.AF_INET, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	b = binary.NativeEndian.AppendUint16(b, 8)
	b = binary.NativeEndian.AppendUint16(b, syscall.RTA_DST)
	a4 := target.As4()
	b = append(b, a4[:]...)
	if err := syscall.Sendto(fd, b, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}
	buf := make([]byte, 16<<10)
	n, from, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return nil, err
	}
	if sa, ok := from.(*syscall.SockaddrNetlink); !ok || sa.Pid != 0 {
		return nil, errors.New("the answer did not come from the kernel")
	}
	msgs, err := syscall.ParseNetlinkMessage(buf[:n])
	if err != nil {
		return nil, err
	}
	for _, m := range msgs {
		if m.Header.Seq != seq {
			continue
		}
		switch m.Header.Type {
		case syscall.NLMSG_ERROR:
			if len(m.Data) >= 4 {
				if e := int32(binary.NativeEndian.Uint32(m.Data)); e != 0 {
					return nil, syscall.Errno(-e)
				}
			}
			return nil, errors.New("the kernel gave no route")
		case syscall.RTM_NEWROUTE:
			return m.Data, nil
		}
	}
	return nil, errors.New("the kernel gave no route")
}

func ownerOf(a netip.Addr) (string, bool) {
	ifs, err := net.Interfaces()
	if err != nil {
		return "", false
	}
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, x := range addrs {
			if n, ok := x.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap() == a {
					return i.Name, true
				}
			}
		}
	}
	return "", false
}

// Next hop attributes that package syscall does not define: one of another
// address family, and an encapsulation such as MPLS.
const (
	rtaVia   = 18
	rtaEncap = 22
)

// attrs walks route attributes; it reports false for a malformed list.
func attrs(b []byte, f func(typ uint16, v []byte)) bool {
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b))
		if l < 4 || l > len(b) {
			return false
		}
		f(binary.NativeEndian.Uint16(b[2:]), b[4:l])
		b = b[min((l+3)&^3, len(b)):]
	}
	return len(b) == 0
}

func parseRoute(b []byte, target netip.Addr, name func(int) (string, error), owner func(netip.Addr) (string, bool)) (model.RouteContext, error) {
	r := model.RouteContext{Target: target}
	if len(b) < syscall.SizeofRtMsg {
		return r, errors.New("malformed route answer")
	}
	typ, oif, special := b[7], 0, false
	ok := attrs(b[syscall.SizeofRtMsg:], func(t uint16, v []byte) {
		switch {
		case t == syscall.RTA_OIF && len(v) == 4:
			oif = int(binary.NativeEndian.Uint32(v))
		case t == syscall.RTA_PREFSRC && len(v) == 4:
			r.Source = netip.AddrFrom4([4]byte(v))
		case t == syscall.RTA_GATEWAY && len(v) == 4:
			r.Gateway = netip.AddrFrom4([4]byte(v))
		case t == rtaVia || t == rtaEncap || t == syscall.RTA_MULTIPATH:
			special = true
		}
	})
	if !ok || oif == 0 {
		return r, errors.New("malformed route answer")
	}
	if special {
		return r, fmt.Errorf("the route to %s has a next hop Netra cannot verify", target)
	}
	switch typ {
	case syscall.RTN_UNICAST:
	case syscall.RTN_LOCAL:
		// The kernel sends this through loopback; name the interface that
		// holds the address instead.
		r.Local = true
		if n, ok := owner(target); ok {
			r.Interface = n
			return r, nil
		}
	default:
		return r, fmt.Errorf("%s has no usable unicast route", target)
	}
	n, err := name(oif)
	if err != nil || n == "" {
		return r, errors.New("the route's interface is gone")
	}
	r.Interface = n
	return r, nil
}

// Gateway implements Provider.
func (s *System) Gateway(_ context.Context, iface string) (netip.Addr, error) {
	b, err := os.ReadFile(s.procRoute)
	if err != nil {
		return netip.Addr{}, err
	}
	return defaultGateway(string(b), iface), nil
}

func defaultGateway(table, iface string) netip.Addr {
	for l := range strings.Lines(table) {
		f := strings.Fields(l)
		if len(f) < 8 || f[0] != iface || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		// The kernel prints the address as one native-endian word.
		if raw, err := hex.DecodeString(f[2]); err == nil && len(raw) == 4 {
			g := netip.AddrFrom4([4]byte(binary.NativeEndian.AppendUint32(nil, binary.BigEndian.Uint32(raw))))
			if !g.IsUnspecified() {
				return g
			}
		}
	}
	return netip.Addr{}
}
