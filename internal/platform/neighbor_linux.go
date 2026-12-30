package platform

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// Neighbour states and attributes, from linux/neighbour.h.
const (
	nudReachable = 0x02
	nudStale     = 0x04
	nudDelay     = 0x08
	nudProbe     = 0x10
	nudPermanent = 0x80
	ndaDst       = 1
	ndaLladdr    = 2
	sizeofNdMsg  = 12
)

// Neighbors implements Provider by dumping the kernel's table. It causes no
// address resolution.
func (s *System) Neighbors(ctx context.Context, iface string) ([]model.Neighbor, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	i, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	raw, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_INET)
	if err != nil {
		return nil, fmt.Errorf("read neighbour table: %w", err)
	}
	msgs, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return nil, fmt.Errorf("read neighbour table: %w", err)
	}
	var out []model.Neighbor
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWNEIGH {
			continue
		}
		if n, ok := parseNeighbor(m.Data, i.Index, iface); ok {
			out = append(out, n)
		}
	}
	return out, nil
}

func parseNeighbor(b []byte, index int, iface string) (model.Neighbor, bool) {
	n := model.Neighbor{Interface: iface}
	if len(b) < sizeofNdMsg || b[0] != syscall.AF_INET || int(int32(binary.NativeEndian.Uint32(b[4:]))) != index {
		return n, false
	}
	switch binary.NativeEndian.Uint16(b[8:]) {
	case nudReachable:
		n.State = "reachable"
	case nudPermanent:
		n.State, n.Stale = "permanent", true // set by hand: says nothing about presence
	case nudStale, nudDelay, nudProbe:
		n.State, n.Stale = "stale", true
	default: // failed, incomplete, or not a resolved neighbour
		return n, false
	}
	ok := attrs(b[sizeofNdMsg:], func(t uint16, v []byte) {
		switch {
		case t == ndaDst && len(v) == 4:
			n.Address = netip.AddrFrom4([4]byte(v))
		case t == ndaLladdr && len(v) == 6:
			n.MAC = net.HardwareAddr(v).String()
		}
	})
	return n, ok && n.Address.IsValid() && n.MAC != ""
}
