// Package platform reads the network state of this computer. Nothing here
// sends traffic to another host: it asks the kernel what it already knows.
package platform

import (
	"context"
	"net/netip"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// Provider is the view of the operating system the rest of Netra uses.
type Provider interface {
	// Interfaces lists the network interfaces.
	Interfaces(ctx context.Context) ([]model.Interface, error)
	// Route asks the kernel how it would reach an address.
	Route(ctx context.Context, target netip.Addr) (model.RouteContext, error)
	// Neighbors lists existing neighbour entries of an interface.
	Neighbors(ctx context.Context, iface string) ([]model.Neighbor, error)
	// Gateway returns the default gateway of an interface, if it has one.
	Gateway(ctx context.Context, iface string) (netip.Addr, error)
}
