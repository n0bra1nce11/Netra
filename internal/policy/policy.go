// Package policy decides what may be contacted. A plan is made without
// sending anything; an approval binds a plan to one network, one route and a
// limited time; Check is asked again before every single connection.
package policy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/n0bra1nce11/Netra/internal/config"
	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/platform"
)

// ErrDenied is wrapped by every refusal of Check and CheckNetwork. A denial
// ends the run: it means the approval no longer describes reality.
var ErrDenied = errors.New("not permitted by the approved scope")

// ErrUnconfirmed is a denial that may pass: nothing contradicts the approval,
// but the network cannot be confirmed at the moment. It wraps ErrDenied.
var ErrUnconfirmed = fmt.Errorf("%w: the gateway's hardware address is not known at the moment, so the network cannot be confirmed; use the network briefly and try again", ErrDenied)

func denied(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrDenied, fmt.Sprintf(format, a...))
}

// Approval lifetimes.
const (
	DefaultValidity = 8 * time.Hour
	MaximumValidity = 30 * 24 * time.Hour
)

// Policy evaluates scopes against the current state of the network.
type Policy struct {
	net platform.Provider
	cfg config.Config
	now func() time.Time

	revoked func(ctx context.Context, id string) (bool, error)
}

// AskRevocation makes every check ask f whether an approval was withdrawn
// since it was read. It is set once, before the policy is used.
func (p *Policy) AskRevocation(f func(ctx context.Context, id string) (bool, error)) { p.revoked = f }

// New returns a policy. now is time.Now outside tests.
func New(p platform.Provider, c config.Config, now func() time.Time) *Policy {
	return &Policy{net: p, cfg: c, now: now}
}

func digest(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic("policy: plan cannot be encoded: " + err.Error()) // only plain data types
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func planDigest(p model.Plan) string {
	p.Digest = ""
	return digest(p)
}

func approvalDigest(a model.Approval) string {
	a.Digest, a.Revoked = "", false
	return digest(a)
}

// Authorize turns a previewed plan into an approval.
func (p *Policy) Authorize(plan model.Plan, ack model.Acknowledgement) (model.Approval, error) {
	if !ack.Authorized {
		return model.Approval{}, errors.New("approval needs the statement that you are authorised to scan this scope")
	}
	if plan.Digest == "" || plan.Digest != planDigest(plan) {
		return model.Approval{}, errors.New("the plan differs from its preview; preview it again")
	}
	if ack.ValidFor == 0 {
		ack.ValidFor = DefaultValidity
	}
	if ack.ValidFor < time.Minute || ack.ValidFor > MaximumValidity {
		return model.Approval{}, fmt.Errorf("an approval lasts from one minute to %d days", MaximumValidity/(24*time.Hour))
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return model.Approval{}, err
	}
	now := p.now().UTC().Round(0)
	a := model.Approval{ID: hex.EncodeToString(id), Plan: plan.Clone(), Ack: ack, ApprovedAt: now, ExpiresAt: now.Add(ack.ValidFor)}
	a.Digest = approvalDigest(a)
	return a, nil
}

func (p *Policy) checkApproval(ctx context.Context, a model.Approval) error {
	now := p.now()
	switch {
	case !a.Ack.Authorized || a.Digest == "" || a.Digest != approvalDigest(a):
		return denied("the approval is missing or was altered")
	case a.Revoked:
		return denied("the approval was revoked")
	case now.Before(a.ApprovedAt.Add(-time.Minute)):
		return denied("the clock is before the time of approval")
	case !now.Before(a.ExpiresAt):
		return denied("the approval has expired")
	}
	if p.revoked == nil {
		return nil
	}
	switch revoked, err := p.revoked(ctx, a.ID); {
	case ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		return denied("it cannot be confirmed that the approval still stands: %v", err)
	case revoked:
		return denied("the approval was revoked")
	}
	return nil
}

// CheckNetwork verifies the approval and that this is still the network it
// was given for.
func (p *Policy) CheckNetwork(ctx context.Context, a model.Approval) error {
	return p.checkNetwork(ctx, a, false)
}

// Confirm is CheckNetwork for the start of a run: a gateway that was
// identified at approval must be identified again.
func (p *Policy) Confirm(ctx context.Context, a model.Approval) error {
	return p.checkNetwork(ctx, a, true)
}

func (p *Policy) checkNetwork(ctx context.Context, a model.Approval, confirm bool) error {
	if err := p.checkApproval(ctx, a); err != nil {
		return err
	}
	cur, src, err := p.identity(ctx, a.Plan.Network.Interface)
	if err != nil {
		return denied("the approved interface is not usable: %v", err)
	}
	was := a.Plan.Network
	unconfirmed := cur.GatewayMAC == "" && was.GatewayMAC != ""
	// A neighbour entry can be evicted in the middle of a run while the
	// network stays the same, so there only two known and different gateway
	// addresses are a contradiction.
	if cur.GatewayMAC == "" || was.GatewayMAC == "" {
		cur.GatewayMAC, was.GatewayMAC = "", ""
	}
	if cur != was {
		return denied("the network changed since the approval")
	}
	if !allLocal(a.Plan) && !slices.Contains(src, a.Plan.Source) {
		return denied("this computer's address changed since the approval")
	}
	if confirm && unconfirmed {
		return ErrUnconfirmed
	}
	return nil
}

// Check verifies that one connection is inside the approval, now.
func (p *Policy) Check(ctx context.Context, a model.Approval, target netip.AddrPort) error {
	if err := p.CheckNetwork(ctx, a); err != nil {
		return err
	}
	if !privateIPv4(target.Addr()) {
		return denied("%s is not a private IPv4 address", target.Addr())
	}
	if !slices.Contains(a.Plan.Ports, target.Port()) {
		return denied("port %d is not in the plan", target.Port())
	}
	i, ok := slices.BinarySearchFunc(a.Plan.Targets, target.Addr(), func(t model.PlannedTarget, x netip.Addr) int { return t.Address.Compare(x) })
	if !ok {
		return denied("%s is not in the plan", target.Addr())
	}
	t := a.Plan.Targets[i]
	r, err := p.net.Route(ctx, target.Addr())
	if err != nil {
		return denied("no route to %s: %v", target.Addr(), err)
	}
	want := a.Plan.Source
	if t.Local {
		want = t.Address
	}
	if r.Interface != a.Plan.Network.Interface || r.Source != want || r.Gateway != t.Gateway || r.Local != t.Local {
		return denied("the route to %s changed since the approval", target.Addr())
	}
	return nil
}

// identity returns the current identity of the network behind an interface
// and this computer's private addresses on it.
func (p *Policy) identity(ctx context.Context, name string) (model.NetworkIdentity, []netip.Addr, error) {
	var id model.NetworkIdentity
	if name == "" {
		return id, nil, errors.New("no interface chosen")
	}
	ifs, err := p.net.Interfaces(ctx)
	if err != nil {
		return id, nil, err
	}
	k := slices.IndexFunc(ifs, func(i model.Interface) bool { return i.Name == name })
	if k < 0 {
		return id, nil, fmt.Errorf("interface %s does not exist", name)
	}
	i := ifs[k]
	if !i.Scannable {
		return id, nil, fmt.Errorf("interface %s cannot be used: %s", name, i.Reason)
	}
	id = model.NetworkIdentity{Interface: i.Name, InterfaceIndex: i.Index, InterfaceMAC: i.MAC}
	var src []netip.Addr
	for _, x := range i.Prefixes {
		if privateIPv4(x.Addr()) {
			src = append(src, x.Addr())
			if id.Prefix != "" {
				id.Prefix += " "
			}
			id.Prefix += x.Masked().String()
		}
	}
	if len(src) == 0 {
		return id, nil, fmt.Errorf("interface %s has no private IPv4 address", name)
	}
	g, err := p.net.Gateway(ctx, name)
	if err != nil {
		return id, nil, err
	}
	if g.IsValid() {
		id.Gateway = g.String()
		ns, err := p.net.Neighbors(ctx, name)
		if err != nil {
			return id, nil, err
		}
		for _, n := range ns {
			if n.Address == g {
				id.GatewayMAC = n.MAC
			}
		}
	}
	return id, src, nil
}

// Here tells which networks this computer is on now. It reads the kernel's
// tables and sends nothing.
func (p *Policy) Here(ctx context.Context) ([]model.Here, error) {
	ifs, err := p.net.Interfaces(ctx)
	if err != nil {
		return nil, err
	}
	out := []model.Here{}
	for _, i := range ifs {
		if !i.Scannable {
			continue
		}
		id, _, err := p.identity(ctx, i.Name)
		if err != nil {
			continue // not a network that could be scanned
		}
		h := model.Here{Identity: id}
		if id.Gateway == "" || id.GatewayMAC != "" {
			h.NetworkID = networkID(id)
		}
		out = append(out, h)
	}
	return out, nil
}

// networkID names a network for grouping records. The interface is left out:
// the same network can be reached through more than one. Without a gateway the
// interface is all there is to tell two networks apart.
func networkID(n model.NetworkIdentity) string {
	if n.Gateway == "" {
		return digest([]string{n.Prefix, n.Interface, n.InterfaceMAC})[:16]
	}
	return digest([]string{n.Prefix, n.Gateway, n.GatewayMAC})[:16]
}

var private = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
}

func privateIPv4(a netip.Addr) bool {
	return a.Is4() && slices.ContainsFunc(private, func(p netip.Prefix) bool { return p.Contains(a) })
}

func allLocal(p model.Plan) bool {
	return !slices.ContainsFunc(p.Targets, func(t model.PlannedTarget) bool { return !t.Local })
}
