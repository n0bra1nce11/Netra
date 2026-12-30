// Package registry turns observations into an inventory. It never merges two
// records on a guess and never removes one: doubt is recorded instead.
package registry

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// Inventory is what is known about one network.
type Inventory struct {
	Devices   []model.Device
	Services  []model.Service
	Endpoints []model.Endpoint
}

func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err) // documented never to happen
	}
	return hex.EncodeToString(b)
}

func randomized(mac string) bool {
	m, err := net.ParseMAC(mac)
	return err == nil && len(m) == 6 && m[0]&2 != 0
}

func current(ds []model.Device, network, addr string) int {
	return slices.IndexFunc(ds, func(d model.Device) bool { return d.NetworkID == network && d.Address == addr && !d.Superseded })
}

// Apply returns the inventory after a run. Its input is not changed. Imported
// runs belong to no network and leave the inventory as it is.
func Apply(prior Inventory, run model.Run, obs []model.Observation) Inventory {
	inv := Inventory{slices.Clone(prior.Devices), slices.Clone(prior.Services), slices.Clone(prior.Endpoints)}
	if run.Source != model.SourceNative || run.NetworkID == "" {
		return inv
	}
	inv.Devices = Reconcile(inv.Devices, run.NetworkID, obs)
	at := run.FinishedAt
	for _, t := range run.Coverage.Targets {
		if t.Host == model.HostUntested {
			continue
		}
		i := current(inv.Devices, run.NetworkID, t.Address)
		if i < 0 || t.Host == model.HostUnknown || (t.Host != model.HostReachable && !askedAgain(inv, inv.Devices[i], run.Coverage)) {
			continue
		}
		inv.Devices[i].State, inv.Devices[i].LastChecked = t.Host, at
	}
	for _, o := range obs {
		i := current(inv.Devices, run.NetworkID, o.Address)
		if i < 0 || o.State != model.PortOpen {
			continue
		}
		dev, seen := inv.Devices[i].ID, o.Evidence.ObservedAt
		switch o.Kind {
		case model.KindService:
			k := slices.IndexFunc(inv.Services, func(s model.Service) bool {
				return s.DeviceID == dev && s.Port == o.Port && s.Protocol == o.Protocol && s.Address == o.Address
			})
			if k < 0 {
				inv.Services = append(inv.Services, model.Service{ID: newID(), NetworkID: run.NetworkID, DeviceID: dev, Address: o.Address, Port: o.Port, Protocol: o.Protocol, FirstSeen: seen})
				k = len(inv.Services) - 1
			}
			s := &inv.Services[k]
			s.State, s.LastSeen, s.LastRunID = model.PortOpen, seen, run.ID
			// A guess from the port number does not replace an earlier answer.
			if o.Service != nil && (o.Service.Confidence == model.ConfidenceObserved || s.Hint.Confidence != model.ConfidenceObserved) {
				s.Hint = *o.Service
			}
		case model.KindWeb:
			k := slices.IndexFunc(inv.Endpoints, func(e model.Endpoint) bool {
				return e.NetworkID == run.NetworkID && e.Scheme == o.Web.Scheme && e.Address == o.Address && e.Hostname == o.Hostname && e.Port == o.Port
			})
			if k < 0 {
				inv.Endpoints = append(inv.Endpoints, model.Endpoint{ID: newID(), NetworkID: run.NetworkID, Scheme: o.Web.Scheme, Address: o.Address,
					Hostname: o.Hostname, Port: o.Port, URL: endpointURL(o), FirstSeen: seen})
				k = len(inv.Endpoints) - 1
			}
			e := &inv.Endpoints[k]
			e.DeviceID, e.State, e.LastSeen, e.LastRunID, e.Web = dev, model.PortOpen, seen, run.ID, *o.Web
		}
	}
	cov := run.Coverage
	for k := range inv.Services {
		s := &inv.Services[k]
		if s.NetworkID != run.NetworkID || s.Protocol != "tcp" {
			continue
		}
		if i := current(inv.Devices, run.NetworkID, s.Address); i < 0 || inv.Devices[i].ID != s.DeviceID {
			s.State = model.PortUntested // another device holds the address now
			continue
		}
		if st := cov.State(s.Address, s.Port); st != model.PortUntested && st != model.PortError {
			s.State, s.LastChecked = st, at
		}
	}
	for k := range inv.Endpoints {
		e := &inv.Endpoints[k]
		st := cov.State(e.Address, e.Port)
		if e.NetworkID != run.NetworkID || st == model.PortUntested || st == model.PortError {
			continue
		}
		if st == model.PortOpen && e.LastRunID != run.ID {
			if !cov.Asked(e.Scheme, e.Address, e.Hostname, e.Port) {
				continue // the port is open, but nobody asked for the page
			}
			st = model.PortNoResponse // the port answers, this endpoint does not
		}
		e.State, e.LastChecked = st, at
	}
	return inv
}

// askedAgain reports whether a run tried a port the device is known to answer
// on, without which its silence means nothing. Devices without a known open
// port have nothing better than the run's word.
func askedAgain(inv Inventory, d model.Device, c model.Coverage) bool {
	known := false
	for _, s := range inv.Services {
		if s.DeviceID == d.ID && s.State == model.PortOpen && s.Protocol == "tcp" {
			known = true
			if c.Tested(s.Address, s.Port) {
				return true
			}
		}
	}
	return !known
}

// Holder returns the ID of the device that holds an address now, if any.
func (inv Inventory) Holder(network, addr string) string {
	if i := current(inv.Devices, network, addr); i >= 0 {
		return inv.Devices[i].ID
	}
	return ""
}

// Reconcile matches host observations of one network with known devices.
func Reconcile(prior []model.Device, network string, obs []model.Observation) []model.Device {
	out := slices.Clone(prior)
	for _, o := range obs {
		if o.Kind != model.KindHost {
			continue
		}
		seen := o.Evidence.ObservedAt
		i := current(out, network, o.Address)
		if i >= 0 && o.MAC != "" && out[i].MAC != "" && out[i].MAC != o.MAC {
			out[i].Superseded = true
			if k := slices.IndexFunc(out, func(d model.Device) bool {
				return d.NetworkID == network && d.Address == o.Address && d.MAC == o.MAC
			}); k >= 0 { // it is back
				d := &out[k]
				d.Superseded, d.State, d.LastChecked = false, o.Host, seen
				if o.Host == model.HostReachable {
					d.LastSeen = seen
				}
				continue
			}
			d := fresh(out, network, o)
			d.Uncertain = true
			d.IdentityNote = "another hardware address answered here before; this may be a different device, or the same one with a new address"
			out = append(out, d)
			continue
		}
		if i < 0 {
			out = append(out, fresh(out, network, o))
			continue
		}
		d := &out[i]
		if o.Host == model.HostReachable {
			d.LastSeen = seen
		}
		if o.Host == model.HostReachable || d.State != model.HostReachable {
			d.LastChecked, d.State = seen, o.Host
		}
		switch {
		case o.MAC == "":
			d.Uncertain, d.IdentityNote = true, "matched by IP address only"
		case d.MAC == "":
			d.MAC, d.RandomizedMAC = o.MAC, randomized(o.MAC)
		case d.IdentityNote == "matched by IP address only":
			d.Uncertain, d.IdentityNote = d.RandomizedMAC, ""
		}
	}
	return out
}

func fresh(known []model.Device, network string, o model.Observation) model.Device {
	d := model.Device{ID: newID(), NetworkID: network, Address: o.Address, MAC: o.MAC, State: o.Host, FirstSeen: o.Evidence.ObservedAt, LastChecked: o.Evidence.ObservedAt}
	if o.Host == model.HostReachable {
		d.LastSeen = o.Evidence.ObservedAt
	}
	switch {
	case o.MAC == "":
		d.Uncertain, d.IdentityNote = true, "matched by IP address only"
	case randomized(o.MAC):
		d.RandomizedMAC, d.Uncertain, d.IdentityNote = true, true, "the hardware address is locally administered and may change"
	}
	if o.MAC != "" {
		for _, k := range known {
			if k.NetworkID == network && k.MAC == o.MAC && k.Address != o.Address {
				d.PossiblyDevice = k.ID
			}
		}
	}
	return d
}

func endpointURL(o model.Observation) string {
	host := o.Hostname
	if host == "" {
		host = o.Address
	}
	if !(o.Web.Scheme == "http" && o.Port == 80) && !(o.Web.Scheme == "https" && o.Port == 443) {
		host += ":" + strconv.Itoa(int(o.Port))
	}
	return (&url.URL{Scheme: o.Web.Scheme, Host: host, Path: "/"}).String()
}

var genericTitles = []string{"", "home", "index", "login", "log in", "sign in", "welcome", "error", "dashboard", "test page", "forbidden", "not found", "unauthorized", "bad gateway", "index of /"}

func generic(t string) bool {
	t = strings.ToLower(strings.TrimSpace(t))
	if slices.Contains(genericTitles, t) || strings.HasPrefix(t, "welcome to ") || strings.Contains(t, model.RedactionMark) {
		return true
	}
	// "404 Not Found" and its like
	return len(t) >= 3 && (t[0] == '4' || t[0] == '5' || t[0] == '3') && t[1] >= '0' && t[1] <= '9' && t[2] >= '0' && t[2] <= '9'
}

// SuggestLinks names endpoints that may belong to one application. Nothing is
// linked until the user says so.
func SuggestLinks(endpoints []model.Endpoint) []model.LinkSuggestion {
	groups := map[string][]string{}
	add := func(kind, value, id string) { groups[kind+"\n"+value] = append(groups[kind+"\n"+value], id) }
	for _, e := range endpoints {
		if e.Hostname != "" {
			add("the same host name: ", e.Hostname, e.ID)
		}
		if c := e.Web.Certificate; c != nil {
			add("the same certificate: ", c.Fingerprint, e.ID)
		}
		if !generic(e.Web.Title) {
			add("the same page title: ", e.Web.Title, e.ID)
		}
	}
	out := []model.LinkSuggestion{}
	seen := map[string]bool{}
	for k, ids := range groups {
		slices.Sort(ids)
		ids = slices.Compact(ids)
		if len(ids) < 2 {
			continue
		}
		kind, value, _ := strings.Cut(k, "\n")
		if strings.HasPrefix(kind, "the same certificate") && len(value) > 16 {
			value = value[:16] + "…"
		}
		out = append(out, model.LinkSuggestion{EndpointIDs: ids, Reason: kind + value, Confidence: model.ConfidenceInferred})
	}
	slices.SortFunc(out, func(a, b model.LinkSuggestion) int { return cmp.Compare(a.Reason, b.Reason) })
	uniq := out[:0]
	for _, s := range out {
		if key := strings.Join(s.EndpointIDs, ","); !seen[key] {
			seen[key] = true
			uniq = append(uniq, s)
		}
	}
	return uniq
}
