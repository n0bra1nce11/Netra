package adapter

import (
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

type nmapPort struct {
	proto, name, product, version string
	port                          uint16
	state                         model.PortState
	probed                        bool
}

type nmapHost struct {
	addr  netip.Addr
	mac   string
	name  string
	up    bool
	end   time.Time
	ports []nmapPort
	rest  int // ports the file gives only as a number
}

type nmapDoc struct {
	start, end time.Time
	finished   bool
	hosts      []nmapHost
}

var errFormat = errors.New("the import is not valid Nmap XML")

func attrOf(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if a.Name.Local == name && a.Name.Space == "" {
			return a.Value
		}
	}
	return ""
}

func unixTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > 253402300799 { // the end of the year 9999
		return time.Time{}, errFormat
	}
	return time.Unix(n, 0).UTC(), nil
}

// parseNmap reads the elements Netra uses one token at a time. Script output,
// traces and command lines are skipped without being kept.
func parseNmap(r io.Reader, lim ImportLimits) (nmapDoc, error) {
	var doc nmapDoc
	d := xml.NewDecoder(r)
	d.CharsetReader = func(string, io.Reader) (io.Reader, error) { return nil, errFormat }
	fail := func(err error) (nmapDoc, error) {
		if errors.Is(err, ErrTooLarge) {
			return nmapDoc{}, ErrTooLarge
		}
		return nmapDoc{}, errFormat // the decoder's own message can quote the file
	}
	var path []string
	var h *nmapHost
	var p *nmapPort
	ports, done := 0, false
	seen := map[string]bool{}
	for {
		tok, err := d.Token()
		if err == io.EOF {
			if !done {
				return fail(errFormat)
			}
			return doc, nil
		}
		if err != nil {
			return fail(err)
		}
		switch e := tok.(type) {
		case xml.Directive:
			if string(e) != "DOCTYPE nmaprun" {
				return fail(errFormat)
			}
		case xml.CharData:
			if len(path) == 0 && len(strings.TrimSpace(string(e))) > 0 {
				return fail(errFormat)
			}
		case xml.StartElement:
			if done || len(path) >= lim.MaxDepth || len(e.Attr) > 64 {
				return fail(errFormat)
			}
			path = append(path, e.Name.Local)
			switch strings.Join(path, "/") {
			case "nmaprun":
				if doc.start, err = unixTime(attrOf(e, "start")); err != nil {
					return fail(err)
				}
			case "nmaprun/host":
				if len(doc.hosts) >= lim.MaxHosts {
					return fail(ErrTooLarge)
				}
				h = &nmapHost{}
				seen = map[string]bool{}
				if h.end, err = unixTime(attrOf(e, "endtime")); err != nil {
					return fail(err)
				}
			case "nmaprun/host/status":
				h.up = attrOf(e, "state") == "up"
			case "nmaprun/host/address":
				v := attrOf(e, "addr")
				switch attrOf(e, "addrtype") {
				case "ipv4", "ipv6":
					a, err := netip.ParseAddr(v)
					if err != nil || a.Zone() != "" || a.String() != v {
						return fail(errFormat)
					}
					if !h.addr.IsValid() || a.Is4() {
						h.addr = a
					}
				case "mac":
					m, err := net.ParseMAC(v)
					if err != nil || len(m) != 6 {
						return fail(errFormat)
					}
					h.mac = m.String()
				}
			case "nmaprun/host/hostnames/hostname":
				if h.name == "" {
					h.name = attrOf(e, "name")
				}
			case "nmaprun/host/ports/extraports":
				n, err := strconv.ParseUint(attrOf(e, "count"), 10, 32)
				if err != nil || h.rest+int(n) > 2*65535 { // TCP and UDP
					return fail(errFormat)
				}
				h.rest += int(n)
			case "nmaprun/host/ports/port":
				if ports++; ports > lim.MaxPorts {
					return fail(ErrTooLarge)
				}
				n, err := strconv.ParseUint(attrOf(e, "portid"), 10, 16)
				proto := attrOf(e, "protocol")
				key := proto + "/" + attrOf(e, "portid")
				if err != nil || n == 0 || (proto != "tcp" && proto != "udp") || seen[key] {
					return fail(errFormat)
				}
				seen[key] = true
				p = &nmapPort{proto: proto, port: uint16(n)}
			case "nmaprun/host/ports/port/state":
				switch attrOf(e, "state") {
				case "open":
					p.state = model.PortOpen
				case "closed":
					p.state = model.PortClosed
				case "filtered", "open|filtered", "closed|filtered", "unfiltered":
					p.state = model.PortNoResponse
				default:
					return fail(errFormat)
				}
			case "nmaprun/host/ports/port/service":
				p.name, p.product, p.version = attrOf(e, "name"), attrOf(e, "product"), attrOf(e, "version")
				if p.name == "http" && attrOf(e, "tunnel") == "ssl" {
					p.name = "https"
				}
				p.probed = attrOf(e, "method") == "probed"
			case "nmaprun/runstats/finished":
				doc.finished = attrOf(e, "exit") == "success"
				if doc.end, err = unixTime(attrOf(e, "time")); err != nil {
					return fail(err)
				}
			default:
				if path[0] != "nmaprun" {
					return fail(errFormat)
				}
			}
		case xml.EndElement:
			switch strings.Join(path, "/") {
			case "nmaprun/host":
				if !h.addr.IsValid() {
					return fail(errFormat)
				}
				doc.hosts = append(doc.hosts, *h)
			case "nmaprun/host/ports/port":
				if p.state == "" {
					return fail(errFormat)
				}
				h.ports = append(h.ports, *p)
			case "nmaprun":
				done = true
			}
			path = path[:len(path)-1]
		}
	}
}
