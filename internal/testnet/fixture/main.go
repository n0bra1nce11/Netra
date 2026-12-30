// Command fixture is the other side of the test lab: services on synthetic
// addresses, and a record of every packet that reaches its interface. It runs
// only inside the lab's own network namespace and is never shipped.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
)

var (
	mu    sync.Mutex
	seen  = map[string]int{} // "proto dst:port" -> packets
	first = map[string]time.Time{}
	syns  []time.Time
)

func capture() {
	const all = 0x0300 // ETH_P_ALL in network byte order
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM, all)
	if err != nil {
		log.Fatal("capture: ", err)
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				continue
			}
			sa, ok := from.(*syscall.SockaddrLinklayer)
			if !ok || sa.Pkttype == syscall.PACKET_OUTGOING || sa.Hatype != syscall.ARPHRD_ETHER {
				continue
			}
			b, key, syn := buf[:n], "", false
			switch sa.Protocol {
			case 0x0608:
				if n < 28 || b[7] != 1 {
					continue
				}
				key = "arp " + netip.AddrFrom4([4]byte(b[24:28])).String()
			case 0x0008:
				h := int(b[0]&15) * 4
				dst := netip.AddrFrom4([4]byte(b[16:20])).String()
				key = fmt.Sprintf("ip%d %s", b[9], dst)
				if (b[9] == 6 || b[9] == 17) && n >= h+14 {
					key = fmt.Sprintf("%s %s:%d", map[byte]string{6: "tcp", 17: "udp"}[b[9]], dst, binary.BigEndian.Uint16(b[h+2:]))
					syn = b[9] == 6 && b[h+13]&0x12 == 0x02
				}
			case 0xdd86: // the kernel's own IPv6 neighbour discovery on a new link
				continue
			default:
				key = fmt.Sprintf("ether %04x", sa.Protocol)
			}
			mu.Lock()
			if seen[key]++; seen[key] == 1 {
				first[key] = time.Now()
			}
			if syn {
				syns = append(syns, time.Now())
			}
			mu.Unlock()
		}
	}()
}

func listen(addr string) net.Listener {
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		log.Fatal(err)
	}
	return l
}

func greet(addr, text string) {
	l := listen(addr)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, text)
				c.SetReadDeadline(time.Now().Add(5 * time.Second))
				if b, _ := io.ReadAll(io.LimitReader(c, 1024)); len(b) > 0 {
					mu.Lock()
					seen["WROTE TO GREETING SERVICE"]++
					mu.Unlock()
				}
			}()
		}
	}()
}

func page(title string, h map[string]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/" {
			mu.Lock()
			seen["UNEXPECTED REQUEST "+r.Method+" "+r.URL.Path]++
			mu.Unlock()
		}
		for k, v := range h {
			w.Header().Set(k, v)
		}
		fmt.Fprintf(w, "<!doctype html><title>%s</title>", title)
	})
}

func main() {
	capture()
	greet("10.77.0.5:22", "SSH-2.0-OpenSSH_9.6p1 Fixture\r\n")
	greet("10.77.0.5:25", "220 mail.example.test ESMTP Postfix\r\n")
	go http.Serve(listen("10.77.0.5:18080"), page("Build board", map[string]string{"Server": "nginx/1.25.3", "Set-Cookie": "sid=SYNTHETICs3cr3tVALUE"}))
	go http.Serve(listen("10.77.0.6:18080"), page(`<img src=x onerror=alert(1)>=1+1 token=SYNTHETICs3cr3tVALUE`, nil))
	go http.Serve(listen("10.88.0.5:18080"), page("Routed wiki", nil))

	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "expired.example.test"}, DNSNames: []string{"expired.example.test"},
		NotBefore: time.Now().AddDate(-2, 0, 0), NotAfter: time.Now().AddDate(-1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		log.Fatal(err)
	}
	s := &http.Server{Handler: page("Old portal", nil), ErrorLog: log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}}
	go s.ServeTLS(listen("10.77.0.5:18443"), "", "")

	// The control socket is in the file system, so that using it leaves no
	// trace on the network.
	ctl, err := net.Listen("unix", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	extra := map[string]net.Listener{}
	m := http.NewServeMux()
	m.HandleFunc("/trace", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		peak := 0
		for i := range syns {
			j := i
			for j < len(syns) && syns[j].Sub(syns[i]) < time.Second {
				j++
			}
			peak = max(peak, j-i)
		}
		json.NewEncoder(w).Encode(map[string]any{"seen": seen, "syns": len(syns), "peak_syn_per_second": peak})
	})
	m.HandleFunc("/reset", func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen, syns = map[string]int{}, nil
	})
	m.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		a := r.FormValue("addr")
		l := listen(a)
		mu.Lock()
		extra[a] = l
		mu.Unlock()
		go http.Serve(l, page("Dev server "+a, map[string]string{"Server": "Werkzeug/3.0"}))
	})
	m.HandleFunc("/stop", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if l := extra[r.FormValue("addr")]; l != nil {
			l.Close()
		}
	})
	fmt.Println("ready")
	log.Fatal(http.Serve(ctl, m))
}
