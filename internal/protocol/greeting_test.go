package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

func mysql(version string, tail int) []byte {
	p := append([]byte{10}, version...)
	p = append(p, 0)
	p = append(p, 1, 0, 0, 0)
	p = append(p, bytes.Repeat([]byte{'S'}, tail)...) // the salt: must never be kept
	return append([]byte{byte(len(p)), byte(len(p) >> 8), 0, 0}, p...)
}

func TestKnownSSHFTPAndSMTPGreetings(t *testing.T) {
	for _, c := range []struct{ raw, name, product, version string }{
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n", "ssh", "OpenSSH", "9.6p1"},
		{"SSH-2.0-dropbear_2022.83\r\n", "ssh", "dropbear", "2022.83"},
		{"SSH-1.99-Cisco-1.25\n", "ssh", "Cisco-1.25", ""},
		{"notice\r\nSSH-2.0-OpenSSH_8.0\r\n", "ssh", "OpenSSH", "8.0"},
		{"220 (vsFTPd 3.0.5)\r\n", "ftp", "vsFTPd", "3.0.5"},
		{"220 ProFTPD Server ready\r\n", "ftp", "ProFTPD", ""},
		{"220-Welcome\r\n220 FTP server ready\r\n", "ftp", "", ""},
		{"220 mail.example.test ESMTP Postfix (Debian)\r\n", "smtp", "Postfix", ""},
		{"220 mx.example.test ESMTP Exim 4.97 Tue\r\n", "smtp", "Exim", "4.97"},
		{"220 mx.example.test SMTP ready\r\n", "smtp", "", ""},
	} {
		h, err := ClassifyGreeting([]byte(c.raw))
		if err != nil || h.Name != c.name || h.Product != c.product || h.Version != c.version || h.Confidence != model.ConfidenceObserved {
			t.Errorf("%q: %+v %v", c.raw, h, err)
		}
	}
}

func TestMySQLGreeting(t *testing.T) {
	h, err := ClassifyGreeting(mysql("8.0.36", 40))
	if err != nil || h.Name != "mysql" || h.Version != "8.0.36" {
		t.Errorf("%+v %v", h, err)
	}
	h, err = ClassifyGreeting(mysql("5.5.5-10.11.6-MariaDB-0+deb12u1", 40))
	if err != nil || h.Name != "mysql" || h.Product != "MariaDB" || h.Version != "10.11.6" {
		t.Errorf("%+v %v", h, err)
	}
	// A server that refuses this client by address sends an error packet.
	e := append([]byte{255, 0x6a, 0x04}, "Host '10.0.0.2' is not allowed to connect to this MariaDB server"...)
	h, err = ClassifyGreeting(append([]byte{byte(len(e)), 0, 0, 0}, e...))
	if err != nil || h.Name != "mysql" || h.Version != "" {
		t.Errorf("%+v %v", h, err)
	}
}

func TestAmbiguousOrMalformedUnknown(t *testing.T) {
	for _, raw := range []string{"", "\x00", "220 ready\r\n", "220", "SSH-", "SSH-9\r\n", "hello\r\n", "HTTP/1.1 400 Bad Request\r\n", "+OK ready\r\n",
		string(mysql("not a version", 40)), string(mysql("8.0.36", 40)[:9]), "\xff\xff\xff\x00\x0a8.0\x00", strings.Repeat("A", 5000), "220 SMTP FTP gateway\r\n"} {
		h, err := ClassifyGreeting([]byte(raw))
		if err != nil || h.Confidence != model.ConfidenceUnknown || h.Name != "" {
			t.Errorf("%.40q: %+v %v", raw, h, err)
		}
	}
	// A port number only ever suggests.
	if h := InferFromPort(5432); h.Name != "postgresql" || h.Confidence != model.ConfidenceInferred || !strings.Contains(h.Basis, "convention") {
		t.Errorf("%+v", h)
	}
	if h := InferFromPort(54321); h.Name != "" || h.Confidence != model.ConfidenceUnknown {
		t.Errorf("%+v", h)
	}
}

// readOnly fails the test if anything is written to the connection.
type readOnly struct {
	net.Conn
	t *testing.T
}

func (c readOnly) Write(b []byte) (int, error) {
	c.t.Errorf("wrote %q to a service", b)
	return 0, io.ErrClosedPipe
}

func pipe(t *testing.T, serve func(net.Conn)) net.Conn {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err == nil {
			serve(c)
			c.Close()
		}
	}()
	var d net.Dialer
	c, err := d.DialContext(context.Background(), "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return readOnly{c, t}
}

func TestNoCredentialOrCommandWrite(t *testing.T) {
	for _, g := range []string{"220 mail.example.test ESMTP Postfix\r\n", "SSH-2.0-OpenSSH_9.6\r\n", string(mysql("8.0.36", 40)), ""} {
		c := pipe(t, func(c net.Conn) { io.WriteString(c, g); time.Sleep(50 * time.Millisecond) })
		ReadGreeting(t.Context(), c, 200*time.Millisecond)
	}
}

func TestGreetingSizeTimeout(t *testing.T) {
	c := pipe(t, func(c net.Conn) {
		for {
			if _, err := c.Write(bytes.Repeat([]byte{'x'}, 4096)); err != nil {
				return
			}
		}
	})
	if raw := ReadGreeting(t.Context(), c, 500*time.Millisecond); len(raw) > MaxGreeting {
		t.Errorf("read %d bytes", len(raw))
	}
	// A server that trickles bytes cannot extend the deadline.
	c = pipe(t, func(c net.Conn) {
		for range 100 {
			if _, err := c.Write([]byte{'x'}); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	start := time.Now()
	ReadGreeting(t.Context(), c, 300*time.Millisecond)
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %s", d)
	}
	ctx, cancel := context.WithCancel(t.Context())
	c = pipe(t, func(net.Conn) { time.Sleep(2 * time.Second) })
	time.AfterFunc(50*time.Millisecond, cancel)
	start = time.Now()
	ReadGreeting(ctx, c, 2*time.Second)
	if d := time.Since(start); d > time.Second {
		t.Errorf("cancelling took %s", d)
	}
}

func TestNoRawGreetingStored(t *testing.T) {
	const secret = "SYNTHETICs3cr3t"
	for _, raw := range []string{
		"220 mail.example.test ESMTP Postfix password=" + secret + "\r\n", "SSH-2.0-OpenSSH_9.6 " + secret + "\r\n",
		"220 FTP server, use token " + secret + "\r\n", string(mysql("8.0.36", 40)) + secret,
	} {
		h, _ := ClassifyGreeting([]byte(raw))
		b, _ := json.Marshal(h)
		if s := string(b); strings.Contains(s, secret) || strings.Contains(s, "example.test") || strings.Contains(s, "SSSS") {
			t.Errorf("greeting text kept: %s", s)
		}
	}
}

func FuzzClassifyGreeting(f *testing.F) {
	f.Add([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	f.Add([]byte("220 x ESMTP Postfix\r\n"))
	f.Add(mysql("8.0.36", 20))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := ClassifyGreeting(b)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{h.Name, h.Product, h.Version} {
			if len(s) > 64 {
				t.Fatalf("unbounded field %q", s)
			}
			for _, r := range s {
				if r < 0x20 || r > 0x7e {
					t.Fatalf("unprintable field %q", s)
				}
			}
		}
	})
}
