// Package protocol identifies services from what they say unasked, and web
// roots from one limited GET. It never logs in, queries or sends commands.
package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
)

// MaxGreeting is the most that is read of a greeting, in bytes.
const MaxGreeting = 1024

// ReadGreeting waits for a service to speak first. It writes nothing. The
// result is for classification only and is never stored.
func ReadGreeting(ctx context.Context, c net.Conn, wait time.Duration) []byte {
	deadline := time.Now().Add(wait)
	if c.SetReadDeadline(deadline) != nil {
		return nil
	}
	stop := context.AfterFunc(ctx, func() { c.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	buf := make([]byte, MaxGreeting)
	n := 0
	for n < len(buf) {
		m, err := c.Read(buf[n:])
		n += m
		if err != nil {
			break
		}
		if h, _ := ClassifyGreeting(buf[:n]); h.Name != "" {
			break
		}
		// More may follow the first bytes, but not for long.
		if d := time.Now().Add(300 * time.Millisecond); d.Before(deadline) && ctx.Err() == nil {
			c.SetReadDeadline(d)
			if ctx.Err() != nil { // the cancellation may have come in between
				break
			}
			deadline = d
		}
	}
	return buf[:n]
}

var (
	sshRE     = regexp.MustCompile(`(?m)^SSH-(?:1\.99|2\.0)-([A-Za-z0-9.+-]{1,32})(?:_([0-9][A-Za-z0-9.]{0,23}))?(?:[ _\r\n]|$)`)
	versionRE = regexp.MustCompile(`^[0-9]{1,3}(?:\.[0-9]{1,4}){1,3}[a-z]?`)
	smtpRE    = regexp.MustCompile(`\bE?SMTP\b`)
	ftpRE     = regexp.MustCompile(`(?i)\bFTP\b|ftpd`)
)

// Products are matched by name; anything else in a greeting is dropped.
var greetingProducts = map[string][]string{
	"smtp": {"Postfix", "Exim", "Sendmail", "Microsoft ESMTP MAIL Service", "OpenSMTPD", "Haraka"},
	"ftp":  {"vsFTPd", "ProFTPD", "Pure-FTPd", "FileZilla Server", "Microsoft FTP Service"},
}

func unknown(basis string) model.ServiceHint {
	return model.ServiceHint{Confidence: model.ConfidenceUnknown, Basis: basis}
}

// ClassifyGreeting names a service from its greeting. Text that fits none or
// more than one service is unknown.
func ClassifyGreeting(raw []byte) (model.ServiceHint, error) {
	if len(raw) > MaxGreeting {
		raw = raw[:MaxGreeting]
	}
	seen := func(name, product, version string) (model.ServiceHint, error) {
		return model.ServiceHint{Name: name, Product: product, Version: version, Confidence: model.ConfidenceObserved, Basis: "server greeting"}, nil
	}
	if v, ok := mysqlGreeting(raw); ok {
		product := ""
		if strings.Contains(v, "MariaDB") {
			product, v = "MariaDB", strings.TrimPrefix(v, "5.5.5-")
		}
		return seen("mysql", product, versionRE.FindString(v))
	}
	if m := sshRE.FindSubmatch(raw); m != nil {
		return seen("ssh", string(m[1]), string(m[2]))
	}
	if bytes.HasPrefix(raw, []byte("220 ")) || bytes.HasPrefix(raw, []byte("220-")) {
		text := string(raw)
		isSMTP, isFTP := smtpRE.MatchString(text), ftpRE.MatchString(text)
		if isSMTP == isFTP {
			return unknown("greeting fits no single service"), nil
		}
		name := "ftp"
		if isSMTP {
			name = "smtp"
		}
		for _, p := range greetingProducts[name] {
			if _, rest, ok := strings.Cut(text, p); ok {
				return seen(name, p, versionRE.FindString(strings.TrimLeft(rest, " /")))
			}
		}
		return seen(name, "", "")
	}
	return unknown("no recognised greeting"), nil
}

// mysqlGreeting returns the version text of a MySQL protocol greeting, or an
// empty one for the error packet a server sends to a client it refuses.
func mysqlGreeting(b []byte) (string, bool) {
	if len(b) < 8 || b[3] != 0 {
		return "", false
	}
	size := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
	p := b[4:]
	switch p[0] {
	case 10:
		v, rest, ok := bytes.Cut(p[1:], []byte{0})
		// Version, connection id, first part of the salt and a filler follow.
		if !ok || len(v) > 64 || len(rest) < 13 || size < len(v)+15 || versionRE.Find(v) == nil {
			return "", false
		}
		return string(v), true
	case 255:
		code := binary.LittleEndian.Uint16(p[1:])
		if size >= 3 && size <= MaxGreeting && code >= 1000 && code < 5000 &&
			(bytes.Contains(p, []byte("MySQL server")) || bytes.Contains(p, []byte("MariaDB server"))) {
			return "", true
		}
	}
	return "", false
}

var conventional = map[uint16]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios",
	143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 515: "printer", 548: "afp", 554: "rtsp", 587: "smtp", 631: "ipp", 636: "ldaps",
	873: "rsync", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 1883: "mqtt", 2049: "nfs", 2375: "docker", 2376: "docker", 2379: "etcd",
	3000: "http", 3306: "mysql", 3389: "rdp", 5000: "http", 5432: "postgresql", 5672: "amqp", 5900: "vnc", 5985: "winrm", 6379: "redis",
	6443: "kubernetes", 8000: "http", 8080: "http", 8443: "https", 8883: "mqtts", 9000: "http", 9092: "kafka", 9100: "printer or exporter",
	9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}

// InferFromPort suggests a service from the port number alone.
func InferFromPort(port uint16) model.ServiceHint {
	if n, ok := conventional[port]; ok {
		return model.ServiceHint{Name: n, Confidence: model.ConfidenceInferred, Basis: "port number convention only"}
	}
	return unknown("no evidence")
}

// noWebProbe lists ports on which unexpected bytes can do harm or noise: a
// raw printer port prints what it receives, and the others would log a
// protocol error. They are identified by greeting or left as inferred.
var noWebProbe = map[uint16]bool{
	21: true, 22: true, 23: true, 25: true, 53: true, 110: true, 111: true, 135: true, 139: true, 143: true, 389: true, 445: true, 465: true,
	515: true, 548: true, 554: true, 587: true, 636: true, 873: true, 993: true, 995: true, 1433: true, 1521: true, 1883: true, 2049: true,
	3306: true, 3389: true, 5432: true, 5672: true, 5900: true, 6379: true, 8883: true, 9092: true, 9100: true, 9101: true, 9102: true,
	11211: true, 27017: true,
}
