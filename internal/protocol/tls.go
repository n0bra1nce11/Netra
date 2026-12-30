package protocol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/netip"
	"time"

	"github.com/n0bra1nce11/Netra/internal/model"
	"github.com/n0bra1nce11/Netra/internal/sanitize"
)

func (p *Prober) secure(ctx context.Context, a model.Approval, target netip.AddrPort, hostname string) (*model.Observation, error) {
	if !a.Plan.Allows(model.MethodTLS) {
		return nil, nil
	}
	c, done, err := p.open(ctx, a, target)
	if err != nil {
		return nil, err
	}
	defer done()
	// Verification is done afterwards and reported: an internal certificate
	// that fails it is an observation, not a reason to stop. Nothing secret is
	// sent over the connection. Old versions are accepted to be able to see
	// the certificates of old servers.
	t := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: hostname, MinVersion: tls.VersionTLS10, NextProtos: []string{"http/1.1"}})
	if err := t.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	name := hostname
	if name == "" {
		name = target.Addr().String()
	}
	cert, redacted := certificate(t.ConnectionState(), name, time.Now())
	if a.Plan.Allows(model.MethodHTTP) {
		if w, more, err := page(t, target, hostname, 443); err == nil {
			w.Scheme, w.Certificate = "https", cert
			return webObservation(a, target, hostname, model.MethodTLS, w, redacted || more), nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	o := NewObservation(a, model.KindService, target.Addr(), target.Port(), model.MethodTLS, model.ConfidenceObserved)
	return &o, nil
}

// recordable moves a date a certificate claims into the years that can be
// stored; the certificate itself was judged by the original.
func recordable(t time.Time) time.Time {
	first, last := time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	if t = t.UTC(); t.Before(first) {
		return first
	} else if t.After(last) {
		return last
	}
	return t
}

func certificate(s tls.ConnectionState, name string, now time.Time) (*model.Certificate, bool) {
	if len(s.PeerCertificates) == 0 {
		return nil, false
	}
	leaf := s.PeerCertificates[0]
	redacted := false
	clean := func(v string) string {
		out, cut := sanitize.RedactMetadata("certificate", v)
		redacted = redacted || cut
		return out
	}
	sum := sha256.Sum256(leaf.Raw)
	c := &model.Certificate{
		Subject: clean(leaf.Subject.CommonName), Issuer: clean(leaf.Issuer.CommonName),
		NotBefore: recordable(leaf.NotBefore), NotAfter: recordable(leaf.NotAfter),
		SelfSigned:  bytes.Equal(leaf.RawIssuer, leaf.RawSubject) && leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil,
		Expired:     now.After(leaf.NotAfter) || now.Before(leaf.NotBefore),
		NameMatches: leaf.VerifyHostname(name) == nil,
		Fingerprint: hex.EncodeToString(sum[:]),
		TLSVersion:  tls.VersionName(s.Version),
	}
	for _, n := range leaf.DNSNames {
		c.Names = append(c.Names, clean(n))
	}
	for _, ip := range leaf.IPAddresses {
		c.Names = append(c.Names, ip.String())
	}
	if len(c.Names) > model.MaxCertNames {
		c.Names = c.Names[:model.MaxCertNames]
	}
	pool := x509.NewCertPool()
	for _, x := range s.PeerCertificates[1:] {
		pool.AddCert(x)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Intermediates: pool, CurrentTime: now})
	c.Trusted = err == nil
	switch {
	case c.Expired:
		c.ValidationDetail = "outside its validity period"
	case c.SelfSigned:
		c.ValidationDetail = "self-signed"
	case err != nil:
		c.ValidationDetail = "not issued by an authority this computer trusts"
	case !c.NameMatches:
		c.ValidationDetail = "does not name this address or host"
	}
	return c, redacted
}
