package auth

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct{ atomic.Int64 }

func (c *clock) now() time.Time { return time.Unix(1800000000, 0).Add(time.Duration(c.Load())) }

func TestAtomicTokenReplay(t *testing.T) {
	m := New(time.Now)
	tok := m.Issue()
	if len(tok) < 40 {
		t.Fatalf("the token has too little entropy: %d characters", len(tok))
	}
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if _, err := m.Exchange(tok); err == nil {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Errorf("one token opened %d sessions", ok.Load())
	}
}

func TestTokenExpires(t *testing.T) {
	c := &clock{}
	m := New(c.now)
	tok := m.Issue()
	c.Store(int64(TokenLife))
	if _, err := m.Exchange(tok); !errors.Is(err, ErrInvalid) {
		t.Errorf("%v", err)
	}
	for _, bad := range []string{"", "x", strings.Repeat("A", 43), strings.Repeat("A", 1<<20)} {
		if _, err := m.Exchange(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%.10q: %v", bad, err)
		}
	}
}

func TestExpiredRestartRevoked(t *testing.T) {
	c := &clock{}
	m := New(c.now)
	open := func() Session {
		s, err := m.Exchange(m.Issue())
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a, b := open(), open()
	if a.Cookie == b.Cookie || a.Key == b.Key || a.Cookie == a.Key {
		t.Fatal("secrets are shared")
	}
	if !m.Validate(a.Cookie, a.Key) || m.Validate(a.Cookie, b.Key) || m.Validate(a.Cookie, "") || m.Validate("", a.Key) || m.Validate(a.Key, a.Cookie) {
		t.Error("both halves of one session are needed")
	}
	m.Revoke(a.Cookie)
	if m.Validate(a.Cookie, a.Key) || !m.Validate(b.Cookie, b.Key) {
		t.Error("revoking hit the wrong session")
	}
	if New(c.now).Validate(b.Cookie, b.Key) {
		t.Error("a session survived a restart")
	}
	for range 6 { // used, it lasts; but not beyond its absolute end
		c.Add(int64(IdleLife) - 1)
		if !m.Validate(b.Cookie, b.Key) && c.Load() < int64(SessionLife) {
			t.Error("ended while in use")
		}
	}
	c.Store(int64(SessionLife))
	if m.Validate(b.Cookie, b.Key) {
		t.Error("outlived its end")
	}
	d := open()
	c.Add(int64(IdleLife))
	if m.Validate(d.Cookie, d.Key) {
		t.Error("an idle session stayed valid")
	}
}

func TestBounded(t *testing.T) {
	m := New(time.Now)
	first, _ := m.Exchange(m.Issue())
	for range 3 * maxSessions {
		m.Issue()
		if _, err := m.Exchange(m.Issue()); err != nil {
			t.Fatal(err)
		}
	}
	if len(m.sessions) > maxSessions || len(m.tokens) > maxTokens {
		t.Errorf("%d sessions, %d tokens", len(m.sessions), len(m.tokens))
	}
	if m.Validate(first.Cookie, first.Key) {
		t.Error("the oldest session should have made room")
	}
}

// A page left open keeps its stream, but that is not use.
func TestStreamDoesNotKeepSessionAlive(t *testing.T) {
	c := &clock{}
	m := New(c.now)
	s, err := m.Exchange(m.Issue())
	if err != nil {
		t.Fatal(err)
	}
	c.Add(int64(IdleLife) / 2)
	if !m.Alive(s.Cookie, s.Key) || m.Alive(s.Cookie, "") {
		t.Error("a live session needs both halves")
	}
	c.Add(int64(IdleLife) / 2)
	if m.Alive(s.Cookie, s.Key) {
		t.Error("looking kept the session alive")
	}
}
