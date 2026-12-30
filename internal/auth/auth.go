// Package auth keeps the dashboard's launch tokens and sessions. They live in
// memory only: a restart ends them all.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

// Lifetimes.
const (
	TokenLife   = 2 * time.Minute
	SessionLife = 12 * time.Hour
	IdleLife    = 2 * time.Hour
)

const (
	maxTokens   = 8
	maxSessions = 16
	secretBytes = 32
)

// ErrInvalid is returned for every token that opens no session, without a
// reason.
var ErrInvalid = errors.New("the launch link is not valid any more; run netra open again")

// Session is what the browser needs to prove itself: a cookie its scripts
// cannot read and a key that cookies do not carry.
type Session struct {
	Cookie, Key string
	Expires     time.Time
}

type digest = [sha256.Size]byte

type session struct {
	key           digest
	created, used time.Time
}

// Manager issues and checks secrets. It keeps only their digests.
type Manager struct {
	now      func() time.Time
	mu       sync.Mutex
	tokens   map[digest]time.Time
	sessions map[digest]*session
}

// New returns a manager without sessions.
func New(now func() time.Time) *Manager {
	return &Manager{now: now, tokens: map[digest]time.Time{}, sessions: map[digest]*session{}}
}

func secret() string {
	b := make([]byte, secretBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err) // documented never to happen
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hash(s string) (digest, bool) {
	return sha256.Sum256([]byte(s[:min(len(s), 64)])), len(s) == base64.RawURLEncoding.EncodedLen(secretBytes)
}

func oldest[V any](m map[digest]V, at func(V) time.Time) (k digest) {
	first := true
	var t time.Time
	for d, v := range m {
		if first || at(v).Before(t) {
			k, t, first = d, at(v), false
		}
	}
	return k
}

// Issue returns a launch token that opens one session, soon.
func (m *Manager) Issue() string {
	t := secret()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.tokens) >= maxTokens {
		delete(m.tokens, oldest(m.tokens, func(t time.Time) time.Time { return t }))
	}
	h, _ := hash(t)
	m.tokens[h] = m.now()
	return t
}

// Exchange turns a launch token into a session, once.
func (m *Manager) Exchange(token string) (Session, error) {
	h, ok := hash(token)
	m.mu.Lock()
	defer m.mu.Unlock()
	issued, known := m.tokens[h]
	delete(m.tokens, h)
	now := m.now()
	if !ok || !known || now.Sub(issued) >= TokenLife {
		return Session{}, ErrInvalid
	}
	if len(m.sessions) >= maxSessions {
		delete(m.sessions, oldest(m.sessions, func(s *session) time.Time { return s.used }))
	}
	s := Session{Cookie: secret(), Key: secret(), Expires: now.Add(SessionLife)}
	c, _ := hash(s.Cookie)
	k, _ := hash(s.Key)
	m.sessions[c] = &session{key: k, created: now, used: now}
	return s, nil
}

// Validate reports whether the cookie and key belong to one live session, and
// counts as use of it.
func (m *Manager) Validate(cookie, key string) bool { return m.check(cookie, key, true) }

// Alive is Validate for a page that is merely open.
func (m *Manager) Alive(cookie, key string) bool { return m.check(cookie, key, false) }

func (m *Manager) check(cookie, key string, use bool) bool {
	c, ok1 := hash(cookie)
	k, ok2 := hash(key)
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[c]
	if s == nil || !ok1 {
		return false
	}
	now := m.now()
	if now.Sub(s.created) >= SessionLife || now.Sub(s.used) >= IdleLife {
		delete(m.sessions, c)
		return false
	}
	if !ok2 || subtle.ConstantTimeCompare(k[:], s.key[:]) != 1 {
		return false
	}
	if use {
		s.used = now
	}
	return true
}

// Revoke ends a session.
func (m *Manager) Revoke(cookie string) {
	c, _ := hash(cookie)
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, c)
}
