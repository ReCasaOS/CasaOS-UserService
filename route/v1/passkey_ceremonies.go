package v1

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	ceremonyTTL   = 5 * time.Minute
	maxCeremonies = 1000
)

type ceremony struct {
	session        webauthn.SessionData
	rpID           string
	userID         int
	sessionVersion int64 // the account's at the start; a registration is finished in the same sessions
	expires        time.Time
}

// ceremonies keeps pending WebAuthn challenges in memory: single use, short
// lived, bounded. A restart drops them; the user simply starts again.
type ceremonies struct {
	mu    sync.Mutex
	byID  map[string]ceremony
	order []string // insertion order; may hold ids already taken
	now   func() time.Time
}

func newCeremonies() *ceremonies {
	return &ceremonies{byID: map[string]ceremony{}, now: time.Now}
}

var (
	registrations = newCeremonies()
	logins        = newCeremonies()
	reauths       = newCeremonies() // a signed-in owner confirming with a passkey
)

func (c *ceremonies) put(s webauthn.SessionData, rpID string, userID int, sessionVersion int64) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	id := base64.RawURLEncoding.EncodeToString(b)

	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	// Drop expired entries from the front, then the oldest while over the cap.
	for len(c.order) > 0 {
		old, live := c.byID[c.order[0]]
		if live && len(c.byID) < maxCeremonies && now.Before(old.expires) {
			break
		}
		delete(c.byID, c.order[0])
		c.order = c.order[1:]
	}
	c.byID[id] = ceremony{session: s, rpID: rpID, userID: userID, sessionVersion: sessionVersion, expires: now.Add(ceremonyTTL)}
	c.order = append(c.order, id)
	return id
}

func (c *ceremonies) take(id string) (ceremony, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.byID[id]
	delete(c.byID, id)
	if !ok || !c.now().Before(e.expires) {
		return ceremony{}, false
	}
	return e, true
}
