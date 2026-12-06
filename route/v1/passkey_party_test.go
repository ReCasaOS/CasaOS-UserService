package v1

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

func TestPasskeyParty(t *testing.T) {
	ok := []struct{ origin, rpID string }{
		{"https://nas.exemple.fr", "nas.exemple.fr"},
		{"https://NAS.Exemple.fr:8443", "nas.exemple.fr"},
		{"http://localhost:8080", "localhost"},
		{"https://localhost", "localhost"},
	}
	for _, c := range ok {
		w, rpID, err := passkeyParty(c.origin)
		if err != nil || rpID != c.rpID || w == nil {
			t.Errorf("%q: got %q, %v", c.origin, rpID, err)
			continue
		}
		if w.Config.RPID != c.rpID || w.Config.RPDisplayName != "ReCasaOS" ||
			len(w.Config.RPOrigins) != 1 || w.Config.RPOrigins[0] != c.origin {
			t.Errorf("%q: bad config %+v", c.origin, w.Config)
		}
	}
	bad := []struct{ origin, reason string }{
		{"http://nas.exemple.fr", "not_https"},
		{"https://192.168.1.10", "ip_address"},
		{"https://[::1]", "ip_address"},
		{"ftp://localhost", "not_https"},
		{"ws://localhost", "not_https"},
		{"https://user@nas.exemple.fr", "no_origin"},
		{"https://nas.exemple.fr/path", "no_origin"},
		{"https://nas.exemple.fr?x=1", "no_origin"},
		{"https://nas.exemple.fr#frag", "no_origin"},
		{"", "no_origin"},
		{"null", "no_origin"},
		{"::", "no_origin"},
	}
	for _, c := range bad {
		_, _, err := passkeyParty(c.origin)
		var ue *unavailableError
		if !errors.As(err, &ue) || ue.Reason != c.reason {
			t.Errorf("%q: got %v, want reason %s", c.origin, err, c.reason)
		}
	}
}

func TestCeremoniesAreTakenOnce(t *testing.T) {
	c := newCeremonies()
	id := c.put(webauthn.SessionData{Challenge: "x"}, "nas.exemple.fr", 7, 3)
	got, ok := c.take(id)
	if !ok || got.session.Challenge != "x" || got.rpID != "nas.exemple.fr" || got.userID != 7 || got.sessionVersion != 3 {
		t.Fatalf("first take: %+v %v", got, ok)
	}
	if _, ok := c.take(id); ok {
		t.Fatal("second take succeeded")
	}
}

func TestCeremoniesExpire(t *testing.T) {
	c := newCeremonies()
	now := time.Now()
	c.now = func() time.Time { return now }
	id := c.put(webauthn.SessionData{}, "a", 1, 0)
	now = now.Add(ceremonyTTL + time.Second)
	if _, ok := c.take(id); ok {
		t.Fatal("expired ceremony was returned")
	}
}

func TestCeremoniesAreCapped(t *testing.T) {
	c := newCeremonies()
	first := c.put(webauthn.SessionData{}, "a", 1, 0)
	for i := 0; i < maxCeremonies; i++ {
		c.put(webauthn.SessionData{}, "a", 1, 0)
	}
	if _, ok := c.take(first); ok {
		t.Fatal("oldest ceremony survived the cap")
	}
	if len(c.byID) != maxCeremonies {
		t.Fatalf("size %d", len(c.byID))
	}
}

func TestCeremoniesTakeIsRaceFree(t *testing.T) {
	c := newCeremonies()
	id := c.put(webauthn.SessionData{}, "a", 1, 0)
	var wins int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := c.take(id); ok {
				atomic.AddInt32(&wins, 1)
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d takes succeeded", wins)
	}
}
