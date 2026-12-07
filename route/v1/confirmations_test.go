package v1

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestConfirmationsAreTakenOnce(t *testing.T) {
	s := newConfirmations()
	id := s.put(7, 3, byPasskey)
	if len(id) != 22 { // 16 random bytes, base64url without padding
		t.Fatalf("id %q", id)
	}
	got, ok := s.take(id)
	if !ok || got.userID != 7 || got.sessionVersion != 3 || got.how != byPasskey {
		t.Fatalf("first take: %+v %v", got, ok)
	}
	if _, ok := s.take(id); ok {
		t.Fatal("second take succeeded")
	}
	if _, ok := s.take(""); ok {
		t.Fatal("an empty id was taken")
	}
	if s.put(7, 0, byRecoveryCode) == s.put(7, 0, byRecoveryCode) {
		t.Fatal("two confirmations share an id")
	}
}

func TestConfirmationsExpire(t *testing.T) {
	s := newConfirmations()
	now := time.Now()
	s.now = func() time.Time { return now }
	early, late := s.put(1, 0, byPasskey), s.put(1, 0, byPasskey)
	now = now.Add(confirmationTTL - time.Second)
	if _, ok := s.take(early); !ok {
		t.Fatal("taken away before its five minutes")
	}
	now = now.Add(time.Second)
	if _, ok := s.take(late); ok {
		t.Fatal("expired confirmation was returned")
	}
}

func TestConfirmationsAreCapped(t *testing.T) {
	s := newConfirmations()
	first, second := s.put(1, 0, byPasskey), s.put(1, 0, byPasskey)
	for i := 2; i < maxConfirmations+1; i++ { // 1001 in all
		s.put(1, 0, byPasskey)
	}
	if len(s.byID) != maxConfirmations {
		t.Fatalf("size %d", len(s.byID))
	}
	if _, ok := s.take(first); ok {
		t.Fatal("oldest confirmation survived the cap")
	}
	if _, ok := s.take(second); !ok {
		t.Fatal("the cap took more than the oldest")
	}
}

func TestConfirmationTakeIsRaceFree(t *testing.T) {
	s := newConfirmations()
	id := s.put(1, 0, byPasskey)
	var wins int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := s.take(id); ok {
				atomic.AddInt32(&wins, 1)
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d takes succeeded", wins)
	}
}
