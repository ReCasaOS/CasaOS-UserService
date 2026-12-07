package v1

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/utils/common_err"
	"github.com/ReCasaOS/CasaOS-UserService/common"
	model2 "github.com/ReCasaOS/CasaOS-UserService/service/model"
)

const (
	confirmationTTL  = 5 * time.Minute
	maxConfirmations = 1000

	byPasskey      = "passkey"
	byRecoveryCode = "recovery_code"
)

// confirmation is the owner proved a moment ago by a passkey or a recovery code: it stands
// for the password once, on the account it was made for, while the sessions it was made in last.
type confirmation struct {
	userID         int
	sessionVersion int64 // the account's, when it was made
	how            string
	expires        time.Time
}

// confirmationStore keeps confirmations as ceremonies keeps challenges: in memory, single use,
// short lived, bounded. A restart drops them; the owner confirms again.
type confirmationStore struct {
	mu    sync.Mutex
	byID  map[string]confirmation
	order []string // insertion order; may hold ids already taken
	now   func() time.Time
}

func newConfirmations() *confirmationStore {
	return &confirmationStore{byID: map[string]confirmation{}, now: time.Now}
}

var confirmations = newConfirmations()

func (s *confirmationStore) put(userID int, sessionVersion int64, how string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	id := base64.RawURLEncoding.EncodeToString(b)

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	// Drop expired entries from the front, then the oldest while over the cap.
	for len(s.order) > 0 {
		old, live := s.byID[s.order[0]]
		if live && len(s.byID) < maxConfirmations && now.Before(old.expires) {
			break
		}
		delete(s.byID, s.order[0])
		s.order = s.order[1:]
	}
	s.byID[id] = confirmation{userID: userID, sessionVersion: sessionVersion, how: how, expires: now.Add(confirmationTTL)}
	s.order = append(s.order, id)
	return id
}

func (s *confirmationStore) take(id string) (confirmation, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byID[id]
	delete(s.byID, id)
	if !ok || !s.now().Before(e.expires) {
		return confirmation{}, false
	}
	return e, true
}

// proveOwner is whether a request proves the owner of user, by its password or by a
// confirmation; exactly one of the two. code is 0 when it does, and how says by what. A
// confirmation sent alone is spent whatever the answer; one sent with a password is refused
// (INVALID_PARAMS) and kept. The limiter is the caller's.
func proveOwner(user model2.UserDBModel, password, token string) (how string, code int) {
	switch {
	case (password == "") == (token == ""):
		return "", common_err.INVALID_PARAMS
	case token != "":
		c, live := confirmations.take(token)
		// made in sessions ended since (sessions/end, a passkey deleted, a new password, -ru...):
		// an intruder's must not outlive the owner's clean-up. And a recovery code proves only an
		// account without a password: one set since is the end of it
		if !live || c.userID != user.Id || c.sessionVersion != user.SessionVersion || (c.how == byRecoveryCode && user.Password != "") {
			return "", common.CONFIRMATION_INVALID
		}
		return c.how, 0
	case user.Password == "": // never a hash check on an empty stored password
		return "", common.NO_PASSWORD
	case !passwordMatches(user.Password, password):
		return "", common_err.PWD_INVALID_OLD
	}
	return "password", 0
}
