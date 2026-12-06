package route_test

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ReCasaOS/CasaOS-UserService/pkg/utils/encryption"
	v1 "github.com/ReCasaOS/CasaOS-UserService/route/v1"
	"github.com/ReCasaOS/CasaOS-UserService/service"
	model2 "github.com/ReCasaOS/CasaOS-UserService/service/model"
)

// passwordlessRig is passkeyRig's account with a passkey, then without a password. It
// signed in once with the first recovery code, which the session in access came from;
// codes are the seven still valid.
func passwordlessRig(t *testing.T) (c client, users service.UserService, a *authenticator, access string, codes []string) {
	t.Helper()
	users, c = newRig(t)
	users.CreateUser(model2.UserDBModel{Username: "admin", Password: encryption.HashPassword(passkeyPassword), Role: "admin"})
	c.origin = passkeyOrigin
	first, _ := tokens(t, c.expect(200, 200, "POST", "/v1/users/login", "", map[string]string{"username": "admin", "password": passkeyPassword}))
	a = newAuthenticator(t)
	register(t, c, first, a, "Phone")
	plain, hashes, err := service.NewRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	if err := users.GoPasswordless(1, hashes); err != nil {
		t.Fatal(err)
	}
	access, _ = tokens(t, c.expect(200, 200, "POST", "/v1/users/recovery/login", "", map[string]string{"username": "admin", "recovery_code": plain[0]}))
	return c, users, a, access, plain[1:]
}

func TestTheAccountSaysWhetherItHasAPassword(t *testing.T) {
	c, access, _ := passkeyRig(t)
	login := c.expect(200, 200, "POST", "/v1/users/login", "", map[string]string{"username": "admin", "password": passkeyPassword})
	user, _ := login["user"].(map[string]interface{})
	if user["has_password"] != true || user["recovery_codes_left"] != float64(0) {
		t.Fatalf("login user: %v", user)
	}
	if _, leaked := user["password"]; leaked {
		t.Fatalf("password in %v", user)
	}
	cur := c.expect(200, 200, "GET", "/v1/users/current", access, nil)
	if cur["has_password"] != true || cur["recovery_codes_left"] != float64(0) {
		t.Fatalf("current: %v", cur)
	}
	if _, leaked := cur["password"]; leaked {
		t.Fatalf("password in %v", cur)
	}
}

func TestLoginOnAPasswordlessAccount(t *testing.T) {
	c, _, _, _, _ := passwordlessRig(t)
	for _, pw := range []string{passkeyPassword, "anything", "x"} {
		c.expect(400, 10021, "POST", "/v1/users/login", "", map[string]string{"username": "admin", "password": pw})
	}
}

func TestSignInWithARecoveryCode(t *testing.T) {
	c, users, _, access, codes := passwordlessRig(t)
	cur := c.expect(200, 200, "GET", "/v1/users/current", access, nil)
	if cur["has_password"] != false || cur["recovery_codes_left"] != float64(7) {
		t.Fatalf("current: %v", cur)
	}
	if _, leaked := cur["password"]; leaked {
		t.Fatalf("password in %v", cur)
	}
	in := func(code string) map[string]interface{} {
		return c.expect(200, 200, "POST", "/v1/users/recovery/login", "", map[string]string{"username": "admin", "recovery_code": code})
	}
	data := in(codes[0])
	tokens(t, data)
	user, _ := data["user"].(map[string]interface{})
	if user["has_password"] != false || user["recovery_codes_left"] != float64(6) {
		t.Fatalf("user: %v", user)
	}
	if _, leaked := user["password"]; leaked {
		t.Fatalf("password in %v", user)
	}
	c.expect(400, 10015, "POST", "/v1/users/recovery/login", "", map[string]string{"username": "admin", "recovery_code": codes[0]})
	in(" " + strings.ToUpper(codes[1]) + " ")
	in(strings.ReplaceAll(codes[2], "-", ""))
	if left := len(users.GetUserAllInfoById("1").RecoveryCodes); left != 4 {
		t.Fatalf("codes left: %d", left)
	}
}

func TestARecoveryCodeNeverReplacesAPassword(t *testing.T) {
	users, c := newRig(t)
	users.CreateUser(model2.UserDBModel{Username: "admin", Password: encryption.HashPassword(passkeyPassword), Role: "admin"})
	access, _ := tokens(t, c.expect(200, 200, "POST", "/v1/users/login", "", map[string]string{"username": "admin", "password": passkeyPassword}))
	secret, _ := c.expect(200, 200, "POST", "/v1/users/2fa/setup", access, map[string]string{"password": passkeyPassword})["secret"].(string)
	codes, _ := c.expect(200, 200, "POST", "/v1/users/2fa/enable", access, map[string]string{"code": codeAt(t, secret, time.Now())})["recovery_codes"].([]interface{})
	if len(codes) == 0 {
		t.Fatal("no recovery codes")
	}
	c.expect(400, 10015, "POST", "/v1/users/recovery/login", "", map[string]string{"username": "admin", "recovery_code": codes[0].(string)})
	c.expect(400, 10015, "POST", "/v1/users/recovery/login", "", map[string]string{"username": "nobody", "recovery_code": codes[0].(string)})
}

func TestRecoveryLoginCountsAgainstTheLoginBudget(t *testing.T) {
	c, _, _, _, codes := passwordlessRig(t)
	bad := map[string]string{"username": "admin", "recovery_code": "aaaaa-aaaaa"}
	v1.LoginLimit = 0 // no refill
	v1.ResetLoginLimiters()
	for i := 0; i < 5; i++ {
		c.expect(400, 10015, "POST", "/v1/users/recovery/login", "", bad)
	}
	c.expect(429, 10012, "POST", "/v1/users/recovery/login", "", bad)

	// a success gives its address a budget of its own
	v1.ResetLoginLimiters()
	c.expect(200, 200, "POST", "/v1/users/recovery/login", "", map[string]string{"username": "admin", "recovery_code": codes[0]})
	stranger := c
	stranger.ip = "10.0.0.9"
	for i := 0; i < 6; i++ {
		stranger.do("POST", "/v1/users/recovery/login", "", bad)
	}
	c.expect(200, 200, "POST", "/v1/users/recovery/login", "", map[string]string{"username": "admin", "recovery_code": codes[1]})
}

func TestA2FARecoveryCodeSignInCountsTheCodeLeft(t *testing.T) {
	users, c := newRig(t)
	users.CreateUser(model2.UserDBModel{Username: "admin", Password: encryption.HashPassword(passkeyPassword), Role: "admin"})
	access, _ := tokens(t, c.expect(200, 200, "POST", "/v1/users/login", "", map[string]string{"username": "admin", "password": passkeyPassword}))
	secret, _ := c.expect(200, 200, "POST", "/v1/users/2fa/setup", access, map[string]string{"password": passkeyPassword})["secret"].(string)
	codes, _ := c.expect(200, 200, "POST", "/v1/users/2fa/enable", access, map[string]string{"code": codeAt(t, secret, time.Now())})["recovery_codes"].([]interface{})
	pre, _ := c.expect(200, 10014, "POST", "/v1/users/login", "", map[string]string{"username": "admin", "password": passkeyPassword})["pre_auth_token"].(string)
	data := c.expect(200, 200, "POST", "/v1/users/2fa/verify", "", map[string]string{"pre_auth_token": pre, "recovery_code": codes[0].(string)})
	if user, _ := data["user"].(map[string]interface{}); user["recovery_codes_left"] != float64(7) {
		t.Fatalf("user: %v", user)
	}
}

const (
	elsewhereOrigin = "https://autre.exemple.fr"
	elsewhereHost   = "autre.exemple.fr"
)

// registerOn is register from a page of origin: a passkey of that domain.
func registerOn(t *testing.T, c client, token string, a *authenticator, origin, rpID string) {
	t.Helper()
	c.origin = origin
	begin := c.expect(200, 200, "POST", "/v1/users/current/passkeys/register/begin", token, map[string]string{"password": passkeyPassword})
	options, _ := begin["options"].(map[string]interface{})
	c.expect(200, 200, "POST", "/v1/users/current/passkeys/register/finish", token, map[string]interface{}{
		"ceremony": begin["ceremony"], "name": "Elsewhere", "credential": a.create(t, options, origin, rpID),
	})
}

func confirmBegin(t *testing.T, c client, token string) (string, map[string]interface{}) {
	t.Helper()
	begin := c.expect(200, 200, "POST", "/v1/users/current/passkeys/confirm/begin", token, map[string]string{})
	options, _ := begin["options"].(map[string]interface{})
	ceremony, _ := begin["ceremony"].(string)
	return ceremony, options
}

// confirmByPasskey is a confirmation of the account of token, signed by a with a counter at 0
// (a synced passkey), so it can be asked as often as needed.
func confirmByPasskey(t *testing.T, c client, token string, a *authenticator) string {
	t.Helper()
	ceremony, options := confirmBegin(t, c, token)
	data := c.expect(200, 200, "POST", "/v1/users/current/passkeys/confirm/finish", token, signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 0))
	id, _ := data["confirmation"].(string)
	if id == "" {
		t.Fatalf("no confirmation in %v", data)
	}
	return id
}

func TestConfirmWithAPasskey(t *testing.T) {
	c, access, _ := passkeyRig(t)
	a := newAuthenticator(t)
	register(t, c, access, a, "Phone")
	registerOn(t, c, access, newAuthenticator(t), elsewhereOrigin, elsewhereHost)

	ceremony, options := confirmBegin(t, c, access)
	allowed, _ := options["allowCredentials"].([]interface{})
	if len(allowed) != 1 || allowed[0].(map[string]interface{})["id"] != b64.EncodeToString(a.id) {
		t.Fatalf("allowCredentials: %v", options["allowCredentials"])
	}
	if options["userVerification"] != "required" || options["rpId"] != passkeyHost {
		t.Fatalf("options: %v", options)
	}
	data := c.expect(200, 200, "POST", "/v1/users/current/passkeys/confirm/finish", access, signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 1))
	if id, _ := data["confirmation"].(string); len(id) != 22 {
		t.Fatalf("confirmation: %v", data)
	}
	for _, p := range passkeyList(t, c, access) {
		if used := p["last_used_at"] != nil; used != (p["rp_id"] == passkeyHost) {
			t.Fatalf("last_used_at: %v", p)
		}
	}
	// the person is checked, not only the device
	a.noUV = true
	ceremony, options = confirmBegin(t, c, access)
	c.expect(400, 10019, "POST", "/v1/users/current/passkeys/confirm/finish", access, signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 2))
}

func TestConfirmBeginWithoutAPasskeyHere(t *testing.T) {
	c, access, _ := passkeyRig(t)
	registerOn(t, c, access, newAuthenticator(t), elsewhereOrigin, elsewhereHost)
	c.expect(400, 10020, "POST", "/v1/users/current/passkeys/confirm/begin", access, map[string]string{})
	c.origin = "https://192.168.1.10"
	if data := c.expect(400, 10018, "POST", "/v1/users/current/passkeys/confirm/begin", access, map[string]string{}); data["reason"] != "ip_address" {
		t.Fatalf("reason: %v", data)
	}
}

// ownerRig is two accounts with a password and a passkey each, signed in from passkeyOrigin.
type ownerRig struct {
	c             client
	access, other string // admin's session, second's
	mine, theirs  *authenticator
}

func newOwnerRig(t *testing.T) *ownerRig {
	t.Helper()
	users, c := newRig(t)
	for _, name := range []string{"admin", "second"} {
		users.CreateUser(model2.UserDBModel{Username: name, Password: encryption.HashPassword(passkeyPassword), Role: "admin"})
	}
	c.origin = passkeyOrigin
	login := func(name string) string {
		access, _ := tokens(t, c.expect(200, 200, "POST", "/v1/users/login", "", map[string]string{"username": name, "password": passkeyPassword}))
		return access
	}
	r := &ownerRig{c: c, access: login("admin"), other: login("second"), mine: newAuthenticator(t), theirs: newAuthenticator(t)}
	register(t, c, r.access, r.mine, "Phone")
	register(t, c, r.other, r.theirs, "Phone")
	return r
}

func TestConfirmFinishWithAnotherAccountsPasskey(t *testing.T) {
	r := newOwnerRig(t)
	ceremony, options := confirmBegin(t, r.c, r.access)
	r.c.expect(400, 10019, "POST", "/v1/users/current/passkeys/confirm/finish", r.access, signInBody(t, r.theirs, ceremony, options, passkeyOrigin, passkeyHost, 1))
	// and a ceremony begun by one account is no use to another
	ceremony, options = confirmBegin(t, r.c, r.access)
	r.c.expect(400, 10019, "POST", "/v1/users/current/passkeys/confirm/finish", r.other, signInBody(t, r.mine, ceremony, options, passkeyOrigin, passkeyHost, 1))
}

func TestConfirmWithARecoveryCode(t *testing.T) {
	c, _, _, access, codes := passwordlessRig(t)
	data := c.expect(200, 200, "POST", "/v1/users/current/recovery-codes/confirm", access, map[string]string{"recovery_code": codes[0]})
	if id, _ := data["confirmation"].(string); len(id) != 22 {
		t.Fatalf("confirmation: %v", data)
	}
	if cur := c.expect(200, 200, "GET", "/v1/users/current", access, nil); cur["recovery_codes_left"] != float64(6) {
		t.Fatalf("current: %v", cur)
	}
	c.expect(400, 10015, "POST", "/v1/users/current/recovery-codes/confirm", access, map[string]string{"recovery_code": codes[0]})

	// with a password, recovery codes are a second factor, never a proof of the owner
	c, access, _ = passkeyRig(t)
	secret, _ := c.expect(200, 200, "POST", "/v1/users/2fa/setup", access, map[string]string{"password": passkeyPassword})["secret"].(string)
	recovery, _ := c.expect(200, 200, "POST", "/v1/users/2fa/enable", access, map[string]string{"code": codeAt(t, secret, time.Now())})["recovery_codes"].([]interface{})
	c.expect(400, 10025, "POST", "/v1/users/current/recovery-codes/confirm", access, map[string]string{"recovery_code": recovery[0].(string)})
}

// A recovery code proves the owner of an account without a password only: a confirmation made
// with one is no use once a password is set, even within its five minutes.
func TestARecoveryCodeConfirmationEndsWithThePassword(t *testing.T) {
	c, _, _, access, codes := passwordlessRig(t)
	confirm := func(code string) string {
		t.Helper()
		id, _ := c.expect(200, 200, "POST", "/v1/users/current/recovery-codes/confirm", access, map[string]string{"recovery_code": code})["confirmation"].(string)
		return id
	}
	first, second := confirm(codes[0]), confirm(codes[1])
	c.expect(200, 200, "PUT", "/v1/users/current/password", access, map[string]string{"confirmation": first, "password": "battery staple"})
	c.expect(400, 10023, "POST", "/v1/users/current/sessions/end", access, map[string]string{"confirmation": second})
}

func TestEverySensitiveRouteTakesAConfirmation(t *testing.T) {
	fixed := func(path string, body map[string]string) func(*testing.T, *ownerRig) (string, map[string]string) {
		return func(*testing.T, *ownerRig) (string, map[string]string) {
			out := map[string]string{}
			for k, v := range body {
				out[k] = v
			}
			return path, out
		}
	}
	routes := []struct {
		name, method string
		// ready puts the account where the route succeeds; it returns the path and the body,
		// the confirmation aside
		ready func(*testing.T, *ownerRig) (string, map[string]string)
	}{
		{"register/begin", "POST", fixed("/v1/users/current/passkeys/register/begin", nil)},
		{"delete a passkey", "DELETE", func(t *testing.T, r *ownerRig) (string, map[string]string) {
			spare := register(t, r.c, r.access, newAuthenticator(t), "Spare")
			return "/v1/users/current/passkeys/" + itoa(spare["id"]), map[string]string{}
		}},
		{"sessions/end", "POST", fixed("/v1/users/current/sessions/end", nil)},
		{"2fa/setup", "POST", fixed("/v1/users/2fa/setup", nil)},
		{"2fa/disable", "POST", func(t *testing.T, r *ownerRig) (string, map[string]string) {
			if r.c.expect(200, 200, "GET", "/v1/users/current", r.access, nil)["totp_enabled"] != true {
				secret, _ := r.c.expect(200, 200, "POST", "/v1/users/2fa/setup", r.access, map[string]string{"password": passkeyPassword})["secret"].(string)
				r.c.expect(200, 200, "POST", "/v1/users/2fa/enable", r.access, map[string]string{"code": codeAt(t, secret, time.Now())})
			}
			return "/v1/users/2fa/disable", map[string]string{}
		}},
		{"password", "PUT", fixed("/v1/users/current/password", map[string]string{"password": "battery staple"})},
	}
	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			r := newOwnerRig(t)
			call := func(confirmation string) (int, result) {
				t.Helper()
				path, body := route.ready(t, r)
				body["confirmation"] = confirmation
				return r.c.do(route.method, path, r.access, body)
			}
			token := confirmByPasskey(t, r.c, r.access, r.mine)
			if status, res := call(token); status != 200 || res.Success != 200 {
				t.Fatalf("a fresh confirmation: %d/%d", status, res.Success)
			}
			if status, res := call(token); status != 400 || res.Success != 10023 {
				t.Fatalf("the same again: %d/%d", status, res.Success)
			}
			if status, res := call(confirmByPasskey(t, r.c, r.other, r.theirs)); status != 400 || res.Success != 10023 {
				t.Fatalf("another account's: %d/%d", status, res.Success)
			}

			// a double click: one confirmation, two requests at once; the loser is refused on the
			// confirmation itself, not on what the winner changed
			path, body := route.ready(t, r)
			body["confirmation"] = confirmByPasskey(t, r.c, r.access, r.mine)
			var wg sync.WaitGroup
			var mu sync.Mutex
			answers := map[[2]int]int{} // status, success
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					status, res := r.c.do(route.method, path, r.access, body)
					mu.Lock()
					answers[[2]int{status, res.Success}]++
					mu.Unlock()
				}()
			}
			wg.Wait()
			if answers[[2]int{200, 200}] != 1 || answers[[2]int{400, 10023}] != 1 {
				t.Fatalf("answers: %v", answers)
			}
		})
	}
}

func TestAPasswordIsRefusedWhereThereIsNone(t *testing.T) {
	c, _, _, access, codes := passwordlessRig(t)
	passkey := "/v1/users/current/passkeys/" + itoa(passkeyList(t, c, access)[0]["id"])
	for _, call := range []struct{ method, path string }{
		{"POST", "/v1/users/current/sessions/end"},
		{"POST", "/v1/users/current/passkeys/register/begin"},
		{"DELETE", passkey},
	} {
		c.expect(400, 10021, call.method, call.path, access, map[string]string{"password": passkeyPassword})
	}
	confirmation, _ := c.expect(200, 200, "POST", "/v1/users/current/recovery-codes/confirm", access, map[string]string{"recovery_code": codes[0]})["confirmation"].(string)
	c.expect(400, 10021, "POST", "/v1/users/2fa/setup", access, map[string]string{"confirmation": confirmation})
	// refused before the confirmation was looked at: it is still good
	c.expect(200, 200, "POST", "/v1/users/current/sessions/end", access, map[string]string{"confirmation": confirmation})
}

func TestSetupKeepsItsCodeForAWrongPassword(t *testing.T) {
	c, access, _ := passkeyRig(t)
	c.expect(400, 10015, "POST", "/v1/users/2fa/setup", access, map[string]string{"password": "wrong"})
	c.expect(400, 10023, "POST", "/v1/users/2fa/setup", access, map[string]string{"confirmation": "nothing"})
}
