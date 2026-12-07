package route_test

import (
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/ReCasaOS/CasaOS-UserService/pkg/utils/encryption"
	v1 "github.com/ReCasaOS/CasaOS-UserService/route/v1"
	"github.com/ReCasaOS/CasaOS-UserService/service"
	model2 "github.com/ReCasaOS/CasaOS-UserService/service/model"
	"golang.org/x/time/rate"
)

const (
	passkeyPassword = "correct horse"
	passkeyOrigin   = "https://nas.exemple.fr"
	passkeyHost     = "nas.exemple.fr"
)

// passkeyRig is a rig with an administrator, signed in from passkeyOrigin.
func passkeyRig(t *testing.T) (client, string, string) {
	t.Helper()
	users, c := newRig(t)
	users.CreateUser(model2.UserDBModel{Username: "admin", Password: encryption.HashPassword(passkeyPassword), Role: "admin"})
	c.origin = passkeyOrigin
	access, refresh := tokens(t, c.expect(200, 200, "POST", "/v1/users/login", "", map[string]string{"username": "admin", "password": passkeyPassword}))
	return c, access, refresh
}

func itoa(id interface{}) string { return strconv.Itoa(int(id.(float64))) }

// passkeyList is the account's list: an array, which result.Data (a map) cannot hold.
func passkeyList(t *testing.T, c client, token string) []map[string]interface{} {
	t.Helper()
	status, body := c.send("GET", "/v1/users/current/passkeys", token, nil)
	var res struct {
		Data []map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(body, &res); err != nil || status != 200 {
		t.Fatalf("the list: %d %s", status, body)
	}
	return res.Data
}

// register adds a passkey made by a to the account of token and returns the stored one.
func register(t *testing.T, c client, token string, a *authenticator, name string) map[string]interface{} {
	t.Helper()
	return registerWith(t, c, token, map[string]string{"password": passkeyPassword}, a, name)
}

// registerWith is register with proof in place of the password: a confirmation, on an account without one.
func registerWith(t *testing.T, c client, token string, proof map[string]string, a *authenticator, name string) map[string]interface{} {
	t.Helper()
	begin := c.expect(200, 200, "POST", "/v1/users/current/passkeys/register/begin", token, proof)
	options, _ := begin["options"].(map[string]interface{})
	return c.expect(200, 200, "POST", "/v1/users/current/passkeys/register/finish", token, map[string]interface{}{
		"ceremony": begin["ceremony"], "name": name, "credential": a.create(t, options, passkeyOrigin, passkeyHost),
	})
}

func TestRegisterAPasskey(t *testing.T) {
	c, access, _ := passkeyRig(t)
	begin := c.expect(200, 200, "POST", "/v1/users/current/passkeys/register/begin", access, map[string]string{"password": passkeyPassword})
	options, _ := begin["options"].(map[string]interface{})
	sel, _ := options["authenticatorSelection"].(map[string]interface{})
	if sel["residentKey"] != "required" || sel["requireResidentKey"] != true || sel["userVerification"] != "required" {
		t.Fatalf("authenticatorSelection: %v", sel)
	}
	if rp, _ := options["rp"].(map[string]interface{}); rp["id"] != passkeyHost {
		t.Fatalf("rp: %v", rp)
	}
	a := newAuthenticator(t)
	saved := c.expect(200, 200, "POST", "/v1/users/current/passkeys/register/finish", access, map[string]interface{}{
		"ceremony": begin["ceremony"], "name": "Phone", "credential": a.create(t, options, passkeyOrigin, passkeyHost),
	})
	if saved["name"] != "Phone" || saved["rp_id"] != passkeyHost || saved["id"] == nil {
		t.Fatalf("the passkey: %v", saved)
	}
	if _, leaked := saved["PublicKey"]; leaked {
		t.Fatalf("key material in %v", saved)
	}
	// a ceremony answers once
	c.expect(400, 10019, "POST", "/v1/users/current/passkeys/register/finish", access, map[string]interface{}{
		"ceremony": begin["ceremony"], "name": "Again", "credential": a.create(t, options, passkeyOrigin, passkeyHost),
	})

	if listed := passkeyList(t, c, access); len(listed) != 1 || listed[0]["rp_id"] != passkeyHost {
		t.Fatalf("listed: %v", listed)
	}
	info := c.expect(200, 200, "GET", "/v1/users/current", access, nil)
	if info["passkey_count"] != float64(1) {
		t.Fatalf("passkey_count: %v", info["passkey_count"])
	}
}

func TestRegisterAsksThePassword(t *testing.T) {
	c, access, _ := passkeyRig(t)
	v1.UserLimit = rate.Every(time.Minute / 5)
	v1.ResetUserLimiters()
	for i := 0; i < 5; i++ {
		c.expect(400, 10003, "POST", "/v1/users/current/passkeys/register/begin", access, map[string]string{"password": "wrong"})
	}
	c.expect(429, 10012, "POST", "/v1/users/current/passkeys/register/begin", access, map[string]string{"password": passkeyPassword})
}

func TestRegisterExcludesTheAccountsPasskeys(t *testing.T) {
	c, access, _ := passkeyRig(t)
	a := newAuthenticator(t)
	register(t, c, access, a, "Phone")
	begin := c.expect(200, 200, "POST", "/v1/users/current/passkeys/register/begin", access, map[string]string{"password": passkeyPassword})
	options, _ := begin["options"].(map[string]interface{})
	excluded, _ := options["excludeCredentials"].([]interface{})
	if len(excluded) != 1 || excluded[0].(map[string]interface{})["id"] != b64.EncodeToString(a.id) {
		t.Fatalf("excludeCredentials: %v", options["excludeCredentials"])
	}
}

func TestRegisterRefusedOnAnIPAddress(t *testing.T) {
	c, access, _ := passkeyRig(t)
	c.origin = "https://192.168.1.10"
	data := c.expect(400, 10018, "POST", "/v1/users/current/passkeys/register/begin", access, map[string]string{"password": passkeyPassword})
	if data["reason"] != "ip_address" {
		t.Fatalf("reason: %v", data)
	}
}

func TestASecondAccountCannotRegisterTheSameCredential(t *testing.T) {
	users, c := newRig(t)
	for _, name := range []string{"admin", "second"} {
		users.CreateUser(model2.UserDBModel{Username: name, Password: encryption.HashPassword(passkeyPassword), Role: "admin"})
	}
	c.origin = passkeyOrigin
	login := func(name string) string {
		access, _ := tokens(t, c.expect(200, 200, "POST", "/v1/users/login", "", map[string]string{"username": name, "password": passkeyPassword}))
		return access
	}
	first, second := login("admin"), login("second")
	a := newAuthenticator(t)
	register(t, c, first, a, "Phone")

	begin := c.expect(200, 200, "POST", "/v1/users/current/passkeys/register/begin", second, map[string]string{"password": passkeyPassword})
	options, _ := begin["options"].(map[string]interface{})
	c.expect(400, 10019, "POST", "/v1/users/current/passkeys/register/finish", second, map[string]interface{}{
		"ceremony": begin["ceremony"], "name": "Stolen", "credential": a.create(t, options, passkeyOrigin, passkeyHost),
	})
	// and a ceremony begun by one account is no use to another
	begin = c.expect(200, 200, "POST", "/v1/users/current/passkeys/register/begin", first, map[string]string{"password": passkeyPassword})
	options, _ = begin["options"].(map[string]interface{})
	c.expect(400, 10019, "POST", "/v1/users/current/passkeys/register/finish", second, map[string]interface{}{
		"ceremony": begin["ceremony"], "name": "Hijack", "credential": newAuthenticator(t).create(t, options, passkeyOrigin, passkeyHost),
	})
}

func TestRenameAndDeleteOnlyTheirOwn(t *testing.T) {
	users, c := newRig(t)
	for _, name := range []string{"admin", "second"} {
		users.CreateUser(model2.UserDBModel{Username: name, Password: encryption.HashPassword(passkeyPassword), Role: "admin"})
	}
	c.origin = passkeyOrigin
	login := func(name string) string {
		access, _ := tokens(t, c.expect(200, 200, "POST", "/v1/users/login", "", map[string]string{"username": name, "password": passkeyPassword}))
		return access
	}
	first, second := login("admin"), login("second")
	saved := register(t, c, first, newAuthenticator(t), "Phone")
	path := "/v1/users/current/passkeys/" + itoa(saved["id"])

	c.expect(400, 10020, "PUT", path, second, map[string]string{"name": "Mine now"})
	c.expect(400, 10020, "DELETE", path, second, map[string]string{"password": passkeyPassword})
	if renamed := c.expect(200, 200, "PUT", path, first, map[string]string{"name": "Laptop"}); renamed["name"] != "Laptop" || renamed["id"] != saved["id"] || renamed["rp_id"] != passkeyHost {
		t.Fatalf("the rename answers the passkey: %v", renamed)
	}
	if listed := passkeyList(t, c, first); len(listed) != 1 || listed[0]["name"] != "Laptop" {
		t.Fatalf("after the rename: %v", listed)
	}
	c.expect(400, 10003, "DELETE", path, first, map[string]string{"password": "wrong"})
	tokens(t, c.expect(200, 200, "DELETE", path, first, map[string]string{"password": passkeyPassword}))
	c.expect(400, 10020, "PUT", path, first, map[string]string{"name": "Gone"})
}

func TestDeletingAPasskeyEndsTheOtherSessions(t *testing.T) {
	c, access, other := passkeyRig(t)
	saved := register(t, c, access, newAuthenticator(t), "Phone")
	data := c.expect(200, 200, "DELETE", "/v1/users/current/passkeys/"+itoa(saved["id"]), access, map[string]string{"password": passkeyPassword})
	_, mine := tokens(t, data)
	if status, _ := refreshStatus(c, other); status != http.StatusUnauthorized {
		t.Fatalf("the old refresh token: %d, want 401", status)
	}
	if status, _ := refreshStatus(c, mine); status != http.StatusOK {
		t.Fatalf("the new refresh token: %d, want 200", status)
	}
}

// Every 10019 below must come from the check it names: the ceremony, the account and the
// credential are all good.
func TestRegisterChecksWhatTheAuthenticatorSigned(t *testing.T) {
	c, access, _ := passkeyRig(t)
	finish := func(origin string, mutate func(*authenticator), answerOrigin, answerRP string) {
		t.Helper()
		begin := c.expect(200, 200, "POST", "/v1/users/current/passkeys/register/begin", access, map[string]string{"password": passkeyPassword})
		options, _ := begin["options"].(map[string]interface{})
		a := newAuthenticator(t)
		if mutate != nil {
			mutate(a)
		}
		c.origin = origin
		c.expect(400, 10019, "POST", "/v1/users/current/passkeys/register/finish", access, map[string]interface{}{
			"ceremony": begin["ceremony"], "name": "Phone", "credential": a.create(t, options, answerOrigin, answerRP),
		})
		c.origin = passkeyOrigin
	}
	finish(passkeyOrigin, nil, "https://evil.example", passkeyHost)                             // clientData origin
	finish(passkeyOrigin, nil, passkeyOrigin, "evil.example")                                   // rpIdHash
	finish("https://other.exemple.fr", nil, "https://other.exemple.fr", "other.exemple.fr")     // ceremony of another domain
	finish(passkeyOrigin, func(a *authenticator) { a.noUV = true }, passkeyOrigin, passkeyHost) // userVerification: required
	if n := len(passkeyList(t, c, access)); n != 0 {
		t.Fatalf("%d passkeys stored by refused answers", n)
	}
}

// signInBegin starts a sign-in from the client's origin; it needs no session.
func signInBegin(c client) (string, map[string]interface{}) {
	begin := c.expect(200, 200, "POST", "/v1/users/passkeys/login/begin", "", map[string]string{})
	options, _ := begin["options"].(map[string]interface{})
	ceremony, _ := begin["ceremony"].(string)
	return ceremony, options
}

// signInBody is what the page sends to login/finish.
func signInBody(t *testing.T, a *authenticator, ceremony string, options map[string]interface{}, origin, rpID string, counter uint32) map[string]interface{} {
	t.Helper()
	return map[string]interface{}{"ceremony": ceremony, "credential": a.get(t, options, origin, rpID, counter)}
}

// signInRig is passkeyRig with a passkey registered by the returned authenticator, for account 1.
func signInRig(t *testing.T) (client, *authenticator) {
	t.Helper()
	c, access, _ := passkeyRig(t)
	a := newAuthenticator(t)
	register(t, c, access, a, "Phone")
	return c, a
}

func TestSignInWithAPasskey(t *testing.T) {
	c, a := signInRig(t)
	// 2FA on: a passkey is both factors, the answer carries the tokens, not 10014
	access, _ := tokens(t, c.expect(200, 200, "POST", "/v1/users/login", "", map[string]string{"username": "admin", "password": passkeyPassword}))
	secret, _ := c.expect(200, 200, "POST", "/v1/users/2fa/setup", access, map[string]string{"password": passkeyPassword})["secret"].(string)
	c.expect(200, 200, "POST", "/v1/users/2fa/enable", access, map[string]string{"code": codeAt(t, secret, time.Now())})

	ceremony, options := signInBegin(c)
	if options["userVerification"] != "required" || options["rpId"] != passkeyHost {
		t.Fatalf("options: %v", options)
	}
	data := c.expect(200, 200, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 1))
	tokens(t, data)
	if user, _ := data["user"].(map[string]interface{}); user["username"] != "admin" {
		t.Fatalf("user: %v", data["user"])
	}
	if data["pre_auth_token"] != nil {
		t.Fatalf("a second factor was asked: %v", data)
	}
}

func TestSignInRefusesAnotherDomain(t *testing.T) {
	c, a := signInRig(t)
	other := "https://autre.exemple.fr"
	c.origin = other
	ceremony, options := signInBegin(c)
	c.expect(400, 10019, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, other, "autre.exemple.fr", 1))
	// signed for the right domain on a page of the wrong one
	ceremony, options = signInBegin(c)
	c.expect(400, 10019, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 1))
}

func TestSignInRefusesWithoutUserVerification(t *testing.T) {
	c, a := signInRig(t)
	a.noUV = true
	ceremony, options := signInBegin(c)
	c.expect(400, 10019, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 1))
}

func TestSignInRefusesAnotherAccountsHandle(t *testing.T) {
	c, a := signInRig(t)
	a.handle = binary.BigEndian.AppendUint64(nil, 2)
	ceremony, options := signInBegin(c)
	c.expect(400, 10019, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 1))
}

func TestSignInRefusesACounterThatGoesBack(t *testing.T) {
	c, a := signInRig(t)
	signIn := func(counter uint32, status, code int) {
		t.Helper()
		ceremony, options := signInBegin(c)
		c.expect(status, code, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, counter))
	}
	signIn(5, 200, 200)
	signIn(3, 400, 10019)
	signIn(5, 400, 10019) // not above the stored one either
	signIn(6, 200, 200)   // and the refusals changed nothing

	// an authenticator without a counter stays at 0
	c, a = signInRig(t)
	signIn(0, 200, 200)
	signIn(0, 200, 200)
}

func TestSignInCountsAgainstTheLoginBudget(t *testing.T) {
	c, a := signInRig(t)
	v1.LoginLimit = 0 // no refill
	v1.ResetLoginLimiters()
	// five stranger tries, then the sixth is refused before anything is looked at
	for i := 0; i < 5; i++ {
		c.expect(400, 10019, "POST", "/v1/users/passkeys/login/finish", "", map[string]interface{}{"ceremony": "nothing", "credential": map[string]string{}})
	}
	c.expect(429, 10012, "POST", "/v1/users/passkeys/login/finish", "", map[string]interface{}{"ceremony": "nothing", "credential": map[string]string{}})

	// a success gives its address a budget of its own: it survives the strangers' being spent
	v1.ResetLoginLimiters()
	ceremony, options := signInBegin(c)
	c.expect(200, 200, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 1))
	stranger := c
	stranger.ip = "10.0.0.9"
	for i := 0; i < 6; i++ {
		stranger.do("POST", "/v1/users/passkeys/login/finish", "", map[string]interface{}{"ceremony": "nothing", "credential": map[string]string{}})
	}
	ceremony, options = signInBegin(c)
	c.expect(200, 200, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 2))
}

func TestSignInForADeletedAccount(t *testing.T) {
	c, a := signInRig(t)
	users := service.MyService.User()
	if err := users.DeleteUserById("1"); err != nil {
		t.Fatal(err)
	}
	ceremony, options := signInBegin(c)
	c.expect(400, 10019, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 1))
}

func TestSignInCeremonyUsedOnce(t *testing.T) {
	c, a := signInRig(t)
	// counter 0 (a synced passkey): only the ceremony's single use can refuse the second
	ceremony, options := signInBegin(c)
	body := signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 0)
	assertOneWins(t, c, body, body)
}

// assertOneWins sends both bodies to login/finish at once: one 200, one 400.
func assertOneWins(t *testing.T, c client, bodies ...map[string]interface{}) {
	t.Helper()
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for _, body := range bodies {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _ := c.send("POST", "/v1/users/passkeys/login/finish", "", body)
			mu.Lock()
			codes[status]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if codes[200] != 1 || codes[400] != 1 {
		t.Fatalf("statuses: %v", codes)
	}
}

// two ceremonies read the same stored count; the count is written once
func TestSignInRacingCeremoniesSameCounter(t *testing.T) {
	c, a := signInRig(t)
	var bodies []map[string]interface{}
	for i := 0; i < 2; i++ {
		ceremony, options := signInBegin(c)
		bodies = append(bodies, signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 5))
	}
	assertOneWins(t, c, bodies...)
}

func TestSignInTouchesThePasskey(t *testing.T) {
	c, a := signInRig(t)
	ceremony, options := signInBegin(c)
	c.expect(200, 200, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 4))
	access, _ := tokens(t, c.expect(200, 200, "POST", "/v1/users/login", "", map[string]string{"username": "admin", "password": passkeyPassword}))
	if listed := passkeyList(t, c, access); len(listed) != 1 || listed[0]["last_used_at"] == nil {
		t.Fatalf("last_used_at: %v", listed)
	}
}

// Browsers add extension outputs nobody asked for (credProps, from Chrome and Safari among
// others), and the page hands getClientExtensionResults() on as it is: neither ceremony may fail
// on them.
func TestUnaskedExtensionOutputsAreIgnored(t *testing.T) {
	c, access, _ := passkeyRig(t)
	a := newAuthenticator(t)
	a.extensions = map[string]interface{}{"credProps": map[string]interface{}{"rk": true}}
	register(t, c, access, a, "Phone")
	ceremony, options := signInBegin(c)
	c.expect(200, 200, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 1))
}

// storedPasskey is a's row, as the service keeps it.
func storedPasskey(t *testing.T, a *authenticator) model2.PasskeyDBModel {
	t.Helper()
	p, found := service.MyService.User().PasskeyByCredential(passkeyHost, a.id)
	if !found {
		t.Fatal("the passkey is not stored")
	}
	return p
}

// A synced passkey (iCloud Keychain, Google Password Manager) can be backed up and is: BE and BS
// at registration and at every sign-in, and its counter stays at 0.
func TestSignInWithASyncedPasskey(t *testing.T) {
	c, access, _ := passkeyRig(t)
	a := newAuthenticator(t)
	a.backupEligible, a.backedUp = true, true
	register(t, c, access, a, "Phone")
	if p := storedPasskey(t, a); !p.BackupEligible || !p.BackupState {
		t.Fatalf("the backup flags: %+v", p)
	}
	for i := 0; i < 2; i++ {
		ceremony, options := signInBegin(c)
		c.expect(200, 200, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 0))
	}
}

// A passkey made before its first backup is backed up later: BS goes from 0 to 1, BE stays 1.
// It is the same passkey.
func TestSignInAfterThePasskeyIsBackedUp(t *testing.T) {
	c, access, _ := passkeyRig(t)
	a := newAuthenticator(t)
	a.backupEligible = true
	register(t, c, access, a, "Phone")
	a.backedUp = true
	ceremony, options := signInBegin(c)
	c.expect(200, 200, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 0))
}

// Whether a passkey can be backed up is fixed when it is made: an answer that says otherwise is
// refused, both ways.
func TestSignInRefusesAChangedBackupEligibility(t *testing.T) {
	c, access, _ := passkeyRig(t)
	synced, local := newAuthenticator(t), newAuthenticator(t)
	synced.backupEligible = true
	register(t, c, access, synced, "Phone")
	register(t, c, access, local, "Key")
	synced.backupEligible = false
	local.backupEligible = true
	for _, a := range []*authenticator{synced, local} {
		ceremony, options := signInBegin(c)
		c.expect(400, 10019, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 1))
	}
}

// The origin is matched exactly: a page on a subdomain cannot use an answer signed for the
// box's own name, and the refusal leaves the passkey as it was.
func TestSignInRefusesTheOriginOfASubdomain(t *testing.T) {
	c, a := signInRig(t)
	ceremony, options := signInBegin(c)
	c.expect(400, 10019, "POST", "/v1/users/passkeys/login/finish", "", signInBody(t, a, ceremony, options, "https://app.nas.exemple.fr", passkeyHost, 1))
	if p := storedPasskey(t, a); p.SignCount != 0 || p.LastUsedAt != nil {
		t.Fatalf("a refused answer touched the passkey: %+v", p)
	}
}
