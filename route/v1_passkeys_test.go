package route_test

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/ReCasaOS/CasaOS-UserService/pkg/utils/encryption"
	v1 "github.com/ReCasaOS/CasaOS-UserService/route/v1"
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
	begin := c.expect(200, 200, "POST", "/v1/users/current/passkeys/register/begin", token, map[string]string{"password": passkeyPassword})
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
	if sel["residentKey"] != "required" || sel["userVerification"] != "required" {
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
	c.expect(200, 200, "PUT", path, first, map[string]string{"name": "Laptop"})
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
