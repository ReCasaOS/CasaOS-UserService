package route_test

import (
	"strings"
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
