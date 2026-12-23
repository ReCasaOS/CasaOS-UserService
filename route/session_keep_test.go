package route_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"strconv"
	"testing"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/utils/jwt"
	"github.com/ReCasaOS/CasaOS-UserService/pkg/config"
	"github.com/ReCasaOS/CasaOS-UserService/pkg/utils/encryption"
	model2 "github.com/ReCasaOS/CasaOS-UserService/service/model"
	gojwt "github.com/golang-jwt/jwt/v4"
)

const (
	kept    = 7 * 24 * time.Hour
	browser = 12 * time.Hour
)

// lifetime is how long a token was made to last.
func lifetime(t *testing.T, token string) time.Duration {
	t.Helper()
	var claims jwt.Claims
	if _, _, err := gojwt.NewParser().ParseUnverified(token, &claims); err != nil {
		t.Fatalf("token %q: %v", token, err)
	}
	return claims.ExpiresAt.Sub(claims.IssuedAt.Time)
}

func wantLifetime(t *testing.T, what, token string, want time.Duration) {
	t.Helper()
	if got := lifetime(t, token); got != want {
		t.Fatalf("%s lasts %v, want %v", what, got, want)
	}
}

// refreshed is the refresh token a refresh hands back; the body may carry more than the token.
func refreshed(t *testing.T, c client, body map[string]interface{}) string {
	t.Helper()
	status, res := c.do("POST", "/v1/users/refresh", "", body)
	next, _ := res.Data["refresh_token"].(string)
	if status != http.StatusOK || next == "" {
		t.Fatalf("refresh: %d %v", status, res.Data)
	}
	return next
}

func keepRig(t *testing.T) client {
	t.Helper()
	users, c := newRig(t)
	config.AppInfo.UserDataPath = t.TempDir()
	users.CreateUser(model2.UserDBModel{Username: "owner", Password: encryption.HashPassword("correct horse"), Role: "admin"})
	return c
}

func signIn(t *testing.T, c client, remember interface{}) (access, refresh string) {
	t.Helper()
	body := map[string]interface{}{"username": "owner", "password": "correct horse"}
	if remember != nil {
		body["remember"] = remember
	}
	return tokens(t, c.expect(200, 200, "POST", "/v1/users/login", "", body))
}

// A dashboard of before the choice sends nothing: its sessions are kept, as they always were.
func TestASignInThatSaysNothingIsKept(t *testing.T) {
	c := keepRig(t)
	access, refresh := signIn(t, c, nil)
	wantLifetime(t, "the refresh token", refresh, kept)
	wantLifetime(t, "the access token", access, 3*time.Hour)
	wantLifetime(t, "its renewal", refreshed(t, c, map[string]interface{}{"refresh_token": refresh}), kept)
}

func TestASignInThatAsksToBeKeptIsKept(t *testing.T) {
	c := keepRig(t)
	_, refresh := signIn(t, c, true)
	wantLifetime(t, "the refresh token", refresh, kept)
	wantLifetime(t, "its renewal", refreshed(t, c, map[string]interface{}{"refresh_token": refresh}), kept)
}

// A session that is not kept lasts 12 hours past its last use, and stays one that is not kept
// whatever the refresh asks.
func TestASessionThatIsNotKeptLasts12HoursFromEachRefresh(t *testing.T) {
	c := keepRig(t)
	access, refresh := signIn(t, c, false)
	wantLifetime(t, "the refresh token", refresh, browser)
	wantLifetime(t, "the access token", access, 3*time.Hour)

	once := refreshed(t, c, map[string]interface{}{"refresh_token": refresh})
	wantLifetime(t, "the first renewal", once, browser)
	twice := refreshed(t, c, map[string]interface{}{"refresh_token": once, "remember": true})
	wantLifetime(t, "a renewal that asks to be kept", twice, browser)
	wantLifetime(t, "the next one", refreshed(t, c, map[string]interface{}{"refresh_token": twice}), browser)
}

// The renewed token of a session that is not kept still ends with the sessions of the account.
func TestASessionThatIsNotKeptStillEndsWithThePassword(t *testing.T) {
	c := keepRig(t)
	access, refresh := signIn(t, c, false)
	c.expect(200, 200, "PUT", "/v1/users/current/password", access, map[string]string{"old_password": "correct horse", "password": "battery staple"})
	if status, _ := refreshStatus(c, refresh); status != http.StatusUnauthorized {
		t.Fatalf("after the password changed: %d, want 401", status)
	}
}

// A form body signs in as it always did, and chooses too.
func TestAFormSignInStillWorks(t *testing.T) {
	c := keepRig(t)
	for remember, want := range map[string]time.Duration{"": kept, "true": kept, "false": browser} {
		form := url.Values{"username": {"owner"}, "password": {"correct horse"}}
		if remember != "" {
			form.Set("remember", remember)
		}
		req := httptest.NewRequest("POST", "/v1/users/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		viaGateway(req, "10.0.0.1")
		rec := httptest.NewRecorder()
		c.h.ServeHTTP(rec, req)
		var res result
		_ = json.Unmarshal(rec.Body.Bytes(), &res)
		if rec.Code != http.StatusOK || res.Success != 200 {
			t.Fatalf("a form sign-in (remember %q): %d %s", remember, rec.Code, rec.Body)
		}
		_, refresh := tokens(t, res.Data)
		wantLifetime(t, "a form sign-in with remember "+remember, refresh, want)
	}
}

// A setting that cannot be read is on: a box that cannot say opens no kept session.
func TestASettingThatCannotBeReadIsOn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows says a path under a file is not there")
	}
	c := keepRig(t)
	// the folder of the setting is a file: looking at the setting fails with ENOTDIR
	file := filepath.Join(t.TempDir(), "not-a-folder")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	config.AppInfo.UserDataPath = file
	_, refresh := signIn(t, c, true)
	wantLifetime(t, "a sign-in", refresh, browser)
}

func TestRememberIsABoolean(t *testing.T) {
	c := keepRig(t)
	for _, bad := range []interface{}{"false", 0, "no", nil} {
		c.expect(400, 4000, "POST", "/v1/users/login", "", map[string]interface{}{"username": "owner", "password": "correct horse", "remember": bad})
	}
}

// A refresh token made before the choice is a kept one, and renews into a kept one.
func TestARefreshTokenOfBeforeTheChoiceIsKept(t *testing.T) {
	users, c := newRig(t)
	user := users.CreateUser(model2.UserDBModel{Username: "admin", Password: encryption.HashPassword("correct horse"), Role: "admin"})
	private, _ := users.GetKeyPair()
	old, err := gojwt.NewWithClaims(gojwt.SigningMethodES256, jwt.Claims{Username: "admin", ID: user.Id, RegisteredClaims: gojwt.RegisteredClaims{
		ExpiresAt: gojwt.NewNumericDate(time.Now().Add(kept)),
		IssuedAt:  gojwt.NewNumericDate(time.Now()),
		NotBefore: gojwt.NewNumericDate(time.Now()),
		Issuer:    "refresh",
		ID:        strconv.FormatInt(user.SessionVersion, 10),
	}}).SignedString(private)
	if err != nil {
		t.Fatal(err)
	}
	wantLifetime(t, "its renewal", refreshed(t, c, map[string]interface{}{"refresh_token": old}), kept)
}

// A pair handed back inside a session is of the same kind as the session.
func TestAPairHandedBackInsideASessionKeepsItsKind(t *testing.T) {
	for _, remember := range []bool{true, false} {
		want := kept
		if !remember {
			want = browser
		}
		c := keepRig(t)
		access, _ := signIn(t, c, remember)

		data := c.expect(200, 200, "PUT", "/v1/users/current/password", access, map[string]interface{}{"old_password": "correct horse", "password": "battery staple", "remember": !remember})
		access, refresh := tokens(t, data)
		wantLifetime(t, "after the password changed", refresh, want)

		data = c.expect(200, 200, "POST", "/v1/users/current/sessions/end", access, map[string]interface{}{"password": "battery staple", "remember": !remember})
		access, refresh = tokens(t, data)
		wantLifetime(t, "after the other sessions ended", refresh, want)

		setup := c.expect(200, 200, "POST", "/v1/users/2fa/setup", access, map[string]string{"password": "battery staple"})
		secret, _ := setup["secret"].(string)
		enabled := c.expect(200, 200, "POST", "/v1/users/2fa/enable", access, map[string]string{"code": codeAt(t, secret, time.Now())})
		access, refresh = tokens(t, enabled)
		wantLifetime(t, "after 2FA was turned on", refresh, want)

		data = c.expect(200, 200, "POST", "/v1/users/2fa/disable", access, map[string]string{"password": "battery staple"})
		_, refresh = tokens(t, data)
		wantLifetime(t, "after 2FA was turned off", refresh, want)
	}
}

// The second factor, a recovery code at it, and a passkey all hear the choice.
func TestEverySignInHearsTheChoice(t *testing.T) {
	users, c := newRig(t)
	users.CreateUser(model2.UserDBModel{Username: "admin", Password: encryption.HashPassword(passkeyPassword), Role: "admin"})
	c.origin = passkeyOrigin
	access, _ := tokens(t, c.expect(200, 200, "POST", "/v1/users/login", "", map[string]string{"username": "admin", "password": passkeyPassword}))
	setup := c.expect(200, 200, "POST", "/v1/users/2fa/setup", access, map[string]string{"password": passkeyPassword})
	secret, _ := setup["secret"].(string)
	enabled := c.expect(200, 200, "POST", "/v1/users/2fa/enable", access, map[string]string{"code": codeAt(t, secret, time.Now())})
	codes, _ := enabled["recovery_codes"].([]interface{})
	access, _ = tokens(t, enabled)

	preAuth := func() string {
		t.Helper()
		pre, _ := c.expect(200, 10014, "POST", "/v1/users/login", "", map[string]interface{}{"username": "admin", "password": passkeyPassword, "remember": false})["pre_auth_token"].(string)
		return pre
	}
	_, refresh := tokens(t, c.expect(200, 200, "POST", "/v1/users/2fa/verify", "", map[string]interface{}{"pre_auth_token": preAuth(), "code": codeAt(t, secret, time.Now().Add(30*time.Second)), "remember": false}))
	wantLifetime(t, "a sign-in with a code", refresh, browser)
	_, refresh = tokens(t, c.expect(200, 200, "POST", "/v1/users/2fa/verify", "", map[string]interface{}{"pre_auth_token": preAuth(), "recovery_code": codes[0], "remember": false}))
	wantLifetime(t, "a sign-in with a recovery code", refresh, browser)
	_, refresh = tokens(t, c.expect(200, 200, "POST", "/v1/users/2fa/verify", "", map[string]interface{}{"pre_auth_token": preAuth(), "recovery_code": codes[1]}))
	wantLifetime(t, "a second factor that says nothing", refresh, kept)

	a := newAuthenticator(t)
	register(t, c, access, a, "Phone")
	ceremony, options := signInBegin(c)
	body := signInBody(t, a, ceremony, options, passkeyOrigin, passkeyHost, 1)
	body["remember"] = false
	_, refresh = tokens(t, c.expect(200, 200, "POST", "/v1/users/passkeys/login/finish", "", body))
	wantLifetime(t, "a passkey sign-in", refresh, browser)
}

func TestARecoveryCodeSignInHearsTheChoice(t *testing.T) {
	c, _, _, _, codes := passwordlessRig(t)
	_, refresh := tokens(t, c.expect(200, 200, "POST", "/v1/users/recovery/login", "", map[string]interface{}{"username": "admin", "recovery_code": codes[0], "remember": false}))
	wantLifetime(t, "a passwordless sign-in", refresh, browser)
}

func browserOnly(t *testing.T, c client) interface{} {
	t.Helper()
	return c.expect(200, 200, "GET", "/v1/users/status", "", nil)["session_ends_with_browser"]
}

// The box can end every session it opens with the browser: the setting is said to anybody, and
// changed by the admin alone.
func TestTheBoxEndsItsSessionsWithTheBrowser(t *testing.T) {
	a := newAccounts(t)
	config.AppInfo.UserDataPath = t.TempDir()
	if got := browserOnly(t, a.c); got != false {
		t.Fatalf("a new box: %v, want false", got)
	}
	_, user, _ := a.createUser(t, "marie")
	a.c.expect(401, 0, "PUT", "/v1/users/session-ends-with-browser", "", map[string]bool{"enabled": true})
	a.c.expect(403, 10011, "PUT", "/v1/users/session-ends-with-browser", user, map[string]bool{"enabled": true})
	for _, bad := range []interface{}{map[string]string{"enabled": "true"}, map[string]int{"enabled": 1}, map[string]bool{}} {
		a.c.expect(400, 4000, "PUT", "/v1/users/session-ends-with-browser", a.access, bad)
	}
	if got := browserOnly(t, a.c); got != false {
		t.Fatalf("after refused changes: %v", got)
	}

	a.c.expect(200, 200, "PUT", "/v1/users/session-ends-with-browser", a.access, map[string]bool{"enabled": true})
	if got := browserOnly(t, a.c); got != true {
		t.Fatalf("after it was turned on: %v", got)
	}
	a.c.expect(200, 200, "PUT", "/v1/users/session-ends-with-browser", a.access, map[string]bool{"enabled": false})
	if got := browserOnly(t, a.c); got != false {
		t.Fatalf("after it was turned off: %v", got)
	}
	// twice is fine
	a.c.expect(200, 200, "PUT", "/v1/users/session-ends-with-browser", a.access, map[string]bool{"enabled": false})
}

// Turned on, the box opens no kept session, whatever the sign-in asks; the sessions it opened
// before go on as they were.
func TestTheBoxSettingOverridesRemember(t *testing.T) {
	c := keepRig(t)
	access, before := signIn(t, c, true)
	c.expect(200, 200, "PUT", "/v1/users/session-ends-with-browser", access, map[string]bool{"enabled": true})

	_, refresh := signIn(t, c, true)
	wantLifetime(t, "a sign-in that asks to be kept", refresh, browser)
	_, refresh = signIn(t, c, nil)
	wantLifetime(t, "a sign-in that says nothing", refresh, browser)
	wantLifetime(t, "its renewal", refreshed(t, c, map[string]interface{}{"refresh_token": refresh}), browser)

	wantLifetime(t, "a session opened before", refreshed(t, c, map[string]interface{}{"refresh_token": before}), kept)

	c.expect(200, 200, "PUT", "/v1/users/session-ends-with-browser", access, map[string]bool{"enabled": false})
	_, refresh = signIn(t, c, nil)
	wantLifetime(t, "a sign-in once it is off", refresh, kept)
}

// The pairs a passkey, going passwordless and new recovery codes hand back keep the session's kind too.
func TestThePasskeyAndRecoveryPairsKeepTheSessionsKind(t *testing.T) {
	c, _, _ := passkeyRig(t)
	access, _ := tokens(t, c.expect(200, 200, "POST", "/v1/users/login", "", map[string]interface{}{"username": "admin", "password": passkeyPassword, "remember": false}))

	gone := register(t, c, access, newAuthenticator(t), "Old phone")
	data := c.expect(200, 200, "DELETE", "/v1/users/current/passkeys/"+itoa(gone["id"]), access, map[string]string{"password": passkeyPassword})
	access, refresh := tokens(t, data)
	wantLifetime(t, "after a passkey was removed", refresh, browser)

	a := newAuthenticator(t)
	register(t, c, access, a, "Phone")
	data = c.expect(200, 200, "POST", "/v1/users/current/passwordless", access, map[string]string{"confirmation": confirmByPasskey(t, c, access, a)})
	access, refresh = tokens(t, data)
	wantLifetime(t, "after going passwordless", refresh, browser)

	data = c.expect(200, 200, "POST", "/v1/users/current/recovery-codes", access, map[string]string{"confirmation": confirmByPasskey(t, c, access, a)})
	_, refresh = tokens(t, data)
	wantLifetime(t, "after new recovery codes", refresh, browser)
}
