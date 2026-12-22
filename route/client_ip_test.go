package route_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ReCasaOS/CasaOS-Common/external"
	"github.com/ReCasaOS/CasaOS-Common/utils/common_err"
	"github.com/ReCasaOS/CasaOS-UserService/pkg/config"
	"github.com/ReCasaOS/CasaOS-UserService/pkg/utils/encryption"
	"github.com/ReCasaOS/CasaOS-UserService/route"
	v1 "github.com/ReCasaOS/CasaOS-UserService/route/v1"
	model2 "github.com/ReCasaOS/CasaOS-UserService/service/model"
)

// viaGateway makes req the one the gateway would send on for a caller at ip.
func viaGateway(req *http.Request, ip string) {
	req.RemoteAddr = "127.0.0.1:40000"
	req.Header.Set("X-Forwarded-For", ip)
}

// The box's secret counts for a loopback caller only, so who the caller is
// decides it: what the gateway forwards is believed, what a client claims is not.
func TestTheCallerIsTheAddressTheGatewaySaw(t *testing.T) {
	newRig(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, external.InternalSecretFilename), []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer func(old string) { config.CommonInfo.RuntimePath = old }(config.CommonInfo.RuntimePath)
	config.CommonInfo.RuntimePath = dir

	h := route.InitRouter()
	const lan, loopback = "10.0.0.1:1234", "127.0.0.1:1234"
	for name, tc := range map[string]struct {
		peer, forwarded, realIP string
		internal                bool
	}{
		"a service":                                     {peer: loopback, internal: true},
		"a LAN client through the gateway":              {peer: loopback, forwarded: "10.0.0.1"},
		"a client that claims loopback first":           {peer: loopback, forwarded: "127.0.0.1, 203.0.113.9"},
		"a LAN client behind a proxy on the box":        {peer: loopback, forwarded: "10.0.0.1, 127.0.0.1"},
		"a LAN peer that claims loopback":               {peer: lan, forwarded: "127.0.0.1"},
		"a LAN peer with X-Real-IP":                     {peer: lan, realIP: "127.0.0.1"},
		"X-Real-IP does not move a service off the box": {peer: loopback, realIP: "10.0.0.1", internal: true},
	} {
		req := httptest.NewRequest("GET", "/v1/users/current", nil)
		req.RemoteAddr = tc.peer
		if tc.forwarded != "" {
			req.Header.Set("X-Forwarded-For", tc.forwarded)
		}
		if tc.realIP != "" {
			req.Header.Set("X-Real-IP", tc.realIP)
		}
		req.Header.Set("Authorization", "Internal s3cret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		// past the token check the handler finds no account; short of it, 401
		if got := rec.Code != http.StatusUnauthorized; got != tc.internal {
			t.Errorf("%s: got %d, internal %v", name, rec.Code, tc.internal)
		}
	}
}

// Strangers share one budget of sign-ins; an address the gateway reports and a
// password was right from has its own, which nobody else can claim.
func TestTheLoginBudgetFollowsTheForwardedAddress(t *testing.T) {
	users, c := newRig(t)
	users.CreateUser(model2.UserDBModel{Username: "admin", Password: encryption.GetMD5ByStr("pw"), Role: "admin"})
	v1.LoginLimit = 0 // no refill: the five of the burst, then nothing
	v1.ResetLoginLimiters()

	login := func(peer, forwarded, password string) int {
		req := httptest.NewRequest("POST", "/v1/users/login", strings.NewReader(`{"username":"admin","password":"`+password+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = peer
		req.Header.Set("X-Forwarded-For", forwarded)
		rec := httptest.NewRecorder()
		c.h.ServeHTTP(rec, req)
		return rec.Code
	}
	const gateway, owner, stranger = "127.0.0.1:40000", "192.168.1.10", "192.168.1.66"

	if got := login(gateway, owner, "pw"); got != http.StatusOK {
		t.Fatalf("the owner: %d", got)
	}
	for range 5 {
		login(gateway, stranger, "wrong")
	}
	if got := login(gateway, stranger, "wrong"); got != common_err.TOO_MANY_REQUEST {
		t.Fatalf("a stranger past the budget: %d", got)
	}
	if got := login(stranger+":1234", owner, "pw"); got != common_err.TOO_MANY_REQUEST {
		t.Fatalf("a LAN peer claiming the owner's address: %d", got)
	}
	if got := login(gateway, owner, "pw"); got != http.StatusOK {
		t.Fatalf("the owner, once strangers have spent theirs: %d", got)
	}
}
