package route

import (
	"net/http/httptest"
	"testing"
)

// The gateway forwards a link-local IPv6 caller with its zone, which is not part
// of the address: the caller must still be told apart from the box itself.
func TestTheCallerKeepsItsAddressWithoutItsZone(t *testing.T) {
	for name, tc := range map[string]struct {
		peer    string
		headers []string
		want    string
	}{
		"a zoned link-local caller":      {"127.0.0.1:40000", []string{"fe80::1%eth0"}, "fe80::1"},
		"another one is not the same":    {"127.0.0.1:40000", []string{"fe80::2%eth0"}, "fe80::2"},
		"a zone further down the chain":  {"127.0.0.1:40000", []string{"203.0.113.9, fe80::1%eth0"}, "fe80::1"},
		"a zone on a second header line": {"127.0.0.1:40000", []string{"203.0.113.9", "fe80::1%eth0"}, "fe80::1"},
		"no zone":                        {"127.0.0.1:40000", []string{"10.0.0.1"}, "10.0.0.1"},
		"a LAN peer is not believed":     {"10.0.0.5:1234", []string{"fe80::1%eth0"}, "10.0.0.5"},
		"a zone on junk":                 {"127.0.0.1:40000", []string{"junk%x"}, "127.0.0.1"},
		"a zone on loopback":             {"127.0.0.1:40000", []string{"10.0.0.1, 127.0.0.1%x"}, "10.0.0.1"},
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = tc.peer
		for _, h := range tc.headers {
			req.Header.Add("X-Forwarded-For", h)
		}
		if got := clientIP(req); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
		if got := req.Header.Values("X-Forwarded-For"); len(got) != len(tc.headers) || got[len(got)-1] != tc.headers[len(tc.headers)-1] {
			t.Errorf("%s: the request's own header was changed: %q", name, got)
		}
	}
}
