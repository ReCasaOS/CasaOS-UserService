package route

import (
	"net/http"
	"regexp"

	"github.com/labstack/echo/v4"
)

// forwarded reads X-Forwarded-For from a loopback peer only: private and
// link-local addresses are machines on the network, not proxies, and echo trusts
// them unless told otherwise.
var forwarded = echo.ExtractIPFromXFFHeader(echo.TrustLinkLocal(false), echo.TrustPrivateNet(false))

// zone is the interface suffix of a scoped IPv6 address, as in fe80::1%eth0.
var zone = regexp.MustCompile(`%[^\s,]*`)

// clientIP is the caller's address as ctx.RealIP() reports it. This service
// listens on loopback, behind the gateway, which drops what a client says about
// itself and puts the address it saw in X-Forwarded-For. A link-local IPv6 caller
// arrives there with its zone, which echo cannot parse and would answer with the
// gateway's own address, so the zone is dropped before echo reads the header.
func clientIP(req *http.Request) string {
	values := req.Header.Values(echo.HeaderXForwardedFor)
	scoped := false
	for _, v := range values {
		scoped = scoped || zone.MatchString(v)
	}
	if !scoped {
		return forwarded(req)
	}
	r := *req
	r.Header = req.Header.Clone()
	r.Header.Del(echo.HeaderXForwardedFor)
	for _, v := range values {
		r.Header.Add(echo.HeaderXForwardedFor, zone.ReplaceAllString(v, ""))
	}
	return forwarded(&r)
}
