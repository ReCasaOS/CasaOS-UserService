package route

import "github.com/labstack/echo/v4"

// clientIP is the caller's address as ctx.RealIP() reports it. This service
// listens on loopback, behind the gateway, which drops what a client says about
// itself and puts the address it saw in X-Forwarded-For. So that header counts
// from a loopback peer only: private and link-local addresses are machines on the
// network, not proxies, and echo trusts them unless told otherwise.
var clientIP = echo.ExtractIPFromXFFHeader(echo.TrustLinkLocal(false), echo.TrustPrivateNet(false))
