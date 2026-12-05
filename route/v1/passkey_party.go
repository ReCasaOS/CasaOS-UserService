package v1

import (
	"net"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// unavailableError says why passkeys cannot be used from the page's origin.
type unavailableError struct{ Reason string }

func (e *unavailableError) Error() string { return "passkeys unavailable: " + e.Reason }

// passkeyParty builds the WebAuthn configuration for one request: the RP ID is
// the hostname of the Origin, so a box reached by several names works on each.
func passkeyParty(origin string) (*webauthn.WebAuthn, string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, "", &unavailableError{Reason: "no_origin"}
	}
	host := strings.ToLower(u.Hostname())
	if net.ParseIP(host) != nil {
		return nil, "", &unavailableError{Reason: "ip_address"}
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && host == "localhost":
	default:
		return nil, "", &unavailableError{Reason: "not_https"}
	}
	w, err := webauthn.New(&webauthn.Config{
		RPID:          host,
		RPDisplayName: "ReCasaOS",
		RPOrigins:     []string{origin},
		// no extension is asked for, but browsers add outputs of their own (credProps) and the page
		// hands them on as they are: the default, Reject, would fail every ceremony on them
		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyIgnore,
	})
	if err != nil {
		return nil, "", err
	}
	return w, host, nil
}
