package common

// Result codes for passkeys, after the two-factor ones.
const (
	PASSKEYS_UNAVAILABLE = 10018 // data.reason says why: no_origin, not_https, ip_address
	PASSKEY_REFUSED      = 10019
	PASSKEY_NOT_FOUND    = 10020
)

var passkeyMsg = map[int]string{
	PASSKEYS_UNAVAILABLE: "Passkeys cannot be used from this address",
	PASSKEY_REFUSED:      "Passkey refused",
	PASSKEY_NOT_FOUND:    "Passkey not found",
}
