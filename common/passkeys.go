package common

// Result codes for passkeys, after the two-factor ones.
const (
	PASSKEYS_UNAVAILABLE = 10018 // data.reason says why: no_origin, not_https, ip_address
	PASSKEY_REFUSED      = 10019
	PASSKEY_NOT_FOUND    = 10020

	// Passwordless accounts.
	NO_PASSWORD          = 10021 // the account has no password: sign in with a passkey or a recovery code
	ALREADY_PASSWORDLESS = 10022
	CONFIRMATION_INVALID = 10023
	LAST_PASSKEY         = 10024
	HAS_PASSWORD         = 10025
)

var passkeyMsg = map[int]string{
	PASSKEYS_UNAVAILABLE: "Passkeys cannot be used from this address",
	PASSKEY_REFUSED:      "Passkey refused",
	PASSKEY_NOT_FOUND:    "Passkey not found",
	NO_PASSWORD:          "This account has no password: it signs in with a passkey or a recovery code.",
	ALREADY_PASSWORDLESS: "This account already has no password",
	CONFIRMATION_INVALID: "The confirmation has expired or was already used: confirm again.",
	LAST_PASSKEY:         "The last passkey of a passwordless account cannot be removed",
	HAS_PASSWORD:         "This account has a password",
}
