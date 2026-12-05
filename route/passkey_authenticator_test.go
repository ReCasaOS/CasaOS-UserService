package route_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// authenticator is a simulated passkey: one ES256 key and one credential id. It builds the
// JSON a browser hands back from navigator.credentials.create(), with "none" attestation.
// Sign-in tests can extend it with an assertion built on the same key.
type authenticator struct {
	key    *ecdsa.PrivateKey
	id     []byte
	aaguid []byte
	// noUV makes it answer without the user-verified flag
	noUV bool
}

func newAuthenticator(t *testing.T) *authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	rand.Read(id)
	return &authenticator{key: key, id: id, aaguid: make([]byte, 16)}
}

var b64 = base64.RawURLEncoding

// create answers the options of a registration (the "options" of register/begin), as a page
// served from origin would.
func (a *authenticator) create(t *testing.T, options map[string]interface{}, origin, rpID string) map[string]interface{} {
	t.Helper()
	cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         int64(webauthncose.P256),
		XCoord:        a.key.X.FillBytes(make([]byte, 32)),
		YCoord:        a.key.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte(rpID))
	flags := byte(0x45) // user present, user verified, attested data
	if a.noUV {
		flags = 0x41
	}
	authData := append(rpHash[:], flags)
	authData = binary.BigEndian.AppendUint32(authData, 0)
	authData = append(authData, a.aaguid...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(a.id)))
	authData = append(append(authData, a.id...), cose...)
	attestation, err := webauthncbor.Marshal(map[string]interface{}{"fmt": "none", "attStmt": map[string]interface{}{}, "authData": authData})
	if err != nil {
		t.Fatal(err)
	}
	clientData, _ := json.Marshal(map[string]interface{}{"type": "webauthn.create", "challenge": options["challenge"], "origin": origin})
	return map[string]interface{}{
		"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"response": map[string]interface{}{
			"attestationObject": b64.EncodeToString(attestation),
			"clientDataJSON":    b64.EncodeToString(clientData),
		},
	}
}
