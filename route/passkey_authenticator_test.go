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
// JSON a browser hands back from navigator.credentials.create(), with "none" attestation, and
// from navigator.credentials.get(), signed with the same key.
type authenticator struct {
	key    *ecdsa.PrivateKey
	id     []byte
	aaguid []byte
	// handle is the user.id of the registration options: kept by create, handed back by get
	handle []byte
	// noUV makes it answer without the user-verified flag
	noUV bool
	// the BE and BS flags: a synced passkey (iCloud Keychain, Google Password Manager) sets both
	backupEligible, backedUp bool
	// extensions is the clientExtensionResults the browser adds to its answer, asked or not
	extensions map[string]interface{}
}

// flags is the authenticator data flags byte: user present, and the others as a is set.
func (a *authenticator) flags(f byte) byte {
	f |= 0x01
	if !a.noUV {
		f |= 0x04
	}
	if a.backupEligible {
		f |= 0x08
	}
	if a.backedUp {
		f |= 0x10
	}
	return f
}

// answer is the PublicKeyCredential JSON of a, with the browser's extension outputs if any.
func (a *authenticator) answer(response map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key", "response": response}
	if a.extensions != nil {
		out["clientExtensionResults"] = a.extensions
	}
	return out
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
	user, _ := options["user"].(map[string]interface{})
	userID, _ := user["id"].(string)
	if a.handle, err = b64.DecodeString(userID); err != nil || len(a.handle) == 0 {
		t.Fatalf("user.id of the options: %v", options["user"])
	}
	rpHash := sha256.Sum256([]byte(rpID))
	authData := append(rpHash[:], a.flags(0x40)) // with attested credential data
	authData = binary.BigEndian.AppendUint32(authData, 0)
	authData = append(authData, a.aaguid...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(a.id)))
	authData = append(append(authData, a.id...), cose...)
	attestation, err := webauthncbor.Marshal(map[string]interface{}{"fmt": "none", "attStmt": map[string]interface{}{}, "authData": authData})
	if err != nil {
		t.Fatal(err)
	}
	clientData, _ := json.Marshal(map[string]interface{}{"type": "webauthn.create", "challenge": options["challenge"], "origin": origin})
	return a.answer(map[string]interface{}{
		"attestationObject": b64.EncodeToString(attestation),
		"clientDataJSON":    b64.EncodeToString(clientData),
	})
}

// get answers the options of a sign-in (the "options" of login/begin), as a page served from
// origin would: authenticatorData || SHA-256(clientDataJSON) signed with the key, a signature
// counter of counter, and the user handle create kept.
func (a *authenticator) get(t *testing.T, options map[string]interface{}, origin, rpID string, counter uint32) map[string]interface{} {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	authData := binary.BigEndian.AppendUint32(append(rpHash[:], a.flags(0)), counter)
	clientData, _ := json.Marshal(map[string]interface{}{"type": "webauthn.get", "challenge": options["challenge"], "origin": origin})
	hash := sha256.Sum256(clientData)
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, sha256Sum(append(append([]byte{}, authData...), hash[:]...)))
	if err != nil {
		t.Fatal(err)
	}
	return a.answer(map[string]interface{}{
		"authenticatorData": b64.EncodeToString(authData),
		"clientDataJSON":    b64.EncodeToString(clientData),
		"signature":         b64.EncodeToString(sig),
		"userHandle":        b64.EncodeToString(a.handle),
	})
}

func sha256Sum(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
