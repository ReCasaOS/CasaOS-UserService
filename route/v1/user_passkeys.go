package v1

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ReCasaOS/CasaOS-Common/utils/common_err"
	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/ReCasaOS/CasaOS-UserService/common"
	"github.com/ReCasaOS/CasaOS-UserService/model"
	"github.com/ReCasaOS/CasaOS-UserService/service"
	model2 "github.com/ReCasaOS/CasaOS-UserService/service/model"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/labstack/echo/v4"
	"go.uber.org/zap"
)

const maxPasskeyName = 64

// webauthnUser is an account as the WebAuthn library sees it. The handle is the account number,
// 8 bytes big-endian: it is not secret and must not change.
type webauthnUser struct {
	model2.UserDBModel
	passkeys []model2.PasskeyDBModel
}

func (u webauthnUser) WebAuthnID() []byte {
	return binary.BigEndian.AppendUint64(nil, uint64(u.Id))
}
func (u webauthnUser) WebAuthnName() string        { return u.Username }
func (u webauthnUser) WebAuthnDisplayName() string { return u.Username }
func (u webauthnUser) WebAuthnCredentials() []webauthn.Credential {
	list := make([]webauthn.Credential, 0, len(u.passkeys))
	for _, p := range u.passkeys {
		list = append(list, webauthn.Credential{ID: p.CredentialId, PublicKey: p.PublicKey,
			Flags:         webauthn.CredentialFlags{UserPresent: true, UserVerified: true, BackupEligible: p.BackupEligible, BackupState: p.BackupState},
			Authenticator: webauthn.Authenticator{AAGUID: p.AAGUID, SignCount: p.SignCount}})
	}
	return list
}

func currentWebauthnUser(ctx echo.Context) (webauthnUser, bool) {
	user := service.MyService.User().GetUserAllInfoById(ctx.Request().Header.Get("user_id"))
	return webauthnUser{user, service.MyService.User().ListPasskeys(user.Id)}, user.Id != 0
}

// passkeysUnavailable answers a page the browser will not make passkeys for.
func passkeysUnavailable(ctx echo.Context, err error) error {
	var u *unavailableError
	if errors.As(err, &u) {
		return ctx.JSON(http.StatusBadRequest, model.Result{Success: common.PASSKEYS_UNAVAILABLE,
			Message: common.GetMsg(common.PASSKEYS_UNAVAILABLE), Data: map[string]string{"reason": u.Reason}})
	}
	logger.Error("passkey configuration failed", zap.Error(err))
	return fail(ctx, common_err.SERVICE_ERROR, common_err.SERVICE_ERROR)
}

// passkeyRefused answers 10019 and logs why the library said no. Its details name the check
// (the origin, the RP ID hash, a flag) and the values compared, never a key or a password.
func passkeyRefused(ctx echo.Context, what string, err error) error {
	fields := []zap.Field{zap.Error(err)}
	var pe *protocol.Error
	if errors.As(err, &pe) && pe.DevInfo != "" {
		fields = append(fields, zap.String("debug", pe.DevInfo))
	}
	logger.Warn(what, fields...)
	return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_REFUSED)
}

func GetUserPasskeys(ctx echo.Context) error {
	user, found := currentWebauthnUser(ctx)
	if !found {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	return ok(ctx, user.passkeys)
}

// PostUserPasskeyBegin starts adding a passkey. The password, or a confirmation, is asked on top
// of the session, as for 2FA: a stolen token alone must not plant a way back in. The check
// draws on the same per-user budget.
func PostUserPasskeyBegin(ctx echo.Context) error {
	user, found := currentWebauthnUser(ctx)
	if !found {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	body := make(map[string]string)
	ctx.Bind(&body)
	if !userLimiter(user.Id).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	// the page first: an address that cannot hold a passkey must not spend the confirmation
	party, rpID, err := passkeyParty(ctx.Request().Header.Get("Origin"))
	if err != nil {
		return passkeysUnavailable(ctx, err)
	}
	if _, code := proveOwner(user.UserDBModel, body["password"], body["confirmation"]); code != 0 {
		return fail(ctx, common_err.CLIENT_ERROR, code)
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(user.passkeys))
	for _, p := range user.passkeys {
		exclude = append(exclude, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: p.CredentialId})
	}
	// a discoverable credential with a check of the person, so that sign-in needs no username
	creation, session, err := party.BeginRegistration(user,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}),
		// after the selection, which it would replace: residentKey and the older requireResidentKey
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(exclude),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation))
	if err != nil {
		return passkeysUnavailable(ctx, err)
	}
	// options is the object the browser's PublicKeyCredential.parseCreationOptionsFromJSON takes
	return ok(ctx, map[string]interface{}{"ceremony": registrations.put(*session, rpID, user.Id, user.SessionVersion), "options": creation.Response})
}

// PostUserPasskeyFinish checks what the authenticator made and stores it.
func PostUserPasskeyFinish(ctx echo.Context) error {
	user, found := currentWebauthnUser(ctx)
	if !found {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	var body struct {
		Ceremony   string          `json:"ceremony"`
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	ctx.Bind(&body)
	name := strings.TrimSpace(body.Name)
	if name == "" || utf8.RuneCountInString(name) > maxPasskeyName || len(body.Credential) == 0 {
		return fail(ctx, common_err.CLIENT_ERROR, common_err.INVALID_PARAMS)
	}
	// taken before anything is checked: a ceremony is good for one answer
	c, live := registrations.take(body.Ceremony)
	party, rpID, err := passkeyParty(ctx.Request().Header.Get("Origin"))
	if err != nil {
		return passkeysUnavailable(ctx, err)
	}
	// begun in sessions ended since: a passkey must not be planted from one held over the owner's clean-up
	if !live || c.userID != user.Id || c.rpID != rpID || c.sessionVersion != user.SessionVersion {
		return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_REFUSED)
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body.Credential)
	if err != nil {
		return passkeyRefused(ctx, "passkey registration refused", err)
	}
	cred, err := party.CreateCredential(user, c.session, parsed)
	if err != nil {
		return passkeyRefused(ctx, "passkey registration refused", err)
	}
	transports := make([]string, len(cred.Transport))
	for i, t := range cred.Transport {
		transports[i] = string(t)
	}
	p := model2.PasskeyDBModel{
		UserId: user.Id, CredentialId: cred.ID, PublicKey: cred.PublicKey, SignCount: cred.Authenticator.SignCount,
		AAGUID: cred.Authenticator.AAGUID, Transports: transports,
		BackupEligible: cred.Flags.BackupEligible, BackupState: cred.Flags.BackupState,
		RpId: rpID, Name: name,
	}
	if err := service.MyService.User().AddPasskey(p); err != nil {
		if errors.Is(err, service.ErrPasskeyExists) {
			return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_REFUSED)
		}
		logger.Error("could not store a passkey", zap.Error(err))
		return fail(ctx, common_err.SERVICE_ERROR, common_err.SERVICE_ERROR)
	}
	// the row as stored, with its number and date
	for _, s := range service.MyService.User().ListPasskeys(user.Id) {
		if string(s.CredentialId) == string(cred.ID) {
			return ok(ctx, s)
		}
	}
	return ok(ctx, p)
}

func passkeyID(ctx echo.Context) (int, bool) {
	id, err := strconv.Atoi(ctx.Param("id"))
	return id, err == nil
}

func PutUserPasskey(ctx echo.Context) error {
	user, found := currentWebauthnUser(ctx)
	if !found {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	body := make(map[string]string)
	ctx.Bind(&body)
	name := strings.TrimSpace(body["name"])
	id, idOK := passkeyID(ctx)
	if !idOK || name == "" || utf8.RuneCountInString(name) > maxPasskeyName {
		return fail(ctx, common_err.CLIENT_ERROR, common_err.INVALID_PARAMS)
	}
	if !service.MyService.User().RenamePasskey(user.Id, id, name) {
		return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_NOT_FOUND)
	}
	// the passkey as stored now
	for _, p := range service.MyService.User().ListPasskeys(user.Id) {
		if p.Id == id {
			return ok(ctx, p)
		}
	}
	return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_NOT_FOUND)
}

// DeleteUserPasskey removes one, on the password or a confirmation, and ends the other
// sessions: a passkey that was planted is a session that must not survive its removal.
func DeleteUserPasskey(ctx echo.Context) error {
	user, found := currentWebauthnUser(ctx)
	if !found {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	body := make(map[string]string)
	ctx.Bind(&body)
	id, idOK := passkeyID(ctx)
	if !idOK {
		return fail(ctx, common_err.CLIENT_ERROR, common_err.INVALID_PARAMS)
	}
	if !userLimiter(user.Id).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	if _, code := proveOwner(user.UserDBModel, body["password"], body["confirmation"]); code != 0 {
		return fail(ctx, common_err.CLIENT_ERROR, code)
	}
	if err := service.MyService.User().DeletePasskey(user.Id, id); err != nil {
		if errors.Is(err, service.ErrPasskeyNotFound) {
			return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_NOT_FOUND)
		}
		if errors.Is(err, service.ErrLastPasskey) {
			return fail(ctx, common_err.CLIENT_ERROR, common.LAST_PASSKEY)
		}
		return fail(ctx, common_err.SERVICE_ERROR, common_err.SERVICE_ERROR)
	}
	if err := service.MyService.User().EndSessions(user.Id); err != nil {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.SERVICE_ERROR)
	}
	return goOn(ctx, user.UserDBModel)
}

// on is the account with only its passkeys of rpID: the ones a page of that domain can use.
func (u webauthnUser) on(rpID string) webauthnUser {
	here := webauthnUser{UserDBModel: u.UserDBModel}
	for _, p := range u.passkeys {
		if p.RpId == rpID {
			here.passkeys = append(here.passkeys, p)
		}
	}
	return here
}

// PostUserPasskeyConfirmBegin starts a confirmation with one of the account's passkeys of this
// domain: what a sensitive change takes in place of the password.
func PostUserPasskeyConfirmBegin(ctx echo.Context) error {
	user, found := currentWebauthnUser(ctx)
	if !found {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	party, rpID, err := passkeyParty(ctx.Request().Header.Get("Origin"))
	if err != nil {
		return passkeysUnavailable(ctx, err)
	}
	user = user.on(rpID)
	if len(user.passkeys) == 0 {
		return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_NOT_FOUND)
	}
	assertion, session, err := party.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return passkeysUnavailable(ctx, err)
	}
	return ok(ctx, map[string]interface{}{"ceremony": reauths.put(*session, rpID, user.Id, user.SessionVersion), "options": assertion.Response})
}

// PostUserPasskeyConfirmFinish checks what the authenticator signed and answers a confirmation,
// good once in the next five minutes. It draws on the per-user budget.
func PostUserPasskeyConfirmFinish(ctx echo.Context) error {
	user, found := currentWebauthnUser(ctx)
	if !found {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	if !userLimiter(user.Id).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	var body struct {
		Ceremony   string          `json:"ceremony"`
		Credential json.RawMessage `json:"credential"`
	}
	ctx.Bind(&body)
	// taken before anything is checked: a ceremony is good for one answer
	c, live := reauths.take(body.Ceremony)
	party, rpID, err := passkeyParty(ctx.Request().Header.Get("Origin"))
	if err != nil {
		return passkeysUnavailable(ctx, err)
	}
	if !live || c.userID != user.Id || c.rpID != rpID {
		return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_REFUSED)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body.Credential)
	if err != nil {
		return passkeyRefused(ctx, "passkey confirmation refused", err)
	}
	// the passkeys the ceremony allowed: the library checks the user owns every one
	user = user.on(rpID)
	credential, err := party.ValidateLogin(user, c.session, parsed)
	if err != nil {
		return passkeyRefused(ctx, "passkey confirmation refused", err)
	}
	var stored model2.PasskeyDBModel
	for _, p := range user.passkeys {
		if string(p.CredentialId) == string(credential.ID) {
			stored = p
		}
	}
	counts := []zap.Field{zap.Int("passkey", stored.Id), zap.Uint32("stored", stored.SignCount), zap.Uint32("received", credential.Authenticator.SignCount)}
	if credential.Authenticator.CloneWarning {
		logger.Warn("passkey confirmation refused: the signature counter did not go forward", counts...)
		return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_REFUSED)
	}
	if !service.MyService.User().TouchPasskey(stored.Id, stored.SignCount, credential.Authenticator.SignCount, time.Now()) {
		logger.Warn("passkey confirmation refused: the sign count changed since it was read, or the passkey is gone", counts...)
		return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_REFUSED)
	}
	return ok(ctx, map[string]string{"confirmation": confirmations.put(user.Id, user.SessionVersion, byPasskey)})
}

// PostPasskeyLoginBegin starts a sign-in with no account named: the authenticator offers the
// passkeys it holds for this domain. Public, like /login.
func PostPasskeyLoginBegin(ctx echo.Context) error {
	party, rpID, err := passkeyParty(ctx.Request().Header.Get("Origin"))
	if err != nil {
		return passkeysUnavailable(ctx, err)
	}
	assertion, session, err := party.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return passkeysUnavailable(ctx, err)
	}
	return ok(ctx, map[string]interface{}{"ceremony": logins.put(*session, rpID, 0, 0), "options": assertion.Response})
}

// PostPasskeyLoginFinish signs in with what the authenticator signed. A passkey is the password
// and the second factor in one (it is a possession checked by a fingerprint or a PIN), so a
// 2FA account gets its tokens here. Public: it draws on the /login budget, first of all.
func PostPasskeyLoginFinish(ctx echo.Context) error {
	if !loginBudget(ctx.RealIP()).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	var body struct {
		Ceremony   string          `json:"ceremony"`
		Credential json.RawMessage `json:"credential"`
		SignInChoice
	}
	if err := ctx.Bind(&body); err != nil {
		return invalidParams(ctx)
	}
	// taken before anything is checked: a ceremony is good for one answer
	c, live := logins.take(body.Ceremony)
	party, rpID, err := passkeyParty(ctx.Request().Header.Get("Origin"))
	if err != nil {
		return passkeysUnavailable(ctx, err)
	}
	if !live || c.rpID != rpID {
		return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_REFUSED)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body.Credential)
	if err != nil {
		return passkeyRefused(ctx, "passkey sign-in refused", err)
	}
	var stored model2.PasskeyDBModel
	account, credential, err := party.ValidatePasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		p, found := service.MyService.User().PasskeyByCredential(rpID, rawID)
		// the passkey must belong to the account the authenticator names
		if !found || len(userHandle) != 8 || binary.BigEndian.Uint64(userHandle) != uint64(p.UserId) {
			return nil, errors.New("unknown passkey")
		}
		user := service.MyService.User().GetUserAllInfoById(strconv.Itoa(p.UserId))
		if user.Id == 0 {
			return nil, errors.New("unknown account")
		}
		stored = p
		return webauthnUser{user, []model2.PasskeyDBModel{p}}, nil
	}, c.session, parsed)
	if err != nil {
		return passkeyRefused(ctx, "passkey sign-in refused", err)
	}
	counts := []zap.Field{zap.Int("passkey", stored.Id), zap.Uint32("stored", stored.SignCount), zap.Uint32("received", credential.Authenticator.SignCount)}
	// a counter that did not go forward is a copied authenticator; 0 then 0 is not
	if credential.Authenticator.CloneWarning {
		logger.Warn("passkey sign-in refused: the signature counter did not go forward", counts...)
		return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_REFUSED)
	}
	// conditional on the count as read: a racing sign-in or a deleted row is a refusal
	if !service.MyService.User().TouchPasskey(stored.Id, stored.SignCount, credential.Authenticator.SignCount, time.Now()) {
		logger.Warn("passkey sign-in refused: the sign count changed since it was read, or the passkey is gone", counts...)
		return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_REFUSED)
	}
	signedInFrom(ctx.RealIP())
	return issueTokens(ctx, account.(webauthnUser).UserDBModel, body.kept())
}
