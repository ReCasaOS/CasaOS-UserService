package v1

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/ReCasaOS/CasaOS-Common/model"
	"github.com/ReCasaOS/CasaOS-Common/utils/common_err"
	"github.com/ReCasaOS/CasaOS-UserService/common"
	"github.com/ReCasaOS/CasaOS-UserService/service"
	model2 "github.com/ReCasaOS/CasaOS-UserService/service/model"
	"github.com/labstack/echo/v4"
)

// signedInUser is the user of a login body: never the password or its hash, but whether
// there is one, and how many recovery codes are left.
type signedInUser struct {
	model2.UserDBModel
	HasPassword       bool `json:"has_password"`
	RecoveryCodesLeft int  `json:"recovery_codes_left"`
}

// newSignedInUser takes the row as stored: the two fields are read before the password goes.
func newSignedInUser(full model2.UserDBModel) signedInUser {
	u := signedInUser{UserDBModel: full, HasPassword: full.Password != "", RecoveryCodesLeft: len(full.RecoveryCodes)}
	u.Password = ""
	return u
}

// PostUserRecoveryLogin signs a passwordless account in with one of its recovery codes. An
// account with a password never answers to one here: its codes are a second factor, taken
// at /2fa/verify. Public route, on the /login budget like the passkey sign-in. The last code
// leaves 8 new ones, in the answer beside the user, shown once.
func PostUserRecoveryLogin(ctx echo.Context) error {
	if !loginBudget(ctx.RealIP()).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	var body struct {
		Username     string `json:"username" form:"username"`
		RecoveryCode string `json:"recovery_code" form:"recovery_code"`
		SignInChoice
	}
	if err := ctx.Bind(&body); err != nil {
		return invalidParams(ctx)
	}

	user := service.MyService.User().GetUserAllInfoByName(body.Username)
	if user.Id == 0 || user.Password != "" || body.RecoveryCode == "" {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_CODE_INVALID)
	}
	if !userLimiter(user.Id).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	// new codes are made only for the last code, and only once it matches: bcrypt is slow
	var plain, fresh []string
	if len(user.RecoveryCodes) == 1 {
		if _, match := service.ConsumeRecoveryCode(user.RecoveryCodes, body.RecoveryCode); match {
			plain, fresh, _ = service.NewRecoveryCodes() // none made: the code runs out as before
		}
	}
	used, renewed := service.MyService.User().UseRecoveryCodeToSignIn(user.Id, body.RecoveryCode, fresh)
	if !used {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_CODE_INVALID)
	}
	// the code is gone: read the row again so the count is right
	user = service.MyService.User().GetUserAllInfoById(strconv.Itoa(user.Id))
	if user.Id == 0 || user.Password != "" { // a password set back since the first read
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_CODE_INVALID)
	}
	signedInFrom(ctx.RealIP())
	if !renewed {
		return issueTokens(ctx, user, body.kept())
	}
	token, err := newTokens(user, body.kept())
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	// beside the user, never in it: the page stores the user
	return ok(ctx, map[string]interface{}{"token": token, "user": newSignedInUser(user), "recovery_codes": plain})
}

// PostUserRecoveryCodeConfirm spends a recovery code of a passwordless account for a
// confirmation: what stands for the password it no longer has. With a password, the codes
// are a second factor, never a proof of the owner. It draws on the per-user budget.
func PostUserRecoveryCodeConfirm(ctx echo.Context) error {
	user := service.MyService.User().GetUserAllInfoById(ctx.Request().Header.Get("user_id"))
	if user.Id == 0 {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	if user.Password != "" {
		return fail(ctx, common_err.CLIENT_ERROR, common.HAS_PASSWORD)
	}
	json := make(map[string]string)
	ctx.Bind(&json)
	if !userLimiter(user.Id).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	if !service.MyService.User().UseRecoveryCode(user.Id, json["recovery_code"]) {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_CODE_INVALID)
	}
	// a password set back since the first read: the code was a second factor by then
	fresh := service.MyService.User().GetUserAllInfoById(strconv.Itoa(user.Id))
	if fresh.Id == 0 || fresh.Password != "" {
		return fail(ctx, common_err.CLIENT_ERROR, common.HAS_PASSWORD)
	}
	return ok(ctx, map[string]string{"confirmation": confirmations.put(fresh.Id, fresh.SessionVersion, byRecoveryCode)})
}

// PostUserPasswordless erases the password: from then on the account signs in with a passkey,
// or a recovery code. It takes a confirmation made with a passkey (a recovery code is not
// enough to bind the account to its passkeys), clears 2FA, ends the other sessions and hands
// back the 8 recovery codes, once, with the pair this session goes on with.
func PostUserPasswordless(ctx echo.Context) error {
	user := service.MyService.User().GetUserAllInfoById(ctx.Request().Header.Get("user_id"))
	if user.Id == 0 {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	body := make(map[string]string)
	ctx.Bind(&body)
	if !userLimiter(user.Id).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	if user.Password == "" { // before the confirmation is spent
		return fail(ctx, common_err.CLIENT_ERROR, common.ALREADY_PASSWORDLESS)
	}
	if body["confirmation"] == "" || body["password"] != "" { // only a confirmation will do, never the password
		return fail(ctx, common_err.CLIENT_ERROR, common.CONFIRMATION_INVALID)
	}
	if how, code := proveOwner(user, "", body["confirmation"]); code != 0 {
		return fail(ctx, common_err.CLIENT_ERROR, code)
	} else if how != byPasskey {
		return fail(ctx, common_err.CLIENT_ERROR, common.CONFIRMATION_INVALID)
	}
	plain, hashes, err := service.NewRecoveryCodes()
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	if err := service.MyService.User().GoPasswordless(user.Id, hashes); err != nil {
		switch {
		case errors.Is(err, service.ErrAlreadyPasswordless):
			return fail(ctx, common_err.CLIENT_ERROR, common.ALREADY_PASSWORDLESS)
		case errors.Is(err, service.ErrNoPasskey):
			return fail(ctx, common_err.CLIENT_ERROR, common.PASSKEY_NOT_FOUND)
		}
		return fail(ctx, common_err.SERVICE_ERROR, common_err.SERVICE_ERROR)
	}
	data := map[string]interface{}{"recovery_codes": plain}
	// the codes are shown once: a pair that cannot be made costs this session its renewal, never them
	user.SessionVersion++ // see goOn
	if token, err := newTokens(user, sessionKept(ctx)); err == nil {
		data["token"] = token
	}
	return ok(ctx, data)
}

// PostUserRecoveryCodes replaces the recovery codes with 8 new ones, shown once. Only an account
// that lives on them: passwordless, or with 2FA on. The proof is a confirmation or the password.
// Without a password the other sessions end with the old codes, and this one goes on with a new pair.
func PostUserRecoveryCodes(ctx echo.Context) error {
	user := service.MyService.User().GetUserAllInfoById(ctx.Request().Header.Get("user_id"))
	if user.Id == 0 {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	body := make(map[string]string)
	ctx.Bind(&body)
	if !userLimiter(user.Id).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	if user.Password != "" && !user.TotpEnabled {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_NOT_ENABLED)
	}
	if _, code := proveOwner(user, body["password"], body["confirmation"]); code != 0 {
		return fail(ctx, common_err.CLIENT_ERROR, code)
	}
	plain, hashes, err := service.NewRecoveryCodes()
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	if !service.MyService.User().ReplaceRecoveryCodes(user.Id, hashes) {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_NOT_ENABLED)
	}
	data := map[string]interface{}{"recovery_codes": plain}
	// the pair is the row's as it is now; one that cannot be made costs this session its renewal, never the codes
	if fresh := service.MyService.User().GetUserAllInfoById(strconv.Itoa(user.Id)); fresh.Id != 0 && fresh.Password == "" {
		if token, err := newTokens(fresh, sessionKept(ctx)); err == nil {
			data["token"] = token
		}
	}
	return ok(ctx, data)
}
