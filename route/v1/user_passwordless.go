package v1

import (
	"strconv"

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
// at /2fa/verify. Public route, on the /login budget like the passkey sign-in.
func PostUserRecoveryLogin(ctx echo.Context) error {
	if !loginBudget(ctx.RealIP()).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	json := make(map[string]string)
	ctx.Bind(&json)

	user := service.MyService.User().GetUserAllInfoByName(json["username"])
	if user.Id == 0 || user.Password != "" || json["recovery_code"] == "" {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_CODE_INVALID)
	}
	if !userLimiter(user.Id).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	if !service.MyService.User().UseRecoveryCode(user.Id, json["recovery_code"]) {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_CODE_INVALID)
	}
	// the code is gone: read the row again so the count is right
	user = service.MyService.User().GetUserAllInfoById(strconv.Itoa(user.Id))
	if user.Id == 0 || user.Password != "" { // a password set back since the first read
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_CODE_INVALID)
	}
	signedInFrom(ctx.RealIP())
	return issueTokens(ctx, user)
}
