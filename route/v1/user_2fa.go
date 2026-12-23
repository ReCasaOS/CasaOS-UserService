package v1

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/utils/common_err"
	"github.com/ReCasaOS/CasaOS-UserService/common"
	"github.com/ReCasaOS/CasaOS-UserService/model"
	"github.com/labstack/echo/v4"
	"github.com/pquerna/otp/totp"
	"golang.org/x/time/rate"

	"github.com/ReCasaOS/CasaOS-UserService/service"
	model2 "github.com/ReCasaOS/CasaOS-UserService/service/model"
)

// Per-user limiter for second-factor and password checks: burst 5, refill
// 5/min. Every attempt costs a token, correct answers included, and the token
// is taken before anything is checked: N concurrent attempts cannot all see a
// full bucket and all get verified. Five a minute is plenty for a human.
// ponytail: the map grows with the user count (one admin) and is never pruned.
var (
	// UserLimit is the per-user refill rate; exported so tests can lift it.
	UserLimit = rate.Every(time.Minute / 5)

	userLimitersMu sync.Mutex
	userLimiters   = map[int]*rate.Limiter{}
)

func userLimiter(id int) *rate.Limiter {
	userLimitersMu.Lock()
	defer userLimitersMu.Unlock()
	l, ok := userLimiters[id]
	if !ok {
		l = rate.NewLimiter(UserLimit, 5)
		userLimiters[id] = l
	}
	return l
}

// ResetUserLimiters drops every per-user limiter. Test hook: user ids restart
// at 1 in every fresh database while this map is process-wide, so without it
// a test inherits the budget another test spent on the same id.
func ResetUserLimiters() {
	userLimitersMu.Lock()
	defer userLimitersMu.Unlock()
	userLimiters = map[int]*rate.Limiter{}
}

func fail(ctx echo.Context, status, code int) error {
	return ctx.JSON(status, model.Result{Success: code, Message: common.GetMsg(code)})
}

func ok(ctx echo.Context, data interface{}) error {
	return ctx.JSON(common_err.SUCCESS, model.Result{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS), Data: data})
}

// PostUser2FAVerify exchanges the pre-auth token from /login plus a TOTP code
// or a recovery code for the usual access and refresh tokens. Public route,
// deliberately outside the /login budget: without a pre-auth token, which only a
// correct password on the limited /login mints, a request costs one signature
// check and nothing else; with one, attempts are bounded by the per-user
// budget and the token's five minutes. A global budget here would only let
// anyone starve /login with garbage.
func PostUser2FAVerify(ctx echo.Context) error {
	var body struct {
		PreAuthToken string `json:"pre_auth_token" form:"pre_auth_token"`
		Code         string `json:"code" form:"code"`
		RecoveryCode string `json:"recovery_code" form:"recovery_code"`
		SignInChoice
	}
	if err := ctx.Bind(&body); err != nil {
		return invalidParams(ctx)
	}

	claims, err := service.MyService.User().ParsePreAuthToken(body.PreAuthToken)
	if err != nil {
		// 400, not 401: the dashboard treats every 401 as an expired session.
		return fail(ctx, common_err.CLIENT_ERROR, common_err.VERIFICATION_FAILURE)
	}
	user := service.MyService.User().GetUserAllInfoById(strconv.Itoa(claims.ID))
	if user.Id == 0 || !user.TotpEnabled {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_NOT_ENABLED)
	}
	if !userLimiter(user.Id).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}

	code, recovery := body.Code, body.RecoveryCode
	switch {
	case code != "" && recovery == "":
		// VerifyTOTP checks the step against the row as read; ConsumeTOTPStep
		// is the atomic check, so a code replayed concurrently passes once.
		step, valid := service.VerifyTOTP(user.TotpSecret, code, user.TotpLastStep, time.Now())
		if !valid || !service.MyService.User().ConsumeTOTPStep(user.Id, step) {
			return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_CODE_INVALID)
		}
	case recovery != "" && code == "":
		if !service.MyService.User().UseRecoveryCode(user.Id, recovery) {
			return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_CODE_INVALID)
		}
		// the code is gone: read the row again so the count in the answer is right
		if fresh := service.MyService.User().GetUserAllInfoById(strconv.Itoa(user.Id)); fresh.Id != 0 {
			user = fresh
		}
	default:
		return fail(ctx, common_err.CLIENT_ERROR, common_err.INVALID_PARAMS)
	}
	return issueTokens(ctx, user, body.kept())
}

// PostUser2FASetup stores a pending secret and returns it for the authenticator.
// The session is not enough: the JWT middleware accepts a refresh token as an
// access token, so a stolen token alone must not be able to enrol an
// authenticator and lock the owner out. The password or a confirmation is required, as on
// /2fa/disable, and the check draws on the same per-user budget. A second factor is one of a
// password: an account without one is refused first.
func PostUser2FASetup(ctx echo.Context) error {
	user := service.MyService.User().GetUserAllInfoById(ctx.Request().Header.Get("user_id"))
	if user.Id == 0 {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	if user.TotpEnabled {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_ALREADY_ENABLED)
	}
	if user.Password == "" {
		return fail(ctx, common_err.CLIENT_ERROR, common.NO_PASSWORD)
	}
	json := make(map[string]string)
	ctx.Bind(&json)
	if !userLimiter(user.Id).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	if code := proveOwner2FA(user, json["password"], json["confirmation"]); code != 0 {
		return fail(ctx, common_err.CLIENT_ERROR, code)
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "CasaOS", AccountName: user.Username})
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	// Keyed on the row being still disabled: an enable that landed since the
	// read above wins, and this setup is refused like any other on an enabled row.
	if !service.MyService.User().SetPendingTOTP(user.Id, key.Secret()) {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_ALREADY_ENABLED)
	}
	return ok(ctx, map[string]string{"secret": key.Secret(), "otpauth_url": key.URL()})
}

// PostUser2FAEnable confirms the pending secret with a code and returns the
// recovery codes, once. The other sessions end with it; the token in the answer
// is the one this session goes on with.
func PostUser2FAEnable(ctx echo.Context) error {
	user := service.MyService.User().GetUserAllInfoById(ctx.Request().Header.Get("user_id"))
	if user.Id == 0 {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	if user.TotpEnabled {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_ALREADY_ENABLED)
	}
	if user.TotpSecret == "" {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_NOT_ENABLED)
	}
	if !userLimiter(user.Id).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	json := make(map[string]string)
	ctx.Bind(&json)

	step, valid := service.VerifyTOTP(user.TotpSecret, json["code"], 0, time.Now())
	if !valid {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_CODE_INVALID)
	}
	plain, hashes, err := service.NewRecoveryCodes()
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	// The enrolment step is recorded so that code cannot be replayed at first
	// login. EnableUserTOTP is a compare-and-set on the pending secret: of two
	// requests carrying the same code, one enables and gets its codes stored;
	// the loser re-reads the row to say what happened — enabled by the other
	// request, or the pending secret cleared by a password login in between.
	if !service.MyService.User().EnableUserTOTP(user.Id, user.TotpSecret, step, hashes) {
		if service.MyService.User().GetUserAllInfoById(strconv.Itoa(user.Id)).TotpEnabled {
			return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_ALREADY_ENABLED)
		}
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_NOT_ENABLED)
	}
	data := map[string]interface{}{"recovery_codes": plain}
	// 2FA is on and these codes are shown once: a pair that cannot be made costs this
	// session its renewal, never the codes.
	user.SessionVersion++ // see goOn
	if token, err := newTokens(user, sessionKept(ctx)); err == nil {
		data["token"] = token
	}
	return ok(ctx, data)
}

// proveOwner2FA is proveOwner with the answer the 2FA routes have always given a wrong
// password: a wrong code.
func proveOwner2FA(user model2.UserDBModel, password, token string) int {
	if _, code := proveOwner(user, password, token); code != common_err.PWD_INVALID_OLD {
		return code
	}
	return common.TWO_FA_CODE_INVALID
}

// PostUser2FADisable turns 2FA off after a current code, the password or a confirmation. The
// other sessions end with it; the answer is the one of a login, for this one to go on with.
func PostUser2FADisable(ctx echo.Context) error {
	user := service.MyService.User().GetUserAllInfoById(ctx.Request().Header.Get("user_id"))
	if user.Id == 0 {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	json := make(map[string]string)
	ctx.Bind(&json)
	code, password, token := json["code"], json["password"], json["confirmation"]
	if code != "" && password+token != "" { // exactly one of the three; proveOwner checks the other two
		return fail(ctx, common_err.CLIENT_ERROR, common_err.INVALID_PARAMS)
	}
	if !userLimiter(user.Id).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	// the proof before the state: of two requests carrying one confirmation, the second is
	// refused on it, whatever the first one changed
	if code == "" {
		if c := proveOwner2FA(user, password, token); c != 0 {
			return fail(ctx, common_err.CLIENT_ERROR, c)
		}
	}
	if !user.TotpEnabled {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_NOT_ENABLED)
	}
	if code != "" {
		if _, valid := service.VerifyTOTP(user.TotpSecret, code, user.TotpLastStep, time.Now()); !valid {
			return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_CODE_INVALID)
		}
	}
	// Keyed on the enrolment the factor was checked against: a stale disable
	// cannot turn off a 2FA enabled again since it read the row.
	if !service.MyService.User().DisableUserTOTP(user.Id, user.TotpSecret) {
		return fail(ctx, common_err.CLIENT_ERROR, common.TWO_FA_NOT_ENABLED)
	}
	user.TotpEnabled = false
	return goOn(ctx, user)
}

// PostUserEndSessions signs the account out everywhere else. The password or a confirmation is
// asked, as for a change of it: an access token alone must not become a new session that ends
// the owner's.
func PostUserEndSessions(ctx echo.Context) error {
	user := service.MyService.User().GetUserAllInfoById(ctx.Request().Header.Get("user_id"))
	if user.Id == 0 {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.USER_NOT_EXIST)
	}
	json := make(map[string]string)
	ctx.Bind(&json)
	if !userLimiter(user.Id).Allow() {
		return fail(ctx, common_err.TOO_MANY_REQUEST, common_err.TOO_MANY_LOGIN_REQUESTS)
	}
	if _, code := proveOwner(user, json["password"], json["confirmation"]); code != 0 {
		return fail(ctx, common_err.CLIENT_ERROR, code)
	}
	if err := service.MyService.User().EndSessions(user.Id); err != nil {
		return fail(ctx, common_err.SERVICE_ERROR, common_err.SERVICE_ERROR)
	}
	return goOn(ctx, user)
}

// goOn answers a session that just ended all the others, its own with them, with the pair
// of the session that follows the one of the row as it was read before. The row is not read
// again: if something else ended the sessions in between, a password change above all, the
// pair made here is already ended and the refresh refuses it.
func goOn(ctx echo.Context, user model2.UserDBModel) error {
	user.SessionVersion++
	return issueTokens(ctx, user, sessionKept(ctx))
}
