package v1

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/ReCasaOS/CasaOS-Common/utils/common_err"
	"github.com/ReCasaOS/CasaOS-Common/utils/jwt"
	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/ReCasaOS/CasaOS-UserService/model"
	"github.com/ReCasaOS/CasaOS-UserService/pkg/config"
	"github.com/ReCasaOS/CasaOS-UserService/service"
	"github.com/labstack/echo/v4"
	"go.uber.org/zap"
)

// A session is kept (its refresh token lasts seven days) or ends with the browser (12 hours past
// its last use). The sign-in chooses, and the box can choose for every sign-in: that is kept, as
// the login style is, in a file of its own, said by GET /v1/users/status to anybody. No file:
// the sign-in chooses. Turning it on changes the sessions opened after, not those already open.
const sessionEndsWithBrowserFile = "session-ends-with-browser"

func sessionEndsWithBrowserPath() string {
	return filepath.Join(config.AppInfo.UserDataPath, sessionEndsWithBrowserFile)
}

// SessionEndsWithBrowser is whether the box opens only sessions that end with the browser: the
// file is there. A file that cannot be looked at is taken as there, so a box that cannot say
// opens no kept session.
func SessionEndsWithBrowser() bool {
	_, err := os.Stat(sessionEndsWithBrowserPath())
	if err != nil && !os.IsNotExist(err) {
		logger.Error("the session setting could not be read: the sessions end with the browser", zap.Error(err))
	}
	return !os.IsNotExist(err)
}

// setSessionEndsWithBrowser keeps the setting; off removes the file, so the box is as before.
func setSessionEndsWithBrowser(on bool) error {
	path := sessionEndsWithBrowserPath()
	if !on {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}

	// what is in it says nothing: a reader of a file half written already sees it on
	return os.WriteFile(path, []byte("on\n"), 0o644)
}

// PutSessionEndsWithBrowser turns the setting on or off: {"enabled": true} or {"enabled": false}.
func PutSessionEndsWithBrowser(ctx echo.Context) error {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := ctx.Bind(&req); err != nil || req.Enabled == nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{Success: common_err.INVALID_PARAMS, Message: "enabled is true or false"})
	}
	if err := setSessionEndsWithBrowser(*req.Enabled); err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{Success: common_err.SERVICE_ERROR, Message: err.Error()})
	}
	return ctx.JSON(http.StatusOK, model.Result{Success: common_err.SUCCESS, Message: common_err.GetMsg(common_err.SUCCESS), Data: map[string]bool{"enabled": *req.Enabled}})
}

// SignInChoice is the part of a sign-in body that chooses the kind of the session.
type SignInChoice struct {
	Remember remember `json:"remember" form:"remember"`
}

// remember is a boolean a sign-in may leave out, in a JSON body or a form: null or anything but a
// boolean is refused.
type remember struct{ set, value bool }

func (r *remember) UnmarshalJSON(raw []byte) error {
	if string(raw) == "null" {
		return errors.New("remember is true or false")
	}
	*r = remember{set: true}
	return json.Unmarshal(raw, &r.value)
}

func (r *remember) UnmarshalParam(param string) error {
	value, err := strconv.ParseBool(param)
	*r = remember{set: true, value: value}
	return err
}

// kept is the kind of the session a sign-in opens. A dashboard of before the choice says
// nothing: its sessions are kept, as they always were. The box can say no for every sign-in.
func (c SignInChoice) kept() bool {
	return (!c.Remember.set || c.Remember.value) && !SessionEndsWithBrowser()
}

// sessionKept is the kind of the session a request is made in, read from its access token, for
// the pair handed back inside it. A request with no token of a session (an internal one) and a
// token of before the choice are of a kept session.
func sessionKept(ctx echo.Context) bool {
	claims, ok := ctx.Get("user").(*jwt.Claims)
	return !ok || service.Kept(claims)
}
