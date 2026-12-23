package v1

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/ReCasaOS/CasaOS-Common/utils/common_err"
	"github.com/ReCasaOS/CasaOS-Common/utils/jwt"
	"github.com/ReCasaOS/CasaOS-UserService/model"
	"github.com/ReCasaOS/CasaOS-UserService/pkg/config"
	"github.com/ReCasaOS/CasaOS-UserService/service"
	"github.com/labstack/echo/v4"
)

// A session is kept (its refresh token lasts seven days) or ends with the browser (12 hours past
// its last use). The sign-in chooses, and the box can choose for every sign-in: that is kept, as
// the login style is, in a file of its own, said by GET /v1/users/status to anybody. No file:
// the sign-in chooses. Turning it on changes the sessions opened after, not those already open.
const sessionEndsWithBrowserFile = "session-ends-with-browser"

func sessionEndsWithBrowserPath() string {
	return filepath.Join(config.AppInfo.UserDataPath, sessionEndsWithBrowserFile)
}

// SessionEndsWithBrowser is whether the box opens only sessions that end with the browser.
func SessionEndsWithBrowser() bool {
	raw, err := os.ReadFile(sessionEndsWithBrowserPath())
	return err == nil && strings.TrimSpace(string(raw)) == "on"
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

	// written beside and renamed, so a reader never sees half a file
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte("on\n"), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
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

// signInChoice is the part of a sign-in body that chooses the kind of the session.
type signInChoice struct {
	Remember *bool `json:"remember"`
}

// kept is the kind of the session a sign-in opens. A dashboard of before the choice says
// nothing: its sessions are kept, as they always were. The box can say no for every sign-in.
func (c signInChoice) kept() bool {
	return (c.Remember == nil || *c.Remember) && !SessionEndsWithBrowser()
}

// sessionKept is the kind of the session a request is made in, read from its access token, for
// the pair handed back inside it. A request with no token of a session (an internal one) and a
// token of before the choice are of a kept session.
func sessionKept(ctx echo.Context) bool {
	claims, ok := ctx.Get("user").(*jwt.Claims)
	return !ok || service.Kept(claims)
}
