/*
 * @Author: LinkLeong link@icewhale.com
 * @Date: 2022-03-18 11:40:55
 * @LastEditors: LinkLeong
 * @LastEditTime: 2022-07-12 10:05:37
 * @Description:
 * @Website: https://www.casaos.io
 * Copyright (c) 2022 by icewhale, All Rights Reserved.
 */
package service

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"path"
	"strings"
	"io"
	"mime/multipart"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/utils/jwt"
	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/ReCasaOS/CasaOS-UserService/service/model"
	gojwt "github.com/golang-jwt/jwt/v4"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

type UserService interface {
	UpLoadFile(file multipart.File, name string) error
	CreateUser(m model.UserDBModel) model.UserDBModel
	GetUserCount() (userCount int64)
	UpdateUser(m model.UserDBModel)
	// UpdateUserPassword stores the hash and ends the sessions opened before (SessionVersion)
	UpdateUserPassword(m model.UserDBModel) error
	// EndSessions refuses every refresh token made before it
	EndSessions(id int) error
	// AccessToken and RefreshToken make the pair of the session the row is at; SessionOf and
	// Kept read a refresh token back. A session that is not kept ends with the browser.
	AccessToken(m model.UserDBModel, kept bool) (string, error)
	RefreshToken(m model.UserDBModel, kept bool) (string, error)
	GetUserInfoById(id string) (m model.UserDBModel)
	FindUserRole(id string) (m model.UserDBModel, err error)
	GetUserAllInfoById(id string) (m model.UserDBModel)
	GetUserAllInfoByName(userName string) (m model.UserDBModel)
	DeleteUserById(id string) error
	GetUserInfoByUserName(userName string) (m model.UserDBModel)
	GetAllUserName() (list []model.UserDBModel)
	// ListUsers is every account with what the owner's list shows, by id
	ListUsers() (list []model.UserDBModel)
	// NormaliseRoles makes every account of before roles the administrator it was
	NormaliseRoles()
	SetUserRights(id string, rights []string) error
	SetUserFolders(id string, folders []Folder) error
	UpdateUserTOTP(m model.UserDBModel) error
	// ResetUserCredentials writes the password and the four 2FA columns, removes the passkeys and
	// ends the sessions opened before, in one transaction: all, or none. It returns how many
	// passkeys went.
	ResetUserCredentials(m model.UserDBModel) (int64, error)
	ReplacePasswordHash(id int, current, replacement string) bool
	EnableUserTOTP(id int, secret string, step int64, hashes []string) bool
	ClearPendingTOTP(id int, secret string) bool
	SetPendingTOTP(id int, secret string) bool
	DisableUserTOTP(id int, secret string) bool
	ConsumeTOTPStep(id int, step int64) bool
	UseRecoveryCode(id int, code string) bool
	// UseRecoveryCodeToSignIn: when code is the last of an account without a password, fresh
	// takes its place in the same write (renewed)
	UseRecoveryCodeToSignIn(id int, code string, fresh []string) (used, renewed bool)

	// Passkeys: each belongs to one account; a change keyed on the wrong account changes nothing
	ListPasskeys(userID int) []model.PasskeyDBModel
	AddPasskey(p model.PasskeyDBModel) error
	PasskeyByCredential(rpID string, credentialID []byte) (model.PasskeyDBModel, bool)
	RenamePasskey(userID, id int, name string) bool
	// DeletePasskey: ErrPasskeyNotFound, or ErrLastPasskey for the only way in of a passwordless account
	DeletePasskey(userID, id int) error
	TouchPasskey(id int, storedCount, signCount uint32, usedAt time.Time) bool
	PasskeyCount(userID int) int64

	// Passwordless: an account whose password is "" signs in with a passkey or a recovery code.
	// Each is one conditional statement.
	GoPasswordless(id int, hashes []string) error // ErrAlreadyPasswordless, ErrNoPasskey
	LeavePasswordless(id int, hash string) bool
	ReplaceRecoveryCodes(id int, hashes []string) bool

	GetKeyPair() (*ecdsa.PrivateKey, *ecdsa.PublicKey)
	IssuePreAuthToken(m model.UserDBModel) (string, error)
	ParsePreAuthToken(token string) (*jwt.Claims, error)
}

// UserRegisterHash holds the keys handed out to create the first account, and
// UserRegisterMu guards it: the handlers run on a goroutine per request.
var (
	UserRegisterMu   sync.Mutex
	UserRegisterHash = make(map[string]string)
)

type userService struct {
	privateKey *ecdsa.PrivateKey // keep this private - NEVER expose it!!!
	publicKey  *ecdsa.PublicKey

	// preAuthPriv signs the token /login hands out between the password and
	// the second factor. It is never published in the JWKS, so nothing else
	// accepts that token as an access token.
	preAuthPriv *ecdsa.PrivateKey
	preAuthPub  *ecdsa.PublicKey

	db *gorm.DB
}

func (u *userService) DeleteUserById(id string) error {
	// the account's passkeys go with it, or a deleted account's number reused would inherit them
	return u.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_id = ?", id).Delete(&model.PasskeyDBModel{}).Error; err != nil {
			return err
		}
		return tx.Where("id= ?", id).Delete(&model.UserDBModel{}).Error
	})
}

func (u *userService) GetAllUserName() (list []model.UserDBModel) {
	u.db.Select("username").Find(&list)
	return
}

func (u *userService) ListUsers() (list []model.UserDBModel) {
	u.db.Select("id", "username", "role", "totp_enabled", "rights", "folders").Order("id").Find(&list)
	return
}

// ValidRights are the names a right can have.
var ValidRights = []string{"storage", "vm", "backups", "fleet", "system"}

// ParseRights reads the stored column: the valid names it holds, each once, in the order of
// ValidRights. Anything else, invalid JSON included, is no rights.
func ParseRights(stored string) []string {
	var names []string
	_ = json.Unmarshal([]byte(stored), &names)
	return NormaliseRights(names)
}

// NormaliseRights keeps the valid names, each once, in the order of ValidRights.
func NormaliseRights(names []string) []string {
	out := []string{}
	for _, v := range ValidRights {
		if slices.Contains(names, v) {
			out = append(out, v)
		}
	}
	return out
}

// SetUserRights replaces the rights of a user account; the administrator's row is never written.
func (u *userService) SetUserRights(id string, rights []string) error {
	stored, _ := json.Marshal(NormaliseRights(rights))
	return u.db.Model(&model.UserDBModel{}).Where("id = ? AND role <> ?", id, "admin").Update("rights", string(stored)).Error
}

// Folder is a folder of Files given to a user account, to read, or to read and write.
type Folder struct {
	Path  string `json:"path"`
	Write bool   `json:"write"`
}

// FoldersMax is how many folders one account can be given.
const FoldersMax = 32

// ErrBadFolders is a list of folders that cannot be given as it is.
var ErrBadFolders = errors.New("folders: each an absolute path spelled once, not /, none inside another, at most 32")

// CheckFolders is the list as it is stored, or ErrBadFolders: every path absolute and spelled
// once (no `.`, `..`, `//` nor trailing slash), not `/`, each path once, none inside another
// of the list (one folder, one mode: no doubt which applies), at most FoldersMax. Whether a
// path is a folder of the box the core judges, when it is reached.
func CheckFolders(folders []Folder) ([]Folder, error) {
	if len(folders) > FoldersMax {
		return nil, ErrBadFolders
	}
	out := []Folder{}
	for _, f := range folders {
		p := f.Path
		if p == "" || p[0] != '/' || p == "/" || path.Clean(p) != p || strings.ContainsRune(p, 0) {
			return nil, ErrBadFolders
		}
		for _, other := range out {
			if other.Path == p || strings.HasPrefix(p, other.Path+"/") || strings.HasPrefix(other.Path, p+"/") {
				return nil, ErrBadFolders
			}
		}
		out = append(out, Folder{Path: p, Write: f.Write})
	}
	return out, nil
}

// ParseFolders reads the stored column; anything that does not pass CheckFolders, invalid
// JSON included, is no folder.
func ParseFolders(stored string) []Folder {
	var folders []Folder
	if json.Unmarshal([]byte(stored), &folders) != nil {
		return []Folder{}
	}
	out, err := CheckFolders(folders)
	if err != nil {
		return []Folder{}
	}
	return out
}

// SetUserFolders replaces the folders of a user account; the administrator's row is never
// written. The list is checked by the caller.
func (u *userService) SetUserFolders(id string, folders []Folder) error {
	stored, _ := json.Marshal(folders)
	return u.db.Model(&model.UserDBModel{}).Where("id = ? AND role <> ?", id, "admin").Update("folders", string(stored)).Error
}

func (u *userService) NormaliseRoles() {
	u.db.Model(&model.UserDBModel{}).Where("role = '' OR role IS NULL").Update("role", "admin")
}

func (u *userService) CreateUser(m model.UserDBModel) model.UserDBModel {
	if m.SessionVersion == 0 {
		m.SessionVersion = time.Now().UnixNano() // see the field: no token of an earlier account is of this one
	}
	// the next number is past the highest ever given (the counter) and past every row there
	// (a database of before the counter); id 0 left on failure tells the caller
	err := u.db.Transaction(func(tx *gorm.DB) error {
		counter := model.UserIdCounter{Id: 1}
		if err := tx.FirstOrCreate(&counter).Error; err != nil {
			return err
		}
		var highest int
		if err := tx.Model(&model.UserDBModel{}).Select("COALESCE(MAX(id), 0)").Scan(&highest).Error; err != nil {
			return err
		}
		m.Id = max(highest, counter.Last) + 1
		if err := tx.Create(&m).Error; err != nil {
			return err
		}
		return tx.Model(&counter).Update("last", m.Id).Error
	})
	if err != nil {
		logger.Error("could not create the account", zap.Error(err))
		m.Id = 0
	}
	return m
}

func (u *userService) GetUserCount() (userCount int64) {
	u.db.Find(&model.UserDBModel{}).Count(&userCount)
	return
}

func (u *userService) UpdateUser(m model.UserDBModel) {
	// session_version: a profile saved from a row read earlier must not bring ended sessions back
	u.db.Model(&m).Omit("password", "totp_secret", "totp_enabled", "totp_last_step", "recovery_codes", "session_version", "rights", "folders").Updates(&m)
}

// UpdateUserTOTP writes the four 2FA columns, zero values included: Updates
// alone skips false/0/"" and could never disable.
func (u *userService) UpdateUserTOTP(m model.UserDBModel) error {
	return u.db.Model(&m).Select("totp_secret", "totp_enabled", "totp_last_step", "recovery_codes").Updates(&m).Error
}

// EnableUserTOTP turns the pending secret on, recording the enrolment step
// and the recovery-code hashes, and reports whether it did. The write is
// keyed on the row being still disabled with that very secret, so of two
// enable requests released together exactly one wins and the recovery codes
// it returned are the ones in the row; the loser updates nothing.
func (u *userService) EnableUserTOTP(id int, secret string, step int64, hashes []string) bool {
	return u.changedEndingSessions("enable", id, func(tx *gorm.DB) *gorm.DB {
		return tx.Model(&model.UserDBModel{Id: id}).Select("totp_enabled", "totp_last_step", "recovery_codes").Where("totp_enabled = ? AND totp_secret = ?", false, secret).Updates(&model.UserDBModel{TotpEnabled: true, TotpLastStep: step, RecoveryCodes: hashes})
	})
}

// ReplacePasswordHash swaps a stored hash for another hash of the same password
// and reports whether it did. The write is keyed on the hash as read: a sign-in
// that read the row before a password change wrote it must not put the old
// password back.
func (u *userService) ReplacePasswordHash(id int, current, replacement string) bool {
	return changedOne("replace password hash", u.db.Model(&model.UserDBModel{Id: id}).Where("password = ?", current).Update("password", replacement))
}

// ClearPendingTOTP removes a never-enabled secret and reports whether it did.
// The write is keyed on the row being still disabled with the secret as read:
// a login that read the row before /2fa/enable wrote it must not zero an
// enabled 2FA on its way to a full session.
func (u *userService) ClearPendingTOTP(id int, secret string) bool {
	return changedOne("clear pending secret", u.db.Model(&model.UserDBModel{Id: id}).Where("totp_enabled = ? AND totp_secret = ?", false, secret).Update("totp_secret", ""))
}

// SetPendingTOTP stores a fresh, not yet enabled secret and reports whether
// it did. Keyed on the row being still disabled: a setup that read the row
// before /2fa/enable wrote it must not replace an enabled secret with a
// pending one, which would leave the caller of enable with recovery codes
// that exist nowhere.
func (u *userService) SetPendingTOTP(id int, secret string) bool {
	return changedOne("set pending secret", u.db.Model(&model.UserDBModel{Id: id}).Where("totp_enabled = ?", false).Update("totp_secret", secret))
}

// DisableUserTOTP zeroes the four 2FA columns and reports whether it did.
// Keyed on the row being enabled with the secret the factor was checked
// against: a disable that verified against one enrolment cannot turn off a
// later one.
func (u *userService) DisableUserTOTP(id int, secret string) bool {
	return u.changedEndingSessions("disable", id, func(tx *gorm.DB) *gorm.DB {
		return tx.Model(&model.UserDBModel{Id: id}).Select("totp_secret", "totp_enabled", "totp_last_step", "recovery_codes").Where("totp_enabled = ? AND totp_secret = ?", true, secret).Updates(&model.UserDBModel{})
	})
}

// changedEndingSessions is changedOne for a change of the second factor: the sessions opened
// before it end with it, in the same transaction, so neither happens without the other.
func (u *userService) changedEndingSessions(what string, id int, change func(tx *gorm.DB) *gorm.DB) bool {
	changed := false
	err := u.db.Transaction(func(tx *gorm.DB) error {
		if changed = changedOne(what, change(tx)); !changed {
			return nil
		}
		return endSessions(tx, id)
	})
	if err != nil {
		logger.Error("2fa: "+what+" failed", zap.Error(err))
		return false
	}
	return changed
}

func endSessions(db *gorm.DB, id int) error {
	return db.Model(&model.UserDBModel{Id: id}).Update("session_version", gorm.Expr("session_version + 1")).Error
}

func (u *userService) EndSessions(id int) error {
	return endSessions(u.db, id)
}

// changedOne reports whether the statement updated exactly one row. A failing
// statement (locked or broken database) is logged and counts as no row: the
// factor is refused, never accepted, on a database that could not record it.
func changedOne(what string, res *gorm.DB) bool {
	if res.Error != nil {
		logger.Error("2fa: "+what+" failed", zap.Error(res.Error))
		return false
	}
	return res.RowsAffected == 1
}

// ConsumeTOTPStep records step as the last accepted one and reports whether
// it was still unused. The replay guard lives here, in one conditional
// UPDATE, so no caller can bypass it: SQLite executes a statement under its
// write lock, so of two requests replaying the same code the second one
// finds the step already recorded and updates no row.
func (u *userService) ConsumeTOTPStep(id int, step int64) bool {
	return changedOne("consume step", u.db.Model(&model.UserDBModel{Id: id}).Where("totp_last_step < ?", step).Update("totp_last_step", step))
}

// UseRecoveryCode removes the hash matching code from the user's list and
// reports whether it did. The write is keyed on the list as it was read (its
// JSON, byte for byte what the serializer stored), so it is the same
// compare-and-set as ConsumeTOTPStep: a code presented twice at once is
// removed once, the loser sees no row updated and is told the code is invalid.
// Only this column is written, so it cannot clobber a concurrent TOTP step.
// ponytail: two *different* codes used in the same instant also lose one;
// the losing code is not consumed, its owner just retries.
func (u *userService) UseRecoveryCode(id int, code string) bool {
	used, _ := u.useRecoveryCode(id, code, nil)
	return used
}

// UseRecoveryCodeToSignIn is UseRecoveryCode for a sign-in with a recovery code: when code is the
// last of an account without a password, fresh goes in its place in the same compare-and-set, so a
// session opened with it is never left with nothing to repair the account (no passkey works on an
// IP address). With a password the codes are a second factor: they run out as before.
func (u *userService) UseRecoveryCodeToSignIn(id int, code string, fresh []string) (used, renewed bool) {
	return u.useRecoveryCode(id, code, fresh)
}

func (u *userService) useRecoveryCode(id int, code string, fresh []string) (used, renewed bool) {
	var user model.UserDBModel
	if err := u.db.Where("id = ?", id).First(&user).Error; err != nil {
		logger.Error("2fa: read recovery codes failed", zap.Error(err))
		return false, false
	}
	remaining, ok := ConsumeRecoveryCode(user.RecoveryCodes, code)
	if !ok {
		return false, false
	}
	prev, _ := json.Marshal(user.RecoveryCodes)
	write := u.db.Model(&model.UserDBModel{Id: id}).Select("recovery_codes").Where("recovery_codes = ?", string(prev))
	if renewed = len(remaining) == 0 && len(fresh) > 0 && user.Password == ""; renewed {
		remaining = fresh
		write = write.Where("password = ''")
	}
	if !changedOne("use recovery code", write.Updates(&model.UserDBModel{RecoveryCodes: remaining})) {
		return false, false
	}
	return true, renewed
}

func (u *userService) ResetUserCredentials(m model.UserDBModel) (removed int64, err error) {
	// one transaction: the credentials, the passkeys (a way in a thief may have planted) and the
	// end of the sessions opened with the old ones
	err = u.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&m).Select("password", "totp_secret", "totp_enabled", "totp_last_step", "recovery_codes").Updates(&m).Error; err != nil {
			return err
		}
		res := tx.Where("user_id = ?", m.Id).Delete(&model.PasskeyDBModel{})
		if res.Error != nil {
			return res.Error
		}
		removed = res.RowsAffected
		return tx.Model(&m).Update("session_version", gorm.Expr("session_version + 1")).Error
	})
	return removed, err
}

func (u *userService) UpdateUserPassword(m model.UserDBModel) error {
	return u.db.Model(&m).Updates(map[string]interface{}{
		"password":        m.Password,
		"session_version": gorm.Expr("session_version + 1"),
	}).Error
}

// The lives of a refresh token: a kept session's, and the one of a session that ends with the
// browser, 12 hours past its last use since each refresh hands back a new one.
const (
	KeptLife    = 7 * 24 * time.Hour
	BrowserLife = 12 * time.Hour

	// browserSession is the subject of the tokens of a session that is not kept: Common's
	// claims have no field of their own for it, and a token without it is a kept one.
	browserSession = "browser"
)

// AccessToken is Common's GetAccessToken, with the kind of the session in it, so a pair handed
// back inside the session is of the same kind.
func (u *userService) AccessToken(m model.UserDBModel, kept bool) (string, error) {
	return u.sign(m, jwt.AccessIssuer, 3*time.Hour, "", kept)
}

// RefreshToken is Common's GetRefreshToken, with the session of the row in the token's ID (jti):
// Common's claims have no field of their own for it, and every service reads them.
func (u *userService) RefreshToken(m model.UserDBModel, kept bool) (string, error) {
	life := KeptLife
	if !kept {
		life = BrowserLife
	}
	return u.sign(m, "refresh", life, strconv.FormatInt(m.SessionVersion, 10), kept)
}

func (u *userService) sign(m model.UserDBModel, issuer string, life time.Duration, id string, kept bool) (string, error) {
	now := time.Now()
	claims := jwt.Claims{Username: m.Username, ID: m.Id, RegisteredClaims: gojwt.RegisteredClaims{
		ExpiresAt: gojwt.NewNumericDate(now.Add(life)),
		IssuedAt:  gojwt.NewNumericDate(now),
		NotBefore: gojwt.NewNumericDate(now),
		Issuer:    issuer,
		ID:        id,
	}}
	if !kept {
		claims.Subject = browserSession
	}
	return gojwt.NewWithClaims(gojwt.SigningMethodES256, claims).SignedString(u.privateKey)
}

// Kept is whether a token is of a kept session. A token made before the choice is.
func Kept(claims *jwt.Claims) bool {
	return claims.Subject != browserSession
}

// SessionOf is the session a refresh token belongs to. A token made before sessions were
// numbered says nothing, and is of the first: a box that updates keeps its sessions.
func SessionOf(claims *jwt.Claims) int64 {
	session, _ := strconv.ParseInt(claims.RegisteredClaims.ID, 10, 64)
	return session
}

func (u *userService) GetUserAllInfoById(id string) (m model.UserDBModel) {
	u.db.Where("id= ?", id).First(&m)
	return
}

func (u *userService) GetUserAllInfoByName(userName string) (m model.UserDBModel) {
	u.db.Where("username= ?", userName).First(&m)
	return
}

func (u *userService) GetUserInfoById(id string) (m model.UserDBModel) {
	u.db.Select("username", "id", "role", "nickname", "description", "avatar", "email", "totp_enabled", "rights", "folders").Where("id= ?", id).First(&m)
	return
}

// FindUserRole reads an account's id and role, with the error of the read:
// gorm.ErrRecordNotFound when there is no such account.
func (u *userService) FindUserRole(id string) (m model.UserDBModel, err error) {
	err = u.db.Select("id", "role", "rights", "folders").Where("id= ?", id).First(&m).Error
	return
}

func (u *userService) GetUserInfoByUserName(userName string) (m model.UserDBModel) {
	u.db.Select("username", "id", "role", "nickname", "description", "avatar", "email", "totp_enabled").Where("username= ?", userName).First(&m)
	return
}

// 上传文件
func (c *userService) UpLoadFile(file multipart.File, url string) error {
	out, _ := os.OpenFile(url, os.O_WRONLY|os.O_TRUNC|os.O_CREATE, 0o644)
	defer out.Close()
	io.Copy(out, file)
	return nil
}

func (u *userService) GetKeyPair() (*ecdsa.PrivateKey, *ecdsa.PublicKey) {
	return u.privateKey, u.publicKey
}

// PreAuthTTL bounds the window between the password and the second factor.
const PreAuthTTL = 5 * time.Minute

func (u *userService) IssuePreAuthToken(m model.UserDBModel) (string, error) {
	return jwt.GenerateToken(m.Username, u.preAuthPriv, m.Id, "2fa", PreAuthTTL)
}

func (u *userService) ParsePreAuthToken(token string) (*jwt.Claims, error) {
	claims, err := jwt.ParseToken(token, func() (*ecdsa.PublicKey, error) { return u.preAuthPub, nil })
	if err != nil {
		return nil, err
	}
	if !claims.VerifyIssuer("2fa", true) || !claims.VerifyExpiresAt(time.Now(), true) {
		return nil, errors.New("invalid pre-auth token")
	}
	return claims, nil
}

// NewUserService signs with the key kept at keyPath (user_key.go), and with
// a key made here and now for the pre-auth window.
func NewUserService(db *gorm.DB, keyPath string) UserService {
	privateKey, publicKey, err := loadOrCreateKeyPair(keyPath)
	if err != nil {
		logger.Error("failed to load or make the key pair for JWT", zap.Error(err), zap.String("path", keyPath))
		return nil
	}
	preAuthPriv, preAuthPub, err := jwt.GenerateKeyPair()
	if err != nil {
		logger.Error("failed to generate key pair for pre-auth tokens", zap.Error(err))
		return nil
	}
	if err := db.AutoMigrate(&model.UserIdCounter{}, &model.PasskeyDBModel{}); err != nil {
		logger.Error("could not create the account number or passkeys table", zap.Error(err))
	}

	return &userService{
		privateKey:  privateKey,
		publicKey:   publicKey,
		preAuthPriv: preAuthPriv,
		preAuthPub:  preAuthPub,
		db:          db,
	}
}
