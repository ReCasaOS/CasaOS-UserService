package service

import (
	"encoding/json"
	"errors"

	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/ReCasaOS/CasaOS-UserService/service/model"
	"go.uber.org/zap"
)

var (
	// ErrAlreadyPasswordless is an account that has no password already.
	ErrAlreadyPasswordless = errors.New("passwordless: the account has no password already")
	// ErrNoPasskey is an account that has no passkey to sign in with once the password is gone.
	ErrNoPasskey = errors.New("passwordless: the account has no passkey")
	// ErrPasskeyNotFound is a passkey that is not this account's (or not there).
	ErrPasskeyNotFound = errors.New("passkey: not found")
	// ErrLastPasskey is the last passkey of an account without a password: its only way in.
	ErrLastPasskey = errors.New("passkey: the last way in of a passwordless account")
)

// jsonList is what the json serializer of the column stores for a list, for a raw statement
// (an empty column is SQL NULL, as -ru leaves it: write NULL, not jsonList(nil)).
func jsonList(hashes []string) string {
	b, _ := json.Marshal(hashes)
	return string(b)
}

// GoPasswordless erases the password and the 2FA, and stores the recovery codes, in one
// conditional statement: no passkey can go between the check and the write.
func (u *userService) GoPasswordless(id int, hashes []string) error {
	res := u.db.Exec("UPDATE o_users SET password = '', totp_secret = '', totp_enabled = ?, totp_last_step = 0, recovery_codes = ?, session_version = session_version + 1 "+
		"WHERE id = ? AND password <> '' AND EXISTS (SELECT 1 FROM o_passkeys WHERE user_id = ?)", false, jsonList(hashes), id, id)
	if res.Error != nil {
		logger.Error("go passwordless failed", zap.Error(res.Error))
		return res.Error
	}
	if res.RowsAffected == 1 {
		return nil
	}
	var user model.UserDBModel
	if err := u.db.Select("password").Where("id = ?", id).Limit(1).Find(&user).Error; err != nil {
		return err
	}
	if user.Password == "" {
		return ErrAlreadyPasswordless
	}
	return ErrNoPasskey
}

// LeavePasswordless gives a passwordless account a password; the codes it had go with it, as
// after -ru.
func (u *userService) LeavePasswordless(id int, hash string) bool {
	return changedOne("leave passwordless", u.db.Exec("UPDATE o_users SET password = ?, recovery_codes = NULL, session_version = session_version + 1 WHERE id = ? AND password = ''", hash, id))
}

// ReplaceRecoveryCodes stores new codes for an account that has no password, or whose 2FA is on.
// Without a password the codes are its password: the sessions opened before end, as with a new
// password. With one, they are a second factor, and the sessions stay.
func (u *userService) ReplaceRecoveryCodes(id int, hashes []string) bool {
	return changedOne("replace recovery codes", u.db.Exec("UPDATE o_users SET recovery_codes = ?, session_version = session_version + (CASE WHEN password = '' THEN 1 ELSE 0 END) "+
		"WHERE id = ? AND (password = '' OR totp_enabled = ?)", jsonList(hashes), id, true))
}

// DeletePasskey removes a passkey, unless it is the last way in of an account without a
// password: one conditional statement, so GoPasswordless cannot slip between check and delete.
func (u *userService) DeletePasskey(userID, id int) error {
	res := u.db.Exec("DELETE FROM o_passkeys WHERE id = ? AND user_id = ? AND (EXISTS (SELECT 1 FROM o_users WHERE id = ? AND password <> '') OR (SELECT COUNT(*) FROM o_passkeys WHERE user_id = ?) > 1)", id, userID, userID, userID)
	if res.Error != nil {
		logger.Error("delete passkey failed", zap.Error(res.Error))
		return res.Error
	}
	if res.RowsAffected == 1 {
		return nil
	}
	var n int64
	if err := u.db.Model(&model.PasskeyDBModel{}).Where("id = ? AND user_id = ?", id, userID).Count(&n).Error; err != nil {
		return err
	}
	if n == 0 {
		return ErrPasskeyNotFound
	}
	return ErrLastPasskey
}
