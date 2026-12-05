package service

import (
	"errors"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/ReCasaOS/CasaOS-UserService/service/model"
	"go.uber.org/zap"
)

// ErrPasskeyExists is a credential id that is already registered.
var ErrPasskeyExists = errors.New("passkey: this credential is already registered")

func (u *userService) ListPasskeys(userID int) (list []model.PasskeyDBModel) {
	u.db.Where("user_id = ?", userID).Order("id").Find(&list)
	return
}

func (u *userService) PasskeyCount(userID int) (n int64) {
	u.db.Model(&model.PasskeyDBModel{}).Where("user_id = ?", userID).Count(&n)
	return
}

func (u *userService) AddPasskey(p model.PasskeyDBModel) error {
	p.Id = 0
	err := u.db.Create(&p).Error
	if err == nil {
		return nil
	}
	// the unique index is what refuses a twin; tell it from a database that failed
	var n int64
	if u.db.Model(&model.PasskeyDBModel{}).Where("credential_id = ?", p.CredentialId).Count(&n).Error == nil && n > 0 {
		return ErrPasskeyExists
	}
	return err
}

// PasskeyByCredential finds a credential for the domain it was made for: the same id under
// another rpID is not this passkey.
func (u *userService) PasskeyByCredential(rpID string, credentialID []byte) (p model.PasskeyDBModel, ok bool) {
	// Find, not First: an unknown credential on the public route is no "record not found" log line
	res := u.db.Where("credential_id = ? AND rp_id = ?", credentialID, rpID).Limit(1).Find(&p)
	return p, res.Error == nil && res.RowsAffected == 1
}

func (u *userService) RenamePasskey(userID, id int, name string) bool {
	return changedOne("rename passkey", u.db.Model(&model.PasskeyDBModel{}).Where("id = ? AND user_id = ?", id, userID).Update("name", name))
}

func (u *userService) DeletePasskey(userID, id int) bool {
	return changedOne("delete passkey", u.db.Where("id = ? AND user_id = ?", id, userID).Delete(&model.PasskeyDBModel{}))
}

// TouchPasskey records a use if the stored count is still storedCount: two sign-ins that read the
// same count cannot both win, and the count cannot go back.
func (u *userService) TouchPasskey(id int, storedCount, signCount uint32, usedAt time.Time) bool {
	res := u.db.Model(&model.PasskeyDBModel{}).Where("id = ? AND sign_count = ?", id, storedCount).Updates(map[string]interface{}{"sign_count": signCount, "last_used_at": usedAt})
	if res.Error != nil {
		logger.Error("touch passkey failed", zap.Error(res.Error))
	}
	return res.Error == nil && res.RowsAffected == 1
}
