package model

import "time"

// PasskeyDBModel is one WebAuthn credential of an account. Only what the settings list shows is
// serialised: the key material never leaves the service.
type PasskeyDBModel struct {
	Id             int        `gorm:"column:id;primary_key" json:"id"`
	UserId         int        `gorm:"index" json:"-"`
	CredentialId   []byte     `gorm:"uniqueIndex" json:"-"`
	PublicKey      []byte     `json:"-"`
	SignCount      uint32     `json:"-"`
	AAGUID         []byte     `json:"-"`
	Transports     []string   `gorm:"serializer:json" json:"-"`
	BackupEligible bool       `json:"-"`
	BackupState    bool       `json:"-"`
	RpId           string     `json:"rp_id"`
	Name           string     `json:"name"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at"`
}

func (p *PasskeyDBModel) TableName() string {
	return "o_passkeys"
}
