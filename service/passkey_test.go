package service

import (
	"errors"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/ReCasaOS/CasaOS-UserService/service/model"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func passkeyService(t *testing.T) UserService {
	t.Helper()
	logger.LogInitConsoleOnly()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1) // one connection, or every connection gets its own :memory: database
	if err := db.AutoMigrate(&model.UserDBModel{}, &model.PasskeyDBModel{}); err != nil {
		t.Fatal(err)
	}
	return NewUserService(db, filepath.Join(t.TempDir(), "user-service.key"))
}

func addKey(t *testing.T, u UserService, userID int, cred string) model.PasskeyDBModel {
	t.Helper()
	p := model.PasskeyDBModel{UserId: userID, CredentialId: []byte(cred), PublicKey: []byte("pk"), RpId: "box.local", Name: "key " + cred, Transports: []string{"usb"}}
	if err := u.AddPasskey(p); err != nil {
		t.Fatal(err)
	}
	got, ok := u.PasskeyByCredential("box.local", []byte(cred))
	if !ok {
		t.Fatal("added passkey not found")
	}
	return got
}

func TestPasskeysBelongToTheirAccount(t *testing.T) {
	u := passkeyService(t)
	a := u.CreateUser(model.UserDBModel{Username: "a", Password: "pw"}) // without a password its last passkey would stay
	b := u.CreateUser(model.UserDBModel{Username: "b"})
	pa := addKey(t, u, a.Id, "ca")
	addKey(t, u, b.Id, "cb")

	if list := u.ListPasskeys(a.Id); len(list) != 1 || list[0].Id != pa.Id || len(list[0].Transports) != 1 {
		t.Fatalf("a sees %+v", list)
	}
	if u.PasskeyCount(a.Id) != 1 {
		t.Fatal("count of a")
	}
	if u.RenamePasskey(b.Id, pa.Id, "stolen") || u.DeletePasskey(b.Id, pa.Id) == nil {
		t.Fatal("b changed a's passkey")
	}
	if got := u.ListPasskeys(a.Id); len(got) != 1 || got[0].Name != pa.Name {
		t.Fatalf("a's passkey changed: %+v", got)
	}
	if !u.RenamePasskey(a.Id, pa.Id, "mine") || u.ListPasskeys(a.Id)[0].Name != "mine" {
		t.Fatal("owner could not rename")
	}
	if u.DeletePasskey(a.Id, pa.Id) != nil || u.PasskeyCount(a.Id) != 0 {
		t.Fatal("owner could not delete")
	}
}

func TestAddPasskeyRefusesACredentialTwice(t *testing.T) {
	u := passkeyService(t)
	a := u.CreateUser(model.UserDBModel{Username: "a"})
	addKey(t, u, a.Id, "c1")
	err := u.AddPasskey(model.PasskeyDBModel{UserId: a.Id, CredentialId: []byte("c1"), RpId: "box.local"})
	if !errors.Is(err, ErrPasskeyExists) {
		t.Fatalf("err = %v", err)
	}
}

func TestDeletingAnAccountDeletesItsPasskeys(t *testing.T) {
	u := passkeyService(t)
	a := u.CreateUser(model.UserDBModel{Username: "a"})
	b := u.CreateUser(model.UserDBModel{Username: "b"})
	addKey(t, u, a.Id, "ca")
	addKey(t, u, b.Id, "cb")
	if err := u.DeleteUserById(strconv.Itoa(a.Id)); err != nil {
		t.Fatal(err)
	}
	if u.PasskeyCount(a.Id) != 0 || u.PasskeyCount(b.Id) != 1 {
		t.Fatal("passkeys of the deleted account must go, and only those")
	}
}

// The shell reset (-ru) is the way back in for an owner who lost every way in, or whose account
// was taken: a passkey the thief added must not outlive it.
func TestResetUserCredentialsRemovesThePasskeys(t *testing.T) {
	u := passkeyService(t)
	a := u.CreateUser(model.UserDBModel{Username: "a", Password: "old"})
	b := u.CreateUser(model.UserDBModel{Username: "b"})
	addKey(t, u, a.Id, "ca1")
	addKey(t, u, a.Id, "ca2")
	addKey(t, u, b.Id, "cb")
	a.Password = "new"
	removed, err := u.ResetUserCredentials(a)
	if err != nil || removed != 2 {
		t.Fatalf("removed %d, err %v", removed, err)
	}
	if u.PasskeyCount(a.Id) != 0 || u.PasskeyCount(b.Id) != 1 {
		t.Fatal("the passkeys of the reset account must go, and only those")
	}
	if got := u.GetUserAllInfoByName("a"); got.Password != "new" {
		t.Fatalf("the password: %q", got.Password)
	}
}

func TestPasskeyByCredentialMatchesTheDomain(t *testing.T) {
	u := passkeyService(t)
	a := u.CreateUser(model.UserDBModel{Username: "a"})
	addKey(t, u, a.Id, "c1")
	if _, ok := u.PasskeyByCredential("other.local", []byte("c1")); ok {
		t.Fatal("another rpID must not match")
	}
}

func TestTouchPasskey(t *testing.T) {
	u := passkeyService(t)
	a := u.CreateUser(model.UserDBModel{Username: "a"})
	p := addKey(t, u, a.Id, "c1")
	at := time.Unix(1700000000, 0)
	if !u.TouchPasskey(p.Id, 0, 7, at) || u.TouchPasskey(p.Id+99, 0, 7, at) {
		t.Fatal("touch result")
	}
	if u.TouchPasskey(p.Id, 0, 9, at) { // the count moved since it was read
		t.Fatal("a stale count was accepted")
	}
	got, _ := u.PasskeyByCredential("box.local", []byte("c1"))
	if got.SignCount != 7 || got.LastUsedAt == nil || !got.LastUsedAt.Equal(at) {
		t.Fatalf("not touched: %+v", got)
	}
}
