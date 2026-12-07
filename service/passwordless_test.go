package service

import (
	"errors"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"testing"

	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/ReCasaOS/CasaOS-UserService/service/model"
	"github.com/glebarez/sqlite"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// fileService is a service on a database file, with several connections: the parallel test
// needs real concurrency, which :memory: with one connection hides.
func fileService(t *testing.T) UserService {
	t.Helper()
	logger.LogInitConsoleOnly()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "u.db")+"?_pragma=busy_timeout(5000)"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.UserDBModel{}, &model.PasskeyDBModel{}); err != nil {
		t.Fatal(err)
	}
	return NewUserService(db, filepath.Join(t.TempDir(), "user-service.key"))
}

func itoa(i int) string { return strconv.Itoa(i) }

func eight() []string {
	h := make([]string, 8)
	for i := range h {
		h[i] = "hash" + string(rune('a'+i))
	}
	return h
}

func TestGoPasswordlessErasesThePassword(t *testing.T) {
	u := fileService(t)
	a := u.CreateUser(model.UserDBModel{Username: "a", Password: "pw", TotpSecret: "S", TotpEnabled: true, TotpLastStep: 5, RecoveryCodes: []string{"old"}})
	addKey(t, u, a.Id, "c1")
	codes := eight()
	if err := u.GoPasswordless(a.Id, codes); err != nil {
		t.Fatal(err)
	}
	got := u.GetUserAllInfoById(itoa(a.Id))
	if got.Password != "" || got.TotpEnabled || got.TotpSecret != "" || got.TotpLastStep != 0 || !reflect.DeepEqual(got.RecoveryCodes, codes) || got.SessionVersion != a.SessionVersion+1 {
		t.Fatalf("after: %+v", got)
	}
}

func TestGoPasswordlessNeedsAPasskey(t *testing.T) {
	u := fileService(t)
	a := u.CreateUser(model.UserDBModel{Username: "a", Password: "pw"})
	if err := u.GoPasswordless(a.Id, eight()); !errors.Is(err, ErrNoPasskey) {
		t.Fatalf("err = %v", err)
	}
	if got := u.GetUserAllInfoById(itoa(a.Id)); got.Password != "pw" || got.SessionVersion != a.SessionVersion {
		t.Fatalf("changed: %+v", got)
	}
}

func TestGoPasswordlessOnlyOnce(t *testing.T) {
	u := fileService(t)
	a := u.CreateUser(model.UserDBModel{Username: "a", Password: "pw"})
	addKey(t, u, a.Id, "c1")
	if err := u.GoPasswordless(a.Id, eight()); err != nil {
		t.Fatal(err)
	}
	if err := u.GoPasswordless(a.Id, eight()); !errors.Is(err, ErrAlreadyPasswordless) {
		t.Fatalf("err = %v", err)
	}
}

func TestLeavePasswordless(t *testing.T) {
	u := fileService(t)
	a := u.CreateUser(model.UserDBModel{Username: "a", Password: "pw"})
	addKey(t, u, a.Id, "c1")
	if u.LeavePasswordless(a.Id, "new") { // it has a password
		t.Fatal("left an account that has a password")
	}
	if got := u.GetUserAllInfoById(itoa(a.Id)); got.Password != "pw" || got.SessionVersion != a.SessionVersion {
		t.Fatalf("changed: %+v", got)
	}
	if err := u.GoPasswordless(a.Id, eight()); err != nil {
		t.Fatal(err)
	}
	before := u.GetUserAllInfoById(itoa(a.Id))
	if !u.LeavePasswordless(a.Id, "new") {
		t.Fatal("not left")
	}
	got := u.GetUserAllInfoById(itoa(a.Id))
	var isNull bool
	if err := u.(*userService).db.Raw("SELECT recovery_codes IS NULL FROM o_users WHERE id = ?", a.Id).Scan(&isNull).Error; err != nil || !isNull {
		t.Fatalf("recovery_codes is not SQL NULL (err %v)", err)
	}
	if got.Password != "new" || len(got.RecoveryCodes) != 0 || got.SessionVersion != before.SessionVersion+1 {
		t.Fatalf("after: %+v", got)
	}
}

func TestReplaceRecoveryCodes(t *testing.T) {
	u := fileService(t)
	a := u.CreateUser(model.UserDBModel{Username: "a", Password: "pw"})
	if u.ReplaceRecoveryCodes(a.Id, eight()) { // a password and no 2FA: no codes to replace
		t.Fatal("replaced the codes of an account with a password and no 2FA")
	}
	f := u.CreateUser(model.UserDBModel{Username: "f", Password: "pw", TotpSecret: "S", TotpEnabled: true})
	hf, _ := bcrypt.GenerateFromPassword([]byte("wxyz5678"), bcrypt.MinCost)
	if !u.ReplaceRecoveryCodes(f.Id, []string{string(hf)}) || !u.UseRecoveryCode(f.Id, "wxyz5678") {
		t.Fatal("an account with 2FA active could not get new codes")
	}
	if got := u.GetUserAllInfoById(itoa(f.Id)); got.SessionVersion != f.SessionVersion { // a second factor: the sessions stay
		t.Fatalf("session_version %d, want %d", got.SessionVersion, f.SessionVersion)
	}
	addKey(t, u, a.Id, "c1")
	if err := u.GoPasswordless(a.Id, eight()); err != nil {
		t.Fatal(err)
	}
	// real hashes: a later UseRecoveryCode must read back what the raw statement wrote
	h, _ := bcrypt.GenerateFromPassword([]byte("abcd1234"), bcrypt.MinCost)
	before := u.GetUserAllInfoById(itoa(a.Id))
	if !u.ReplaceRecoveryCodes(a.Id, []string{string(h), "other"}) {
		t.Fatal("not replaced")
	}
	if got := u.GetUserAllInfoById(itoa(a.Id)); got.SessionVersion != before.SessionVersion+1 { // its password: the sessions end
		t.Fatalf("session_version %d, want %d", got.SessionVersion, before.SessionVersion+1)
	}
	if got := u.GetUserAllInfoById(itoa(a.Id)); !reflect.DeepEqual(got.RecoveryCodes, []string{string(h), "other"}) {
		t.Fatalf("codes: %v", got.RecoveryCodes)
	}
	if !u.UseRecoveryCode(a.Id, "abcd1234") {
		t.Fatal("a code written by ReplaceRecoveryCodes cannot be used")
	}
	if got := u.GetUserAllInfoById(itoa(a.Id)); !reflect.DeepEqual(got.RecoveryCodes, []string{"other"}) {
		t.Fatalf("codes after use: %v", got.RecoveryCodes)
	}
}

func TestTheLastRecoveryCodeOfASignIn(t *testing.T) {
	u := fileService(t)
	hash := func(code string) string {
		h, _ := bcrypt.GenerateFromPassword([]byte(code), bcrypt.MinCost)
		return string(h)
	}
	fresh := []string{hash("cccc3333")}
	a := u.CreateUser(model.UserDBModel{Username: "a", Password: "pw"})
	addKey(t, u, a.Id, "c1")
	if err := u.GoPasswordless(a.Id, []string{hash("aaaa1111"), hash("bbbb2222")}); err != nil {
		t.Fatal(err)
	}
	if used, renewed := u.UseRecoveryCodeToSignIn(a.Id, "zzzz9999", fresh); used || renewed {
		t.Fatal("a wrong code was taken")
	}
	if used, renewed := u.UseRecoveryCodeToSignIn(a.Id, "aaaa1111", fresh); !used || renewed {
		t.Fatalf("not the last code: used %v, renewed %v", used, renewed)
	}
	if used, renewed := u.UseRecoveryCodeToSignIn(a.Id, "bbbb2222", fresh); !used || !renewed {
		t.Fatalf("the last code: used %v, renewed %v", used, renewed)
	}
	if got := u.GetUserAllInfoById(itoa(a.Id)).RecoveryCodes; !reflect.DeepEqual(got, fresh) {
		t.Fatalf("codes after the last: %v", got)
	}
	// anywhere else the last code runs out
	if !u.UseRecoveryCode(a.Id, "cccc3333") || len(u.GetUserAllInfoById(itoa(a.Id)).RecoveryCodes) != 0 {
		t.Fatal("UseRecoveryCode renewed the codes")
	}

	// a password: the codes are a second factor, they run out
	f := u.CreateUser(model.UserDBModel{Username: "f", Password: "pw", TotpSecret: "S", TotpEnabled: true})
	if !u.ReplaceRecoveryCodes(f.Id, []string{hash("dddd4444")}) {
		t.Fatal("no codes for f")
	}
	if used, renewed := u.UseRecoveryCodeToSignIn(f.Id, "dddd4444", fresh); !used || renewed {
		t.Fatalf("the last code of a 2FA account: used %v, renewed %v", used, renewed)
	}
	if got := u.GetUserAllInfoById(itoa(f.Id)).RecoveryCodes; len(got) != 0 {
		t.Fatalf("a 2FA account's codes were renewed: %v", got)
	}
}

func TestTheLastPasskeyOfAPasswordlessAccountStays(t *testing.T) {
	u := fileService(t)
	a := u.CreateUser(model.UserDBModel{Username: "a", Password: "pw"})
	b := u.CreateUser(model.UserDBModel{Username: "b", Password: "pw"})
	k1 := model.PasskeyDBModel{UserId: a.Id, CredentialId: []byte("c1"), PublicKey: []byte("pk"), RpId: "one.local"}
	k2 := model.PasskeyDBModel{UserId: a.Id, CredentialId: []byte("c2"), PublicKey: []byte("pk"), RpId: "two.local"}
	if u.AddPasskey(k1) != nil || u.AddPasskey(k2) != nil {
		t.Fatal("add")
	}
	list := u.ListPasskeys(a.Id)
	if err := u.GoPasswordless(a.Id, eight()); err != nil {
		t.Fatal(err)
	}
	if err := u.DeletePasskey(a.Id, list[0].Id); err != nil {
		t.Fatalf("the first: %v", err)
	}
	if err := u.DeletePasskey(a.Id, list[1].Id); !errors.Is(err, ErrLastPasskey) {
		t.Fatalf("the last: %v", err)
	}
	if u.PasskeyCount(a.Id) != 1 {
		t.Fatal("the last passkey went")
	}
	if err := u.DeletePasskey(b.Id, list[1].Id); !errors.Is(err, ErrPasskeyNotFound) {
		t.Fatalf("another account's: %v", err)
	}
	// with a password, the last one goes
	kb := addKey(t, u, b.Id, "cb")
	if err := u.DeletePasskey(b.Id, kb.Id); err != nil {
		t.Fatalf("with a password: %v", err)
	}
}

// Activation and deletion at once: never an account with no password and no passkey.
func TestActivationAndDeletionNeverLeaveNothing(t *testing.T) {
	u := fileService(t)
	for i := 0; i < 50; i++ {
		a := u.CreateUser(model.UserDBModel{Username: "u" + itoa(i), Password: "pw"})
		k := addKey(t, u, a.Id, "c"+itoa(i))
		var wg sync.WaitGroup
		var errGo, errDel error
		wg.Add(2)
		go func() { defer wg.Done(); errGo = u.GoPasswordless(a.Id, eight()) }()
		go func() { defer wg.Done(); errDel = u.DeletePasskey(a.Id, k.Id) }()
		wg.Wait()
		// exactly one wins; the loser is refused by its own condition (anything else, a busy database included, fails the test)
		if (errGo == nil) == (errDel == nil) || (errGo != nil && !errors.Is(errGo, ErrNoPasskey)) || (errDel != nil && !errors.Is(errDel, ErrLastPasskey)) {
			t.Fatalf("round %d: GoPasswordless %v, DeletePasskey %v", i, errGo, errDel)
		}
		if got := u.GetUserAllInfoById(itoa(a.Id)); got.Password == "" && u.PasskeyCount(a.Id) == 0 {
			t.Fatalf("round %d: no password and no passkey", i)
		}
	}
}
