package auth

import (
	"path/filepath"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestSignupLoginAndReject(t *testing.T) {
	store := openTest(t)
	user, token, err := store.CreateUser("Asha", "Asha@Example.com", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	if user.Email != "asha@example.com" || token == "" {
		t.Fatalf("user = %+v token empty = %v", user, token == "")
	}
	got, err := store.Lookup(token)
	if err != nil || got.Name != "Asha" {
		t.Fatalf("lookup = %+v err %v", got, err)
	}
	if _, _, err := store.CreateUser("Asha", "asha@example.com", "correct-horse-battery"); err != ErrExists {
		t.Fatalf("duplicate err = %v", err)
	}
	if _, _, err := store.Login("asha@example.com", "wrong-password-here"); err != ErrBadLogin {
		t.Fatalf("bad password err = %v", err)
	}
	if _, _, err := store.Login("missing@example.com", "wrong-password-here"); err != ErrBadLogin {
		t.Fatalf("missing email err = %v", err)
	}
	signed, token2, err := store.Login("asha@example.com", "correct-horse-battery")
	if err != nil || signed.ID != user.ID || token2 == "" {
		t.Fatal(err)
	}
	if err := store.Logout(token2); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Lookup(token2); err != ErrBadLogin {
		t.Fatalf("logged out lookup err = %v", err)
	}
}

func TestShortPasswordRejected(t *testing.T) {
	store := openTest(t)
	if _, _, err := store.CreateUser("Asha", "asha@example.com", "short"); err != ErrInvalid {
		t.Fatalf("err = %v", err)
	}
}

func openTest(t *testing.T) *Store {
	t.Helper()
	store, err := Open(filepath.Join(t.TempDir(), "auth.db"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}
