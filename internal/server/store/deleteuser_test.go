package store

import (
	"context"
	"path/filepath"
	"testing"
)

// A deleted user leaves the lists and the login, the ID number is free again,
// and the history still knows the name.
func TestDeleteUser(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.WithTx(context.Background(), func(x *Tx) error {
		uid, err := x.CreateUser("123456782", "h", UserFields{DisplayName: "דנה", Active: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := x.DeleteUser(uid); err != nil {
			t.Fatal(err)
		}
		if us, _ := x.ListUsers(); len(us) != 0 {
			t.Fatalf("still listed: %+v", us)
		}
		if _, err := x.UserByNationalID("123456782"); err != ErrNotFound {
			t.Fatalf("can still log in: %v", err)
		}
		if u, err := x.UserByID(uid); err != nil || u.DisplayName != "דנה" || u.Active {
			t.Fatalf("history: %+v %v", u, err)
		}
		if _, err := x.CreateUser("123456782", "h", UserFields{DisplayName: "דנה החדשה", Active: true}); err != nil {
			t.Fatalf("the ID number must be free again: %v", err)
		}
		if err := x.DeleteUser(uid); err != ErrNotFound {
			t.Fatalf("deleting twice: %v", err)
		}
		return nil
	})
}
