package store

import (
	"context"
	"path/filepath"
	"testing"
)

// The conversation belongs to the user (from any station); the list shows
// who is waiting for an answer.
func TestChatPerUser(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	st.WithTx(ctx, func(x *Tx) error {
		uid, _ := x.CreateUser("1", "h", UserFields{DisplayName: "דנה", Active: true})
		x.AddChatU("PC-01", uid, false, "דנה", "המדפסת לא עובדת")
		x.AddChatU("PC-01", uid, true, "רפאל", "בודק")
		x.AddChatU("PC-02", uid, false, "דנה", "עכשיו מעמדה אחרת")
		x.AddChatU("PC-02", uid, false, "דנה", "עדיין")
		x.AddChat("PC-03", true, "רפאל", "הודעה לעמדה בלי משתמש")
		h, err := x.ListUserChat(uid, 50)
		if err != nil || len(h) != 4 || h[0].Text != "המדפסת לא עובדת" || h[3].StationID != "PC-02" {
			t.Fatalf("history: %+v %v", h, err)
		}
		th, err := x.ChatThreads(10)
		if err != nil || len(th) != 1 {
			t.Fatalf("threads: %+v %v", th, err)
		}
		if th[0].DisplayName != "דנה" || th[0].Count != 4 || th[0].Waiting != 2 || th[0].StationID != "PC-02" || th[0].LastText != "עדיין" {
			t.Fatalf("thread: %+v", th[0])
		}
		return nil
	})
}
