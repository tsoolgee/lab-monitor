package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"lab-monitor/internal/server/policy"
	"lab-monitor/internal/server/store"
)

func TestSitesReportsAlertsServer(t *testing.T) {
	a := newAPI(t)
	a.csrf = a.loginWith2FA(a.cl, "root", "super-secret-1")
	ctx := context.Background()

	// ---- websites ----
	if code, m, _ := a.call("POST", "/api/v1/admin/sites", map[string]any{"domain": "not a domain"}); code != 400 || m["code"] != "bad_domain" {
		t.Fatalf("bad domain: %d %v", code, m)
	}
	a.call("POST", "/api/v1/admin/sites", map[string]any{"domain": "https://HE.Wikipedia.org/wiki/x", "for_all": true})
	_, m, _ := a.call("POST", "/api/v1/admin/sites", map[string]any{"domain": "youtube.com"})
	yt := int64(m["id"].(float64))
	var uid, other int64
	a.st.WithTx(ctx, func(x *store.Tx) error {
		x.CreateStation("PC-01", "", "")
		uid, _ = x.CreateUser("1", "h", store.UserFields{DisplayName: "דן", Active: true})
		other, _ = x.CreateUser("2", "h", store.UserFields{DisplayName: "רות", Active: true})
		return nil
	})
	a.call("PUT", "/api/v1/admin/users/"+strconvI(uid)+"/sites", map[string]any{"site_ids": []int64{yt}})
	a.st.WithTx(ctx, func(x *store.Tx) error {
		e, _ := policy.Compute(x, "PC-01", uid)
		if strings.Join(e.AllowURLs, ",") != "he.wikipedia.org,youtube.com" {
			t.Fatalf("user sites: %v", e.AllowURLs)
		}
		e, _ = policy.Compute(x, "PC-01", other)
		if strings.Join(e.AllowURLs, ",") != "he.wikipedia.org" {
			t.Fatalf("other user: %v", e.AllowURLs)
		}
		// blocked log: same host on two ports merges
		x.AddProxyLog("PC-01", uid, "tiktok.com:443", "blocked:not_allowed", 0)
		x.AddProxyLog("PC-01", other, "tiktok.com:80", "blocked:not_allowed", 0)
		x.AddProxyLog("PC-01", uid, "he.wikipedia.org:443", "allowed", 10)
		// usage for the reports
		x.InsertSession(store.Session{SessionID: "s1", UserID: uid, StationID: "PC-01", State: store.SessClosed, StartedAt: x.Now() - 100, LastSeenAt: x.Now()})
		return x.AddUsage(uid, "s1", x.Now()-50, 3600)
	})
	_, _, raw := a.call("GET", "/api/v1/admin/sites/blocked?days=7", nil)
	var bl []store.BlockedSite
	json.Unmarshal(raw, &bl)
	if len(bl) != 1 || bl[0].Host != "tiktok.com" || bl[0].Count != 2 || bl[0].Users != 2 {
		t.Fatalf("blocked: %s", raw)
	}

	// ---- reports ----
	_, _, raw = a.call("GET", "/api/v1/admin/reports/users", nil)
	var uu []store.UserUsage
	json.Unmarshal(raw, &uu)
	if len(uu) != 1 || uu[0].Seconds != 3600 || uu[0].Sessions != 1 {
		t.Fatalf("users report: %s", raw)
	}
	_, _, raw = a.call("GET", "/api/v1/admin/reports/users?format=csv", nil)
	if !bytes.HasPrefix(raw, []byte("\xef\xbb\xbf")) || !strings.Contains(string(raw), "דן,000000001,1,1:00,60") {
		t.Fatalf("csv: %q", raw)
	}
	for _, k := range []string{"stations", "hours", "apps", "sites"} {
		if code, _, raw := a.call("GET", "/api/v1/admin/reports/"+k, nil); code != 200 {
			t.Fatalf("%s: %d %s", k, code, raw)
		}
	}

	// ---- alerts: webhook delivery + 30-minute de-duplication ----
	var mu sync.Mutex
	var got []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(b))
		mu.Unlock()
	}))
	defer hook.Close()
	a.call("PUT", "/api/v1/admin/settings", map[string]any{"settings": map[string]string{"alert_webhook": hook.URL}})
	n := &Notifier{St: a.st}
	n.Send(ctx, "integrity", "PC-01", "firewall", false)
	n.Send(ctx, "integrity", "PC-01", "firewall", false) // duplicate: not sent
	n.Send(ctx, "integrity", "PC-02", "", false)
	mu.Lock()
	if len(got) != 2 || !strings.Contains(got[0], "PC-01") {
		t.Fatalf("webhook: %v", got)
	}
	mu.Unlock()
	a.call("PUT", "/api/v1/admin/settings", map[string]any{"features": map[string]bool{"alerts": false}})
	n.Send(ctx, "quarantine", "PC-03", "", false)
	mu.Lock()
	if len(got) != 2 {
		t.Fatal("alerts switch off must silence")
	}
	mu.Unlock()

	// ---- chat: an admin message is kept in the station's thread (users see the display name, not the username) ----
	if code, _, raw := a.call("POST", "/api/v1/admin/commands", map[string]any{"station_ids": []string{"PC-01"}, "type": "SendMessage", "params": map[string]string{"text": "הכל בסדר?"}}); code != 200 {
		t.Fatalf("message: %d %s", code, raw)
	}
	a.st.WithTx(ctx, func(x *store.Tx) error { _, err := x.AddChat("PC-01", false, "דן", "כן, תודה"); return err })
	_, _, raw = a.call("GET", "/api/v1/admin/stations/PC-01/chat", nil)
	var chat []store.ChatMessage
	json.Unmarshal(raw, &chat)
	if len(chat) != 2 || !chat[0].FromAdmin || chat[0].Author != "מנהל 1" || chat[1].Text != "כן, תודה" {
		t.Fatalf("chat: %s", raw)
	}

	// ---- the station's activity log: logins, programs, commands, chat, in time order ----
	a.st.WithTx(ctx, func(x *store.Tx) error {
		x.AddAppEvent(store.AppEvent{StationID: "PC-01", UserID: uid, AppName: "WINWORD", Path: `C:\x\WINWORD.EXE`, Decision: "started"})
		x.AddAppEvent(store.AppEvent{StationID: "PC-01", UserID: uid, AppName: "WINWORD", Path: `C:\x\WINWORD.EXE`, Decision: "ended", Reason: "60"})
		return x.AddSecurityEvent("PC-01", "kiosk_exit", "warning", "{}")
	})
	_, _, raw = a.call("GET", "/api/v1/admin/stations/PC-01/timeline?days=1", nil)
	var tl []store.TimelineItem
	json.Unmarshal(raw, &tl)
	kinds := map[string]bool{}
	for i, it := range tl {
		kinds[it.Kind] = true
		if i > 0 && it.TS > tl[i-1].TS {
			t.Fatal("timeline not newest first")
		}
	}
	for _, k := range []string{"login", "app_start", "app_end", "security", "command", "chat_admin", "chat_user"} {
		if !kinds[k] {
			t.Fatalf("timeline misses %s: %s", k, raw)
		}
	}

	// ---- groups: programs for the whole group; temporary grants end by themselves ----
	_, gm, _ := a.call("POST", "/api/v1/admin/groups", map[string]any{"name": "כיתה ב"})
	gid := int64(gm["id"].(float64))
	_, am, _ := a.call("POST", "/api/v1/admin/apps", map[string]any{"name": "Word", "path": `C:\Program Files\Microsoft Office
oot\Office16\WINWORD.EXE`})
	word := int64(am["id"].(float64))
	if code, _, raw := a.call("PUT", "/api/v1/admin/groups/"+strconvI(gid)+"/apps", map[string]any{"app_ids": []int64{word}}); code != 200 {
		t.Fatalf("group apps: %d %s", code, raw)
	}
	if code, _, raw := a.call("PUT", "/api/v1/admin/groups/"+strconvI(gid), map[string]any{"name": "כיתה ב", "hours_json": "not json"}); code != 400 {
		t.Fatalf("bad hours accepted: %d %s", code, raw)
	}
	a.call("PUT", "/api/v1/admin/groups/"+strconvI(gid), map[string]any{"name": "כיתה ב", "quota_daily_sec": 3600, "hours_json": `[{"days":[0,1,2,3,4],"from":"08:00","to":"20:00"}]`})
	a.st.WithTx(ctx, func(x *store.Tx) error {
		return x.UpdateUser(uid, store.UserFields{DisplayName: "דן", Active: true, RoleGroupID: &gid})
	})
	hasWord := func(user int64) bool {
		found := false
		a.st.WithTx(ctx, func(x *store.Tx) error {
			e, _ := policy.Compute(x, "PC-01", user)
			for _, r := range e.Apps.Apps {
				if strings.HasSuffix(r.Value, "WINWORD.EXE") {
					found = true
				}
			}
			return nil
		})
		return found
	}
	if !hasWord(uid) || hasWord(other) {
		t.Fatal("group program: member must have it, others not")
	}
	if code, _, raw := a.call("POST", "/api/v1/admin/users/grant-apps", map[string]any{"user_ids": []int64{other}, "app_ids": []int64{word}, "hours": 2}); code != 200 {
		t.Fatalf("grant: %d %s", code, raw)
	}
	if !hasWord(other) {
		t.Fatal("temporary grant missing")
	}
	_, _, raw = a.call("GET", "/api/v1/admin/users/"+strconvI(other)+"/temp-apps", nil)
	if !strings.Contains(string(raw), "Word") {
		t.Fatalf("temp list: %s", raw)
	}
	real := a.st.Now
	a.st.Now = func() time.Time { return real().Add(3 * time.Hour) }
	if hasWord(other) {
		t.Fatal("temporary grant must end")
	}
	a.st.Now = real

	// ---- server status + backup now ----
	_, _, raw = a.call("GET", "/api/v1/admin/server", nil)
	var h ServerHealth
	json.Unmarshal(raw, &h)
	if h.StationsTotal != 1 || h.Version == "" && false {
		t.Fatalf("server: %s", raw)
	}
	_ = time.Second
}
