package httpapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"sync"
	"time"

	"lab-monitor/internal/server/store"
)

// Alerts to the administrator (item 5): every alert the panel shows is also
// sent by e-mail (SMTP) and/or to a webhook (any URL — e.g. a worker that rings
// a Yemot line). The same alert for the same station is sent at most once per
// 30 minutes.

// AlertLabels are the Hebrew names used in messages.
var AlertLabels = map[string]string{
	"integrity": "בדיקת שלמות נכשלה בעמדה", "quarantine": "עמדה הועברה להסגר", "shell_down": "ה-Shell בעמדה נסגר",
	"secure_boot_off": "Secure Boot כבוי בעמדה", "network_loss_reboot": "עמדה אותחלה כי לא היה חיבור לשרת",
	"kiosk_exit": "יציאה מהקיוסק (F8)", "exit_failed": "ניסיון יציאה מהקיוסק עם סיסמה שגויה",
	"policy_rejected": "עמדה דחתה מדיניות", "command_rejected": "עמדה דחתה פקודה", "update_hash_mismatch": "עדכון עם hash שגוי",
	"backup_failed": "הגיבוי נכשל", "disk_low": "המקום בדיסק של השרת עומד להיגמר", "update_failed": "עדכון אוטומטי נכשל",
	"station_reenrolled": "עמדה הותקנה מחדש", "exit_password_changed_locally": "סיסמת יציאה שונתה בעמדה", "test": "הודעת בדיקה",
}

// Notifier sends alerts.
type Notifier struct {
	St  *store.Store
	Log *log.Logger

	mu   sync.Mutex
	last map[string]time.Time
	// send is replaced in tests: (channel, subject, body) -> error
	send func(ctx context.Context, cfg alertCfg, subject, body string) error
}

type alertCfg struct {
	To, Host, Port, User, From, Pass, Webhook string
}

func (n *Notifier) cfg(ctx context.Context) (alertCfg, bool) {
	var c alertCfg
	on := false
	n.St.WithTx(ctx, func(t *store.Tx) error {
		on, _ = t.Feature(store.FeatAlerts)
		c.To, _ = t.Setting(store.SetAlertEmailTo)
		c.Host, _ = t.Setting(store.SetSMTPHost)
		c.Port, _ = t.Setting(store.SetSMTPPort)
		c.User, _ = t.Setting(store.SetSMTPUser)
		c.From, _ = t.Setting(store.SetSMTPFrom)
		c.Webhook, _ = t.Setting(store.SetAlertWebhook)
		c.Pass, _, _ = t.Secret("smtp_password")
		return nil
	})
	return c, on
}

// Notify sends one alert (deduplicated). It never blocks the caller.
func (a *Admin) Notify(kind, station, detail string) {
	if a.Notifier == nil {
		return
	}
	go a.Notifier.Send(context.Background(), kind, station, detail, false)
}

// Send delivers an alert now. force skips de-duplication (test button).
func (n *Notifier) Send(ctx context.Context, kind, station, detail string, force bool) error {
	key := kind + "|" + station
	n.mu.Lock()
	if n.last == nil {
		n.last = map[string]time.Time{}
	}
	if !force && time.Since(n.last[key]) < 30*time.Minute {
		n.mu.Unlock()
		return nil
	}
	prevStamp := n.last[key]
	n.last[key] = time.Now() // reserved: a burst of the same alert sends once
	n.mu.Unlock()
	c, on := n.cfg(ctx)
	if !on && !force {
		n.mu.Lock()
		n.last[key] = prevStamp // alerts are off: nothing was sent, nothing to silence
		n.mu.Unlock()
		return nil
	}
	label := AlertLabels[kind]
	if label == "" {
		label = kind
	}
	subject := "חדר מחשבים: " + label
	if station != "" {
		subject += " — " + station
	}
	body := fmt.Sprintf("%s\nעמדה: %s\nזמן: %s\n%s\n", label, orDash(station), time.Now().Format("02/01/2006 15:04:05"), detail)
	send := n.send
	if send == nil {
		send = deliver
	}
	err := send(ctx, c, subject, body)
	if err != nil && n.Log != nil {
		n.Log.Printf("alert %s: %v", kind, err)
	}
	if err != nil { // not delivered: try again in about 5 minutes, not on every event
		n.mu.Lock()
		n.last[key] = time.Now().Add(-25 * time.Minute)
		n.mu.Unlock()
	}
	return err
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func deliver(ctx context.Context, c alertCfg, subject, body string) error {
	var errs []string
	if c.Webhook != "" {
		b, _ := json.Marshal(map[string]string{"subject": subject, "text": body})
		req, _ := http.NewRequestWithContext(ctx, "POST", c.Webhook, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
		if err != nil {
			errs = append(errs, "webhook: "+err.Error())
		} else {
			resp.Body.Close()
			if resp.StatusCode >= 300 {
				errs = append(errs, "webhook: "+resp.Status)
			}
		}
	}
	if c.To != "" && c.Host != "" {
		if err := sendMail(c, subject, body); err != nil {
			errs = append(errs, "email: "+err.Error())
		}
	}
	if c.Webhook == "" && (c.To == "" || c.Host == "") {
		return fmt.Errorf("no alert channel configured")
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func sendMail(c alertCfg, subject, body string) error {
	port := c.Port
	if port == "" {
		port = "587"
	}
	from := c.From
	if from == "" {
		from = c.User
	}
	msg := "From: " + from + "\r\nTo: " + c.To + "\r\nSubject: " + mime.BEncoding.Encode("UTF-8", subject) +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" +
		strings.ReplaceAll(body, "\n", "\r\n")
	var auth smtp.Auth
	if c.User != "" {
		auth = smtp.PlainAuth("", c.User, c.Pass, c.Host)
	}
	to := strings.Split(c.To, ",")
	for i := range to {
		to[i] = strings.TrimSpace(to[i])
	}
	addr := net.JoinHostPort(c.Host, port)
	var conn net.Conn
	var err error
	d := &net.Dialer{Timeout: 15 * time.Second}
	if port == "465" { // implicit TLS
		conn, err = tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: c.Host})
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(45 * time.Second)) // a stalled server can't block the alerts forever
	{
		cl, err := smtp.NewClient(conn, c.Host)
		if err != nil {
			conn.Close()
			return err
		}
		defer cl.Close()
		if port != "465" {
			if ok, _ := cl.Extension("STARTTLS"); ok {
				if err := cl.StartTLS(&tls.Config{ServerName: c.Host}); err != nil {
					return err
				}
			}
		}
		if auth != nil {
			if err := cl.Auth(auth); err != nil {
				return err
			}
		}
		if err := cl.Mail(from); err != nil {
			return err
		}
		for _, r := range to {
			if err := cl.Rcpt(r); err != nil {
				return err
			}
		}
		w, err := cl.Data()
		if err != nil {
			return err
		}
		if _, err := w.Write([]byte(msg)); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		return cl.Quit()
	}
}

// AlertRoutes: SMTP password + test button.
func (a *Admin) AlertRoutes(mux *http.ServeMux) {
	p := "/api/v1/admin/alerts-config"
	mux.HandleFunc("PUT "+p+"/smtp-password", a.authed(PermSettings, a.setSMTPPassword))
	mux.HandleFunc("POST "+p+"/test", a.authed(PermSettings, a.testAlert))
}

func (a *Admin) setSMTPPassword(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetSecret("smtp_password", req.Password); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "alerts.smtp_password_set", "", nil)
	})
}

func (a *Admin) testAlert(w http.ResponseWriter, r *http.Request, s *Session) {
	if a.Notifier == nil {
		fail(w, http.StatusInternalServerError, "internal")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := a.Notifier.Send(ctx, "test", "", "נשלחה מלוח הניהול על ידי "+s.Admin.Username, true); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"code": "alert_failed", "message": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
