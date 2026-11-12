// Package pipe is the protected channel between the SYSTEM service and the
// Shell / local admin tool (task T-12, spec SEC-IPC1..4).
//
// Wire format: one JSON object per line, request -> response, strictly in
// order on each connection (synchronous pipe handles can't read and write at
// once, so there are no unsolicited pushes). The Shell keeps a second
// connection blocked in "watch" to learn about changes immediately.
//
//	-> {"id":1,"method":"login","params":{"national_id":"...","password":"..."}}
//	<- {"id":1,"result":{...}}            or {"id":1,"error":"bad_credentials"}
//
// The Shell only asks; every decision is made in the service.
package pipe

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
)

// Name of the pipe.
const Name = `\\.\pipe\KioskService`

// ClientInfo identifies the process on the other end (from the OS, not from the client).
type ClientInfo struct {
	PID       uint32
	Image     string // full path of the client executable
	SessionID uint32
	Admin     bool // elevated member of Administrators (or SYSTEM)
	Shell     bool // image is the installed Shell
}

// Request / Response on the wire.
type Request struct {
	ID     int64           `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type Response struct {
	ID     int64  `json:"id"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
	// Detail adds context to some errors (already_logged_in: station, can_takeover)
	Detail map[string]any `json:"detail,omitempty"`
}

// Backend is implemented by the service (adapter over core.Station + process control).
type Backend interface {
	Snapshot() (any, int64) // state + version
	Watch(ctx context.Context, version int64) (any, int64)
	Login(ctx context.Context, nationalID, password string, force bool) (any, error)
	Enter(ctx context.Context) error
	Personal(ctx context.Context) (any, error)
	Logout(ctx context.Context) error
	ExitKiosk(pw string) error
	ChangeExitPassword(old, newPw, by string) error
	Apps() any
	Launch(appID string, client ClientInfo) error
	Reply(text string) error        // the user answers the administrator's message (chat)
	Relock() error                  // end the maintenance now (tray icon after the F8 exit)
	RestartService() error          // restart the whole station software (maintenance only)
	VerifyPassword(pw string) error // the management (exit) password, for the file browser's local settings
	SetBarPos(x, y int) error       // where the session bar was left
	AdminExit() error               // the logged-in kiosk admin leaves the kiosk
	SetAutoUpdate(mode string) error // the logged-in kiosk admin: this station's automatic update (stored on the server)
	SelfPrint(sheets int64, color bool) (any, error) // the user charges pages printed elsewhere
	AdminTool(name string, c ClientInfo) error      // a management tool, opened by the service (maintenance)
	Log(text string) error                          // the kiosk screen's log lines (shell.log)
}

var errForbidden = errors.New("forbidden")

// shellOnly methods drive the kiosk session; only the installed Shell may call them.
var shellOnly = map[string]bool{"login": true, "enter": true, "personal": true, "logout": true, "launch": true, "exit_kiosk": true, "reply": true, "relock": true, "restart_service": true, "bar_pos": true, "admin_exit": true, "auto_update": true, "self_print": true, "admin_tool": true, "log": true}

// adminOnly methods belong to the local admin tool (T-14).
var adminOnly = map[string]bool{"change_exit_password": true, "verify_password": true}

// Policy for who may call what. RequireShellImage=false only in development.
type Policy struct {
	RequireShellImage bool
}

// Serve handles one connection until EOF or ctx ends.
func Serve(ctx context.Context, rw io.ReadWriter, b Backend, c ClientInfo, pol Policy) error {
	r := bufio.NewReaderSize(rw, 8<<10)
	enc := json.NewEncoder(rw)
	for {
		line, err := r.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				return errors.New("request too large")
			}
			return err
		}
		var req Request
		if err := json.Unmarshal(line, &req); err != nil {
			if err := enc.Encode(Response{Error: "bad_request"}); err != nil {
				return err
			}
			continue
		}
		res, err := dispatch(ctx, b, c, pol, req)
		resp := Response{ID: req.ID, Result: res}
		if err != nil {
			resp.Result, resp.Error = nil, errCode(err)
			if d, ok := err.(interface{ Detail() map[string]any }); ok {
				resp.Detail = d.Detail()
			}
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
}

// errCode keeps stable codes ("bad_credentials") and hides internal error text.
func errCode(err error) string {
	s := err.Error()
	if strings.ContainsAny(s, " :") {
		return "internal"
	}
	return s
}

func dispatch(ctx context.Context, b Backend, c ClientInfo, pol Policy, req Request) (any, error) {
	if pol.RequireShellImage && shellOnly[req.Method] && !c.Shell {
		return nil, errForbidden
	}
	if adminOnly[req.Method] && !c.Admin {
		return nil, errForbidden
	}
	var p struct {
		NationalID string `json:"national_id"`
		Password   string `json:"password"`
		Old        string `json:"old"`
		New        string `json:"new"`
		By         string `json:"by"`
		Version    int64  `json:"version"`
		Force      bool   `json:"force"`
		App        string `json:"app"`
		Text       string `json:"text"`
		Sheets     int64  `json:"sheets"`
		Color      bool   `json:"color"`
		X          int    `json:"x"`
		Y          int    `json:"y"`
		Mode       string `json:"mode"`
	}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, errors.New("bad_request")
		}
	}
	type snap struct {
		State   any   `json:"state"`
		Version int64 `json:"version"`
	}
	switch req.Method {
	case "snapshot":
		s, v := b.Snapshot()
		return snap{s, v}, nil
	case "watch":
		wctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		s, v := b.Watch(wctx, p.Version)
		return snap{s, v}, nil
	case "login":
		return b.Login(ctx, p.NationalID, p.Password, p.Force)
	case "enter":
		return nil, b.Enter(ctx)
	case "personal":
		return b.Personal(ctx)
	case "logout":
		return nil, b.Logout(ctx)
	case "exit_kiosk":
		return nil, b.ExitKiosk(p.Password)
	case "change_exit_password":
		return nil, b.ChangeExitPassword(p.Old, p.New, p.By)
	case "apps":
		return b.Apps(), nil
	case "launch":
		return nil, b.Launch(p.App, c)
	case "reply":
		return nil, b.Reply(p.Text)
	case "relock":
		return nil, b.Relock()
	case "log":
		return nil, b.Log(p.Text)
	case "admin_tool":
		return nil, b.AdminTool(p.App, c)
	case "self_print":
		return b.SelfPrint(p.Sheets, p.Color)
	case "admin_exit":
		return nil, b.AdminExit()
	case "auto_update":
		return nil, b.SetAutoUpdate(p.Mode)
	case "bar_pos":
		return nil, b.SetBarPos(p.X, p.Y)
	case "restart_service":
		return nil, b.RestartService()
	case "verify_password":
		return nil, b.VerifyPassword(p.Password)
	default:
		return nil, errors.New("unknown_method")
	}
}
