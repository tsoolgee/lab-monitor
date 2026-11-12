package pipe

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"
)

type fake struct{ launched string }

func (f *fake) Snapshot() (any, int64) { return map[string]string{"mode": "online"}, 7 }
func (f *fake) Watch(ctx context.Context, v int64) (any, int64) {
	<-ctx.Done()
	return nil, v
}
func (f *fake) Login(ctx context.Context, n, p string, force bool) (any, error) {
	if p != "pw" {
		return nil, errors.New("bad_credentials")
	}
	return map[string]string{"session_id": "s1"}, nil
}
func (f *fake) Enter(context.Context) error             { return nil }
func (f *fake) Personal(context.Context) (any, error)   { return nil, nil }
func (f *fake) Logout(context.Context) error            { return nil }
func (f *fake) ExitKiosk(string) error                  { return errors.New("bad_exit_password") }
func (f *fake) ChangeExitPassword(_, _, _ string) error { return errors.New("db: disk full") }
func (f *fake) Apps() any                               { return []string{} }
func (f *fake) Launch(id string, _ ClientInfo) error    { f.launched = id; return nil }

func call(t *testing.T, c net.Conn, r *bufio.Reader, method string, params any) Response {
	t.Helper()
	p, _ := json.Marshal(params)
	b, _ := json.Marshal(Request{ID: 1, Method: method, Params: p})
	c.Write(append(b, '\n'))
	line, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var resp Response
	json.Unmarshal(line, &resp)
	return resp
}

func TestServe(t *testing.T) {
	for _, tc := range []struct {
		name   string
		client ClientInfo
	}{{"shell", ClientInfo{Shell: true}}, {"intruder", ClientInfo{}}, {"admin", ClientInfo{Admin: true}}} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			f := &fake{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go Serve(ctx, a, f, tc.client, Policy{RequireShellImage: true})
			r := bufio.NewReader(b)
			if resp := call(t, b, r, "snapshot", nil); resp.Error != "" {
				t.Fatal(resp.Error)
			}
			resp := call(t, b, r, "login", map[string]string{"national_id": "1", "password": "pw"})
			if tc.client.Shell != (resp.Error == "") {
				t.Fatalf("login as %s: %+v", tc.name, resp)
			}
			if tc.client.Shell {
				if resp := call(t, b, r, "login", map[string]string{"password": "x"}); resp.Error != "bad_credentials" {
					t.Fatal(resp)
				}
				if resp := call(t, b, r, "exit_kiosk", map[string]string{"password": "x"}); resp.Error != "bad_exit_password" {
					t.Fatal(resp)
				}
				call(t, b, r, "launch", map[string]string{"app": "abc"})
				if f.launched != "abc" {
					t.Fatal("launch")
				}
			}
			resp = call(t, b, r, "change_exit_password", map[string]string{})
			if tc.client.Admin && resp.Error != "internal" { // internal text never leaks
				t.Fatalf("admin: %+v", resp)
			}
			if !tc.client.Admin && resp.Error != "forbidden" {
				t.Fatalf("non-admin change: %+v", resp)
			}
			if resp := call(t, b, r, "nope", nil); resp.Error != "unknown_method" {
				t.Fatal(resp)
			}
		})
	}
}

func TestWatchTimesOut(t *testing.T) {
	a, b := net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	go Serve(ctx, a, &fake{}, ClientInfo{Shell: true}, Policy{})
	r := bufio.NewReader(b)
	start := time.Now()
	resp := call(t, b, r, "watch", map[string]int64{"version": 7})
	if resp.Error != "" || time.Since(start) > 5*time.Second {
		t.Fatalf("%+v", resp)
	}
}

func (f *fake) Reply(text string) error     { return nil }
func (f *fake) Relock() error               { return nil }
func (f *fake) RestartService() error       { return nil }
func (f *fake) VerifyPassword(string) error { return nil }
func (f *fake) SetBarPos(int, int) error         { return nil }
func (f *fake) AdminExit() error                 { return nil }
func (f *fake) SetAutoUpdate(string) error        { return nil }
func (f *fake) SelfPrint(int64, bool) (any, error) { return nil, nil }
func (f *fake) AdminTool(string, ClientInfo) error { return nil }
func (f *fake) Log(string) error                   { return nil }
