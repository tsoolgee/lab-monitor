package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os/exec"
	"time"
	"unicode/utf16"
)

// RunScript: PowerShell sent by an administrator (signed command). The station
// runs it only if the "remote_scripts" switch is on in its own signed policy
// too, as SYSTEM, with a timeout; output (stdout+stderr) goes back as the result.

// ScriptRunner is replaced in tests.
var ScriptRunner = func(ctx context.Context, script string) ([]byte, error) {
	// no progress bars: they come back as CLIXML noise on stderr
	u := utf16.Encode([]rune("$ProgressPreference='SilentlyContinue'\n" + script))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-OutputFormat", "Text", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	hideWindow(cmd)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	if e := bytes.TrimSpace(errOut.Bytes()); len(e) > 0 && !bytes.HasPrefix(e, []byte("#< CLIXML")) {
		out.WriteString("\n")
		out.Write(e)
	}
	return out.Bytes(), err
}

func (s *Station) runScript(params json.RawMessage) (bool, string) {
	p := s.Policy()
	if p == nil || !p.Features["remote_scripts"] {
		return false, "scripts_disabled"
	}
	var sp struct {
		Script     string `json:"script"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	if json.Unmarshal(params, &sp) != nil || sp.Script == "" {
		return false, "bad_params"
	}
	if sp.TimeoutSec <= 0 || sp.TimeoutSec > 600 {
		sp.TimeoutSec = 120
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(sp.TimeoutSec)*time.Second)
	defer cancel()
	out, err := ScriptRunner(ctx, sp.Script)
	res := string(bytes.TrimSpace(out))
	if len(res) > 3800 {
		res = res[:3800] + "\n…(cut)"
	}
	if ctx.Err() == context.DeadlineExceeded {
		return false, "timeout\n" + res
	}
	if err != nil {
		return false, err.Error() + "\n" + res
	}
	return true, res
}
