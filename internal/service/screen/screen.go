// Package screen captures the station's screen and injects input for the
// built-in remote control (task T-15, decision 4 in PLAN-v2.md).
//
// The service runs in session 0 and cannot see the user's desktop, so it
// starts a helper — kiosk-service.exe screen-helper — as SYSTEM inside the
// user's session (Helper). The helper attaches to the input desktop (which is
// also the lock screen / UAC desktop) and speaks a tiny protocol on its
// stdin/stdout:
//
//	stdin : one JSON Op per line
//	stdout: for "frame": 4-byte big-endian length + JPEG; for "input": nothing
package screen

// Op is one request to the helper.
type Op struct {
	Op      string `json:"op"`                // frame | input
	MaxW    int    `json:"max_w,omitempty"`   // frame: scale down to this width
	Quality int    `json:"quality,omitempty"` // frame: JPEG quality
	Input   *Input `json:"input,omitempty"`
	Seconds int    `json:"seconds,omitempty"` // lock_input: how long (0 = unlock)
}

// Input is one remote-control event. Coordinates are 0..1 of the screen.
type Input struct {
	Type   string  `json:"type"` // move | down | up | wheel | key_down | key_up | text
	X      float64 `json:"x,omitempty"`
	Y      float64 `json:"y,omitempty"`
	Button int     `json:"button,omitempty"` // 0 left, 1 middle, 2 right
	Delta  int     `json:"delta,omitempty"`  // wheel
	VK     uint16  `json:"vk,omitempty"`     // virtual-key code
	Text   string  `json:"text,omitempty"`   // unicode text
}

// Valid rejects malformed events before they reach SendInput.
func (in Input) Valid() bool {
	switch in.Type {
	case "move", "down", "up":
		return in.X >= 0 && in.X <= 1 && in.Y >= 0 && in.Y <= 1 && in.Button >= 0 && in.Button <= 2
	case "wheel":
		return in.Delta >= -2400 && in.Delta <= 2400
	case "key_down", "key_up":
		return in.VK > 0 && in.VK < 256
	case "text":
		return len(in.Text) > 0 && len(in.Text) <= 256
	}
	return false
}
