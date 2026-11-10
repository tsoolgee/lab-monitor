//go:build windows

package screen

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

// Captures this machine's screen in memory only (nothing is saved) and checks
// the helper protocol returns a JPEG.
func TestHelperProtocolFrame(t *testing.T) {
	var out bytes.Buffer
	if err := RunHelper(strings.NewReader(`{"op":"frame","max_w":320,"quality":50}`+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var n uint32
	binary.Read(&out, binary.BigEndian, &n)
	data, _ := io.ReadAll(&out)
	if n == 0 {
		t.Skip("no interactive desktop in this context")
	}
	if int(n) != len(data) || data[0] != 0xFF || data[1] != 0xD8 {
		t.Fatalf("not a JPEG: n=%d len=%d", n, len(data))
	}
}
