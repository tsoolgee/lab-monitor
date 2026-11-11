package hub

import (
	"testing"
	"time"
)

// Viewers without a WebSocket wait for the next frame; a capture error is passed on.
func TestRemoteNextFrame(t *testing.T) {
	r := &Remote{done: make(chan struct{})}
	if f, n, _ := r.Next(0, 50*time.Millisecond); f != nil || n != 0 {
		t.Fatal("no frame yet")
	}
	go func() { time.Sleep(30 * time.Millisecond); r.put([]byte{0xFF, 0xD8, 1}, "") }()
	f, n, e := r.Next(0, 2*time.Second)
	if len(f) != 3 || n != 1 || e != "" {
		t.Fatalf("frame: %v %d %q", f, n, e)
	}
	r.put(nil, "BitBlt failed")
	if _, n, e := r.Next(1, time.Second); n != 2 || e != "BitBlt failed" {
		t.Fatalf("error: %d %q", n, e)
	}
	r.close()
	start := time.Now()
	r.Next(5, 5*time.Second)
	if time.Since(start) > time.Second {
		t.Fatal("a closed session must not keep the viewer waiting")
	}
}
