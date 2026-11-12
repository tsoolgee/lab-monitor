//go:build windows

package screen

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/image/draw"
	"golang.org/x/sys/windows"
)

var (
	user32                   = windows.NewLazySystemDLL("user32.dll")
	gdi32                    = windows.NewLazySystemDLL("gdi32.dll")
	pGetDC                   = user32.NewProc("GetDC")
	pReleaseDC               = user32.NewProc("ReleaseDC")
	pGetSystemMetrics        = user32.NewProc("GetSystemMetrics")
	pOpenInputDesktop        = user32.NewProc("OpenInputDesktop")
	pSetThreadDesktop        = user32.NewProc("SetThreadDesktop")
	pCloseDesktop            = user32.NewProc("CloseDesktop")
	pOpenWindowStation       = user32.NewProc("OpenWindowStationW")
	pSetProcessWindowStation = user32.NewProc("SetProcessWindowStation")
	pSendInput               = user32.NewProc("SendInput")
	pSetProcessDPIAware      = user32.NewProc("SetProcessDPIAware")
	pCreateCompatibleDC      = gdi32.NewProc("CreateCompatibleDC")
	pSelectObject            = gdi32.NewProc("SelectObject")
	pBitBlt                  = gdi32.NewProc("BitBlt")
	pCreateDIBSection        = gdi32.NewProc("CreateDIBSection")
	pGdiFlush                = gdi32.NewProc("GdiFlush")
	pDeleteObject            = gdi32.NewProc("DeleteObject")
	pDeleteDC                = gdi32.NewProc("DeleteDC")
)

const (
	smCXScreen = 0
	smCYScreen = 1
	srccopy    = 0x00CC0020
	captureblt = 0x40000000
)

// attachInputDesktop follows the desktop that currently receives input
// (normal desktop, lock screen or UAC prompt).
func attachInputDesktop() {
	ws, _ := windows.UTF16PtrFromString("WinSta0")
	if h, _, _ := pOpenWindowStation.Call(uintptr(unsafe.Pointer(ws)), 0, 0x37F); h != 0 {
		pSetProcessWindowStation.Call(h)
	}
	if d, _, _ := pOpenInputDesktop.Call(0, 0, 0x10000000 /* GENERIC_ALL */); d != 0 {
		pSetThreadDesktop.Call(d)
		// the previous thread desktop handle is not closed: it may still be in use
	}
}

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

// Capture grabs the whole primary screen as RGBA.
func Capture() (*image.RGBA, error) {
	attachInputDesktop()
	w, _, _ := pGetSystemMetrics.Call(smCXScreen)
	h, _, _ := pGetSystemMetrics.Call(smCYScreen)
	if w == 0 || h == 0 {
		return nil, errors.New("no screen")
	}
	src, _, _ := pGetDC.Call(0)
	if src == 0 {
		return nil, fmt.Errorf("GetDC failed (%v)", windows.GetLastError())
	}
	defer pReleaseDC.Call(0, src)
	mem, _, _ := pCreateCompatibleDC.Call(src)
	if mem == 0 {
		return nil, fmt.Errorf("CreateCompatibleDC failed (%v)", windows.GetLastError())
	}
	defer pDeleteDC.Call(mem)
	// a DIB section: BitBlt writes straight into memory we read ourselves, so
	// no GetDIBits (which some display drivers refuse from a service's helper)
	var bi struct {
		hdr    bitmapInfoHeader
		colors [4]uint32
	}
	bi.hdr = bitmapInfoHeader{Size: 40, Width: int32(w), Height: -int32(h), Planes: 1, BitCount: 32}
	var bits unsafe.Pointer // the DIB section memory, set by CreateDIBSection
	bmp, _, e := pCreateDIBSection.Call(src, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 || bits == nil {
		return nil, fmt.Errorf("CreateDIBSection %dx%d failed (%v)", w, h, e)
	}
	defer pDeleteObject.Call(bmp)
	old, _, _ := pSelectObject.Call(mem, bmp)
	r, _, e := pBitBlt.Call(mem, 0, 0, w, h, src, 0, 0, srccopy) // no CAPTUREBLT: it makes the cursor flicker and is slow
	if r != 0 {
		drawCursor(mem) // the station's mouse pointer is part of what the administrator sees
	}
	pGdiFlush.Call()
	pSelectObject.Call(mem, old)
	if r == 0 {
		return nil, fmt.Errorf("BitBlt failed (%v)", e)
	}
	n := int(w) * int(h) * 4
	img := image.NewRGBA(image.Rect(0, 0, int(w), int(h)))
	copy(img.Pix, unsafe.Slice((*byte)(bits), n))
	for i := 0; i < len(img.Pix); i += 4 { // BGRA -> RGBA
		img.Pix[i], img.Pix[i+2], img.Pix[i+3] = img.Pix[i+2], img.Pix[i], 255
	}
	return img, nil
}

var (
	pGetCursorInfo = user32.NewProc("GetCursorInfo")
	pGetIconInfo   = user32.NewProc("GetIconInfo")
	pDrawIconEx    = user32.NewProc("DrawIconEx")
)

// drawCursor paints the current mouse pointer into the captured frame.
func drawCursor(dc uintptr) {
	var ci struct {
		Size, Flags uint32
		Cursor      uintptr
		X, Y        int32
	}
	ci.Size = uint32(unsafe.Sizeof(ci))
	if r, _, _ := pGetCursorInfo.Call(uintptr(unsafe.Pointer(&ci))); r == 0 || ci.Flags&1 == 0 || ci.Cursor == 0 {
		return // hidden (e.g. a touch screen) or not available
	}
	var ii struct {
		Icon              int32
		HotX, HotY        uint32
		MaskBmp, ColorBmp uintptr
	}
	x, y := ci.X, ci.Y
	if r, _, _ := pGetIconInfo.Call(ci.Cursor, uintptr(unsafe.Pointer(&ii))); r != 0 {
		x -= int32(ii.HotX)
		y -= int32(ii.HotY)
		if ii.MaskBmp != 0 {
			pDeleteObject.Call(ii.MaskBmp)
		}
		if ii.ColorBmp != 0 {
			pDeleteObject.Call(ii.ColorBmp)
		}
	}
	pDrawIconEx.Call(dc, uintptr(x), uintptr(y), ci.Cursor, 0, 0, 0, 0, 3 /* DI_NORMAL */)
}

// JPEG encodes img scaled to at most maxW wide.
func JPEG(img *image.RGBA, maxW, quality int) ([]byte, error) {
	var out image.Image = img
	if b := img.Bounds(); maxW > 0 && b.Dx() > maxW {
		dst := image.NewRGBA(image.Rect(0, 0, maxW, b.Dy()*maxW/b.Dx()))
		draw.ApproxBiLinear.Scale(dst, dst.Bounds(), img, b, draw.Src, nil)
		out = dst
	}
	if quality <= 0 || quality > 95 {
		quality = 60
	}
	var buf bytes.Buffer
	err := jpeg.Encode(&buf, out, &jpeg.Options{Quality: quality})
	return buf.Bytes(), err
}

// --- input ---

// INPUT: the union starts at pointer alignment (8 on amd64, 4 on 386)
type mouseInput struct {
	Type      uint32
	_         [unsafe.Sizeof(uintptr(0)) - 4]byte
	Dx, Dy    int32
	MouseData uint32
	Flags     uint32
	Time      uint32
	ExtraInfo uintptr
}

type keybdInput struct {
	Type      uint32
	_         [unsafe.Sizeof(uintptr(0)) - 4]byte
	VK, Scan  uint16
	Flags     uint32
	Time      uint32
	ExtraInfo uintptr
	_         [8]byte // pad to the size of the INPUT union
}

func send(p unsafe.Pointer, size uintptr) { pSendInput.Call(1, uintptr(p), size) }

// Inject performs one validated input event on the input desktop.
func Inject(in Input) error {
	if !in.Valid() {
		return errors.New("bad input")
	}
	attachInputDesktop()
	const (
		inputMouse, inputKeyboard = 0, 1
		moveAbs                   = 0x0001 | 0x8000
		wheel                     = 0x0800
		keyUp, unicode            = 0x0002, 0x0004
	)
	downFlags := []uint32{0x0002, 0x0020, 0x0008}
	upFlags := []uint32{0x0004, 0x0040, 0x0010}
	switch in.Type {
	case "move", "down", "up":
		m := mouseInput{Type: inputMouse, Dx: int32(in.X * 65535), Dy: int32(in.Y * 65535), Flags: moveAbs}
		if in.Type == "down" {
			m.Flags |= downFlags[in.Button]
		} else if in.Type == "up" {
			m.Flags |= upFlags[in.Button]
		}
		send(unsafe.Pointer(&m), unsafe.Sizeof(m))
	case "wheel":
		m := mouseInput{Type: inputMouse, MouseData: uint32(int32(in.Delta)), Flags: wheel}
		send(unsafe.Pointer(&m), unsafe.Sizeof(m))
	case "key_down", "key_up":
		k := keybdInput{Type: inputKeyboard, VK: in.VK}
		if in.Type == "key_up" {
			k.Flags = keyUp
		}
		send(unsafe.Pointer(&k), unsafe.Sizeof(mouseInput{}))
	case "text":
		for _, r := range syscall.StringToUTF16(in.Text) {
			if r == 0 {
				break
			}
			for _, f := range []uint32{unicode, unicode | keyUp} {
				k := keybdInput{Type: inputKeyboard, Scan: r, Flags: f}
				send(unsafe.Pointer(&k), unsafe.Sizeof(mouseInput{}))
			}
		}
	}
	return nil
}

// RunHelper is the screen-helper process: the stdin/stdout protocol loop.
func RunHelper(in io.Reader, out io.Writer) error {
	pSetProcessDPIAware.Call()
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	w := bufio.NewWriter(out)
	for sc.Scan() {
		var op Op
		if json.Unmarshal(sc.Bytes(), &op) != nil {
			continue
		}
		switch op.Op {
		case "frame":
			img, err := Capture()
			var data []byte
			if err == nil {
				data, err = JPEG(img, op.MaxW, op.Quality)
			}
			if err != nil || len(data) == 0 { // the error text, flagged by the length's high bit
				msg := "capture failed"
				if err != nil {
					msg = err.Error()
				}
				binary.Write(w, binary.BigEndian, uint32(len(msg))|errFlag)
				w.Write([]byte(msg))
			} else {
				binary.Write(w, binary.BigEndian, uint32(len(data)))
				w.Write(data)
			}
			w.Flush()
		case "input":
			if op.Input != nil {
				Inject(*op.Input)
			}
		case "lock_input":
			LockInput(time.Duration(op.Seconds) * time.Second)
		}
	}
	return sc.Err()
}

const errFlag = 1 << 31

// CaptureError: the helper is running but could not capture the screen
// (it is kept: the next frame may work, e.g. after the lock screen).
type CaptureError struct{ Msg string }

func (e *CaptureError) Error() string { return e.Msg }

// Helper drives a screen-helper process in a user session.
type Helper struct {
	mu   sync.Mutex
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  *bufio.Reader
	exe  string
	sess uint32
}

// StartHelper launches `exe screen-helper` as SYSTEM in the given session.
func StartHelper(exe string, session uint32) (*Helper, error) {
	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &self); err != nil {
		return nil, err
	}
	defer self.Close()
	var tok windows.Token
	if err := windows.DuplicateTokenEx(self, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &tok); err != nil {
		return nil, err
	}
	if err := windows.SetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&session)), 4); err != nil {
		tok.Close()
		return nil, err
	}
	cmd := exec.Command(exe, "screen-helper")
	cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(tok), HideWindow: true}
	in, _ := cmd.StdinPipe()
	outp, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		tok.Close()
		return nil, err
	}
	tok.Close()
	return &Helper{cmd: cmd, in: in, out: bufio.NewReaderSize(outp, 1<<20), exe: exe, sess: session}, nil
}

// Frame asks for one JPEG frame.
func (h *Helper) Frame(maxW, quality int) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, _ := json.Marshal(Op{Op: "frame", MaxW: maxW, Quality: quality})
	if _, err := h.in.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	var n uint32
	if err := binary.Read(h.out, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if n&errFlag != 0 { // the helper could not capture: its reason
		msg := make([]byte, min(n&^errFlag, 1024))
		if _, err := io.ReadFull(h.out, msg); err != nil {
			return nil, err
		}
		return nil, &CaptureError{Msg: string(msg)}
	}
	if n > 16<<20 {
		return nil, errors.New("frame too large")
	}
	data := make([]byte, n)
	_, err := io.ReadFull(h.out, data)
	if n == 0 {
		return nil, errors.New("capture failed")
	}
	return data, err
}

// Input forwards one event.
func (h *Helper) Input(in Input) error {
	if !in.Valid() {
		return errors.New("bad input")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	b, _ := json.Marshal(Op{Op: "input", Input: &in})
	_, err := h.in.Write(append(b, '\n'))
	return err
}

// LockInput asks the helper to block the physical mouse and keyboard (0 = unlock).
func (h *Helper) LockInput(seconds int) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, _ := json.Marshal(Op{Op: "lock_input", Seconds: seconds})
	_, err := h.in.Write(append(b, '\n'))
	return err
}

// Close stops the helper.
func (h *Helper) Close() {
	h.in.Close()
	if h.cmd.Process != nil {
		h.cmd.Process.Kill()
	}
	h.cmd.Wait()
}
