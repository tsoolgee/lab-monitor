//go:build windows

package screen

import (
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Locking the station's own mouse and keyboard for a while (the administrator
// works on it from the panel's live view). Low-level hooks in the screen-helper
// drop every physical event; injected ones (the remote control) pass. Windows
// never lets anyone block Ctrl+Alt+Del, and the lock ends by itself.

var (
	pSetWindowsHookEx   = user32.NewProc("SetWindowsHookExW")
	pUnhookWindowsHook  = user32.NewProc("UnhookWindowsHookEx")
	pCallNextHookEx     = user32.NewProc("CallNextHookEx")
	pGetMessage         = user32.NewProc("GetMessageW")
	pPostThreadMessage  = user32.NewProc("PostThreadMessageW")
	pGetCurrentThreadID = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetCurrentThreadId")
)

const (
	whKeyboardLL  = 13
	whMouseLL     = 14
	llkhfInjected = 0x10 // KBDLLHOOKSTRUCT.flags
	llmhfInjected = 0x01 // MSLLHOOKSTRUCT.flags
	wmQuit        = 0x0012
)

var lock struct {
	sync.Mutex
	until    time.Time
	threadID uintptr // the hook thread (0 = not running)
}

// LockInput blocks the physical mouse and keyboard for d (0 = unlock now).
// Calling it again changes the end time.
func LockInput(d time.Duration) {
	lock.Lock()
	defer lock.Unlock()
	if d <= 0 {
		lock.until = time.Time{}
		if lock.threadID != 0 {
			pPostThreadMessage.Call(lock.threadID, wmQuit, 0, 0)
		}
		return
	}
	lock.until = time.Now().Add(d)
	if lock.threadID != 0 {
		return // already running: only the end time changed
	}
	started := make(chan uintptr)
	go hookThread(started)
	lock.threadID = <-started
}

func lockActive() bool {
	lock.Lock()
	defer lock.Unlock()
	return time.Now().Before(lock.until)
}

func hookThread(started chan<- uintptr) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	attachInputDesktop()
	tid, _, _ := pGetCurrentThreadID.Call()
	kb := windows.NewCallback(func(code int, wparam uintptr, lparam unsafe.Pointer) uintptr {
		if code == 0 && lockActive() {
			flags := *(*uint32)(unsafe.Add(lparam, 8)) // vkCode, scanCode, flags
			if flags&llkhfInjected == 0 {
				return 1 // a physical key: swallowed
			}
		}
		r, _, _ := pCallNextHookEx.Call(0, uintptr(code), wparam, uintptr(lparam))
		return r
	})
	ms := windows.NewCallback(func(code int, wparam uintptr, lparam unsafe.Pointer) uintptr {
		if code == 0 && lockActive() {
			flags := *(*uint32)(unsafe.Add(lparam, 12)) // pt(8), mouseData, flags
			if flags&llmhfInjected == 0 {
				return 1 // the physical mouse: swallowed
			}
		}
		r, _, _ := pCallNextHookEx.Call(0, uintptr(code), wparam, uintptr(lparam))
		return r
	})
	hk, _, _ := pSetWindowsHookEx.Call(whKeyboardLL, kb, 0, 0)
	hm, _, _ := pSetWindowsHookEx.Call(whMouseLL, ms, 0, 0)
	started <- tid
	// end by itself at the end time (a timer posts WM_QUIT to this thread)
	go func() {
		for {
			time.Sleep(time.Second)
			if !lockActive() {
				pPostThreadMessage.Call(tid, wmQuit, 0, 0)
				return
			}
		}
	}()
	var msg [48]byte
	for {
		r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&msg[0])), 0, 0, 0)
		if r == 0 || int32(r) == -1 {
			break
		}
	}
	if hk != 0 {
		pUnhookWindowsHook.Call(hk)
	}
	if hm != 0 {
		pUnhookWindowsHook.Call(hm)
	}
	lock.Lock()
	lock.threadID = 0
	lock.Unlock()
}
