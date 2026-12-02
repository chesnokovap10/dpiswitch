package tray

import (
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestRequestQuit(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Use a hidden window with the tray's class, without creating an icon.
	inst, _, _ := pGetModuleHandle.Call(0)
	class := windows.StringToUTF16Ptr(windowClass)
	wc := wndClassEx{
		size: uint32(unsafe.Sizeof(wndClassEx{})), instance: windows.Handle(inst), className: class,
		wndProc: syscall.NewCallback(func(hwnd windows.HWND, message uint32, wParam, lParam uintptr) uintptr {
			r, _, _ := pDefWindowProc.Call(uintptr(hwnd), uintptr(message), wParam, lParam)
			return r
		}),
	}
	if r, _, err := pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		t.Fatalf("registering the test window class: %v", err)
	}
	defer user32.NewProc("UnregisterClassW").Call(uintptr(unsafe.Pointer(class)), inst)
	hwnd, _, err := pCreateWindowEx.Call(0, uintptr(unsafe.Pointer(class)), 0, 0, 0, 0, 0, 0, 0, 0, inst, 0)
	if hwnd == 0 {
		t.Fatalf("creating the test window: %v", err)
	}
	defer pDestroyWindow.Call(hwnd)

	if sent, err := RequestQuit(0); sent || err != nil {
		t.Fatalf("request for a nonmatching process: sent=%v, err=%v", sent, err)
	}
	if sent, err := RequestQuit(windows.GetCurrentProcessId()); !sent || err != nil {
		t.Fatalf("request for the tray process: sent=%v, err=%v", sent, err)
	}
	var m msg
	peek := user32.NewProc("PeekMessageW")
	if r, _, _ := peek.Call(uintptr(unsafe.Pointer(&m)), hwnd, wmQuitReq, wmQuitReq, 1); r == 0 {
		t.Fatal("the tray window did not receive its quit message")
	}
}

// A tooltip is cut to what the icon's tip holds, at a whole character: at
// 120 bytes a Russian one kept some 60 letters of 127, and could end in
// half a letter.
func TestClipTip(t *testing.T) {
	ru := "DPI Switch — туннель не отвечает: " + strings.Repeat("ошибка ", 30)
	for _, c := range []struct {
		in   string
		want int // UTF-16 units kept
	}{
		{"DPI Switch — tunnel up (60 ms)", 30},
		{strings.Repeat("a", 200), 127},
		{ru, 127},
		{strings.Repeat("😀", 70), 126}, // a pair does not fit in the 127th unit
	} {
		got := clipTip(c.in)
		if !utf8.ValidString(got) || !strings.HasPrefix(c.in, got) {
			t.Errorf("%q: cut badly: %q", c.in, got)
		}
		if n := len(utf16.Encode([]rune(got))); n != c.want {
			t.Errorf("%.20q...: %d units kept, want %d", c.in, n, c.want)
		}
	}
}
