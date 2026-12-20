//go:build windows

package input

import (
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"deskflow-go/internal/sysqos"
)

var (
	user32                    = syscall.NewLazyDLL("user32.dll")
	kernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procGetSystemMetrics      = user32.NewProc("GetSystemMetrics")
	procGetCursorPos          = user32.NewProc("GetCursorPos")
	procSetCursorPos          = user32.NewProc("SetCursorPos")
	procSendInput             = user32.NewProc("SendInput")
	procMapVirtualKeyW        = user32.NewProc("MapVirtualKeyW")
	procSetProcessDpiCtx      = user32.NewProc("SetProcessDpiAwarenessContext")
	procSetWindowsHookExW     = user32.NewProc("SetWindowsHookExW")
	procUnhookWindowsHookEx   = user32.NewProc("UnhookWindowsHookEx")
	procCallNextHookEx        = user32.NewProc("CallNextHookEx")
	procGetMessageW           = user32.NewProc("GetMessageW")
	procTranslateMessage      = user32.NewProc("TranslateMessage")
	procDispatchMessageW      = user32.NewProc("DispatchMessageW")
	procPostMessageW          = user32.NewProc("PostMessageW")
	procPostThreadMessageW    = user32.NewProc("PostThreadMessageW")
	procRegisterClassExW      = user32.NewProc("RegisterClassExW")
	procCreateWindowExW       = user32.NewProc("CreateWindowExW")
	procDestroyWindow         = user32.NewProc("DestroyWindow")
	procDefWindowProcW        = user32.NewProc("DefWindowProcW")
	procSetLayeredWindowAttrs = user32.NewProc("SetLayeredWindowAttributes")
	procSetWindowPos          = user32.NewProc("SetWindowPos")
	procSetCursor             = user32.NewProc("SetCursor")
	procGetModuleHandleW      = kernel32.NewProc("GetModuleHandleW")
	procGetCurrentThreadId    = kernel32.NewProc("GetCurrentThreadId")
)

const (
	// 32-bit magic tag for SendInput DwExtraInfo (Win11 safe: survives high-32-bit truncation)
	dfWinExtraMagic uintptr = 0x44464731 // "DFG1"

	smXVirtualScreen  = 76
	smYVirtualScreen  = 77
	smCXVirtualScreen = 78
	smCYVirtualScreen = 79

	whKeyboardLL = 13
	whMouseLL    = 14

	wmQuit          = 0x0012
	wmSetCursor     = 0x0020
	wmDisplayChange = 0x007E
	wmKeyDown       = 0x0100
	wmKeyUp         = 0x0101
	wmSysKeyDown    = 0x0104
	wmSysKeyUp      = 0x0105
	wmMouseMove     = 0x0200
	wmLButtonDown   = 0x0201
	wmLButtonUp     = 0x0202
	wmRButtonDown   = 0x0204
	wmRButtonUp     = 0x0205
	wmMButtonDown   = 0x0207
	wmMButtonUp     = 0x0208
	wmMouseWheel    = 0x020A
	wmMouseHWheel   = 0x020E

	wmAppSetRemote = 0x8000 + 11
	wmAppSetVis    = 0x8000 + 12
	wmAppReanchor  = 0x8000 + 13

	wsPopup        = 0x80000000
	wsExTopmost    = 0x00000008
	wsExToolWindow = 0x00000080
	wsExLayered    = 0x00080000
	wsExNoActivate = 0x08000000
	lwaAlpha       = 0x00000002

	swpNoActivate = 0x0010
	swpShowWindow = 0x0040
	swpHideWindow = 0x0080
	hwndTopmost   = ^uintptr(0) // (HWND)-1

	llmhfInjected = 0x00000001
	llkhfInjected = 0x00000010

	inputMouse    = 0
	inputKeyboard = 1

	mouseEventfMove        = 0x0001
	mouseEventfLeftDown    = 0x0002
	mouseEventfLeftUp      = 0x0004
	mouseEventfRightDown   = 0x0008
	mouseEventfRightUp     = 0x0010
	mouseEventfMiddleDown  = 0x0020
	mouseEventfMiddleUp    = 0x0040
	mouseEventfWheel       = 0x0800
	mouseEventfHWheel      = 0x1000
	mouseEventfVirtualDesk = 0x4000
	mouseEventfAbsolute    = 0x8000

	keyEventfExtendedKey = 0x0001
	keyEventfKeyUp       = 0x0002

	vkShift    = 0x10
	vkControl  = 0x11
	vkMenu     = 0x12 // Alt
	vkCapital  = 0x14 // CapsLock
	vkEscape   = 0x1B
	vkLWin     = 0x5B
	vkRWin     = 0x5C
	vkLShift   = 0xA0
	vkRShift   = 0xA1
	vkLControl = 0xA2
	vkRControl = 0xA3
	vkLMenu    = 0xA4
	vkRMenu    = 0xA5
)

type point struct {
	X int32
	Y int32
}

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type msllHookStruct struct {
	Pt          point
	MouseData   uint32
	Flags       uint32
	Time        uint32
	_pad        uint32
	DwExtraInfo uintptr
}

type kbdllHookStruct struct {
	VkCode      uint32
	ScanCode    uint32
	Flags       uint32
	Time        uint32
	DwExtraInfo uintptr
}

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	_pad1   uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
	_pad2   uint32
}

type mouseInput struct {
	DX          int32
	DY          int32
	MouseData   uint32
	DwFlags     uint32
	Time        uint32
	DwExtraInfo uintptr
}

type keybdInput struct {
	WVk         uint16
	WScan       uint16
	DwFlags     uint32
	Time        uint32
	DwExtraInfo uintptr
	_pad        [8]byte
}

type winInput struct {
	Type uint32
	_pad uint32
	Mi   mouseInput
}

type winKeyInput struct {
	Type uint32
	_pad uint32
	Ki   keybdInput
}

// macOS CGKeyCode -> Windows Virtual-Key (VK_*) complete ANSI mapping
var macToWinVK = map[uint16]uint16{
	0x00: 0x41, // A
	0x01: 0x53, // S
	0x02: 0x44, // D
	0x03: 0x46, // F
	0x04: 0x48, // H
	0x05: 0x47, // G
	0x06: 0x5A, // Z
	0x07: 0x58, // X
	0x08: 0x43, // C
	0x09: 0x56, // V
	0x0B: 0x42, // B
	0x0C: 0x51, // Q
	0x0D: 0x57, // W
	0x0E: 0x45, // E
	0x0F: 0x52, // R
	0x10: 0x59, // Y
	0x11: 0x54, // T
	0x12: 0x31, // 1
	0x13: 0x32, // 2
	0x14: 0x33, // 3
	0x15: 0x34, // 4
	0x16: 0x36, // 6
	0x17: 0x35, // 5
	0x18: 0xBB, // =
	0x19: 0x39, // 9
	0x1A: 0x37, // 7
	0x1B: 0xBD, // -
	0x1C: 0x38, // 8
	0x1D: 0x30, // 0
	0x1E: 0xDD, // ]
	0x1F: 0x4F, // O
	0x20: 0x55, // U
	0x21: 0xDB, // [
	0x22: 0x49, // I
	0x23: 0x50, // P
	0x24: 0x0D, // Return
	0x25: 0x4C, // L
	0x26: 0x4A, // J
	0x27: 0xDE, // '
	0x28: 0x4B, // K
	0x29: 0xBA, // ;
	0x2A: 0xDC, // \
	0x2B: 0xBC, // ,
	0x2C: 0xBF, // /
	0x2D: 0x4E, // N
	0x2E: 0x4D, // M
	0x2F: 0xBE, // .
	0x30: 0x09, // Tab
	0x31: 0x20, // Space
	0x32: 0xC0, // `
	0x33: 0x08, // Backspace
	0x35: 0x1B, // Escape
	0x36: 0x5C, // Right Command -> RWin
	0x37: 0x5B, // Left Command -> LWin
	0x38: 0xA0, // Left Shift -> LShift
	0x39: 0x14, // CapsLock
	0x3A: 0xA4, // Left Option -> LAlt
	0x3B: 0xA2, // Left Control -> LCtrl
	0x3C: 0xA1, // Right Shift -> RShift
	0x3D: 0xA5, // Right Option -> RAlt
	0x3E: 0xA3, // Right Control -> RCtrl
	0x72: 0x2D, // Insert
	0x73: 0x24, // Home
	0x74: 0x21, // PageUp
	0x75: 0x2E, // Delete
	0x77: 0x23, // End
	0x79: 0x22, // PageDown
	0x7A: 0x70, // F1
	0x78: 0x71, // F2
	0x63: 0x72, // F3
	0x76: 0x73, // F4
	0x60: 0x74, // F5
	0x61: 0x75, // F6
	0x62: 0x76, // F7
	0x64: 0x77, // F8
	0x65: 0x78, // F9
	0x6D: 0x79, // F10
	0x67: 0x7A, // F11
	0x6F: 0x7B, // F12
	0x7B: 0x25, // Left
	0x7C: 0x27, // Right
	0x7D: 0x28, // Down
	0x7E: 0x26, // Up
	// Right-hand Numpad / Keypad complete mapping
	0x52: 0x60, // Keypad 0 -> VK_NUMPAD0
	0x53: 0x61, // Keypad 1 -> VK_NUMPAD1
	0x54: 0x62, // Keypad 2 -> VK_NUMPAD2
	0x55: 0x63, // Keypad 3 -> VK_NUMPAD3
	0x56: 0x64, // Keypad 4 -> VK_NUMPAD4
	0x57: 0x65, // Keypad 5 -> VK_NUMPAD5
	0x58: 0x66, // Keypad 6 -> VK_NUMPAD6
	0x59: 0x67, // Keypad 7 -> VK_NUMPAD7
	0x5B: 0x68, // Keypad 8 -> VK_NUMPAD8
	0x5C: 0x69, // Keypad 9 -> VK_NUMPAD9
	0x43: 0x6A, // Keypad * -> VK_MULTIPLY
	0x45: 0x6B, // Keypad + -> VK_ADD
	0x4E: 0x6D, // Keypad - -> VK_SUBTRACT
	0x41: 0x6E, // Keypad . -> VK_DECIMAL
	0x4B: 0x6F, // Keypad / -> VK_DIVIDE
	0x4C: 0x0D, // Keypad Enter -> VK_RETURN
	0x51: 0xBB, // Keypad = -> VK_OEM_PLUS
	0x47: 0x90, // Keypad Clear -> VK_NUMLOCK
}

var winVKToMac map[uint16]uint16

func init() {
	winVKToMac = make(map[uint16]uint16, len(macToWinVK)+24)
	for macKC, vk := range macToWinVK {
		winVKToMac[vk] = macKC
	}
	// Generic modifier aliases & canonical Return/= precedence
	winVKToMac[vkShift] = 0x38
	winVKToMac[vkControl] = 0x3B
	winVKToMac[vkMenu] = 0x3A
	winVKToMac[0x0D] = 0x24 // Return
	winVKToMac[0xBB] = 0x18 // =
	// Explicit right-hand Numpad -> macOS Keypad CGKeyCodes
	winVKToMac[0x60] = 0x52 // 0
	winVKToMac[0x61] = 0x53 // 1
	winVKToMac[0x62] = 0x54 // 2
	winVKToMac[0x63] = 0x55 // 3
	winVKToMac[0x64] = 0x56 // 4
	winVKToMac[0x65] = 0x57 // 5
	winVKToMac[0x66] = 0x58 // 6
	winVKToMac[0x67] = 0x59 // 7
	winVKToMac[0x68] = 0x5B // 8
	winVKToMac[0x69] = 0x5C // 9
	winVKToMac[0x6A] = 0x43 // *
	winVKToMac[0x6B] = 0x45 // +
	winVKToMac[0x6D] = 0x4E // -
	winVKToMac[0x6E] = 0x41 // .
	winVKToMac[0x6F] = 0x4B // /
}

type windowsEngine struct {
	mu           sync.Mutex
	handler      EventHandler
	running      bool
	hookThreadID uint32
	coverHwnd    uintptr
	coverActive  int32  // atomic 0/1: invisible cover window hiding hardware cursor
	remoteActive int32  // atomic 0/1: cursor currently controlling remote machine
	localMods    uint32 // atomic bitmask while controlling remote
	injMods      uint16 // modifiers held via standalone modifier injection
	injBtnMask   uint32 // atomic bitmask of held injected mouse buttons

	boundsMu sync.RWMutex
	bounds   ScreenBounds

	lastInit     bool
	lastX        int
	lastY        int
	anchorX      int
	anchorY      int
	savedX       int
	savedY       int
	escapeStreak int
}

var (
	winInstMu      sync.RWMutex
	winInst        *windowsEngine
	coverWndProcCB = syscall.NewCallback(winCoverWndProc)
	mouseHookCB    = syscall.NewCallback(winMouseHookProc)
	keyboardHookCB = syscall.NewCallback(winKeyboardHookProc)
)

func NewEngine() Engine {
	dpiCtx := ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (-4)
	procSetProcessDpiCtx.Call(dpiCtx)
	e := &windowsEngine{}
	e.refreshBounds()
	winInstMu.Lock()
	winInst = e
	winInstMu.Unlock()
	e.startCoverWindowThread()
	return e
}

func (e *windowsEngine) CheckPermissions() (bool, string) {
	return true, "Windows Win32 低级钩子与隐形遮罩窗引擎就绪（PerMonitorV2）"
}

func (e *windowsEngine) refreshBounds() {
	x, _, _ := procGetSystemMetrics.Call(smXVirtualScreen)
	y, _, _ := procGetSystemMetrics.Call(smYVirtualScreen)
	w, _, _ := procGetSystemMetrics.Call(smCXVirtualScreen)
	h, _, _ := procGetSystemMetrics.Call(smCYVirtualScreen)
	if int(w) <= 0 {
		w = 1920
	}
	if int(h) <= 0 {
		h = 1080
	}
	b := ScreenBounds{X: int(int32(x)), Y: int(int32(y)), W: int(int32(w)), H: int(int32(h))}
	e.boundsMu.Lock()
	e.bounds = b
	e.boundsMu.Unlock()
}

func (e *windowsEngine) cachedBounds() ScreenBounds {
	e.boundsMu.RLock()
	b := e.bounds
	e.boundsMu.RUnlock()
	if b.W <= 0 || b.H <= 0 {
		e.refreshBounds()
		e.boundsMu.RLock()
		b = e.bounds
		e.boundsMu.RUnlock()
	}
	return b
}

func (e *windowsEngine) GetScreenBounds() ScreenBounds {
	e.refreshBounds()
	return e.cachedBounds()
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func modBitForVK(vk uint16) uint32 {
	switch vk {
	case vkShift, vkLShift, vkRShift:
		return 1
	case vkControl, vkLControl, vkRControl:
		return 2
	case vkMenu, vkLMenu, vkRMenu:
		return 4
	case vkLWin, vkRWin:
		return 8
	default:
		return 0
	}
}

// startCoverWindowThread spawns a persistent lightweight message thread hosting a 64x64 invisible
// topmost layered cover window (alpha=1) that intercepts WM_SETCURSOR -> SetCursor(0) to genuinely
// hide the Windows hardware cursor on both Master (remote mode) and Slave (leave mode).
func (e *windowsEngine) startCoverWindowThread() {
	ready := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		hInst, _, _ := procGetModuleHandleW.Call(0)
		clsName, _ := syscall.UTF16PtrFromString("DeskflowGoCursorCover")
		wc := wndClassExW{
			CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			LpfnWndProc:   coverWndProcCB,
			HInstance:     hInst,
			LpszClassName: clsName,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

		exStyle := uintptr(wsExTopmost | wsExToolWindow | wsExLayered | wsExNoActivate)
		hwnd, _, _ := procCreateWindowExW.Call(
			exStyle,
			uintptr(unsafe.Pointer(clsName)),
			uintptr(unsafe.Pointer(clsName)),
			wsPopup,
			0, 0, 64, 64,
			0, 0, hInst, 0,
		)
		if hwnd != 0 {
			// Alpha=1 is visually invisible while still receiving WM_SETCURSOR hit-testing
			procSetLayeredWindowAttrs.Call(hwnd, 0, 1, lwaAlpha)
		}
		e.mu.Lock()
		e.coverHwnd = hwnd
		e.mu.Unlock()
		close(ready)

		var msg winMsg
		for {
			ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if int32(ret) <= 0 {
				break
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
		}
		if hwnd != 0 {
			procDestroyWindow.Call(hwnd)
		}
	}()
	<-ready
}

func winCoverWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	winInstMu.RLock()
	e := winInst
	winInstMu.RUnlock()

	switch msg {
	case wmSetCursor:
		if e != nil && atomic.LoadInt32(&e.coverActive) == 1 {
			procSetCursor.Call(0)
			return 1
		}
	case wmDisplayChange:
		if e != nil {
			e.refreshBounds()
		}
	case wmAppSetRemote:
		if e != nil {
			e.applyRemoteOnMsgThread(wParam != 0)
		}
		return 0
	case wmAppSetVis:
		if e != nil {
			e.applyCursorVisibleOnMsgThread(wParam != 0)
		}
		return 0
	case wmAppReanchor:
		if e != nil && atomic.LoadInt32(&e.remoteActive) == 1 {
			procSetCursorPos.Call(uintptr(int32(e.anchorX)), uintptr(int32(e.anchorY)))
		}
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func (e *windowsEngine) applyRemoteOnMsgThread(active bool) {
	b := e.cachedBounds()
	hwnd := e.coverHwnd
	if active {
		e.anchorX = b.X + b.W/2
		e.anchorY = b.Y + b.H/2
		e.escapeStreak = 0
		atomic.StoreInt32(&e.coverActive, 1)
		if hwnd != 0 {
			procSetWindowPos.Call(hwnd, hwndTopmost,
				uintptr(int32(e.anchorX-32)), uintptr(int32(e.anchorY-32)),
				64, 64, swpNoActivate|swpShowWindow)
		}
		procSetCursorPos.Call(uintptr(int32(e.anchorX)), uintptr(int32(e.anchorY)))
		atomic.StoreInt32(&e.remoteActive, 1)
	} else {
		atomic.StoreInt32(&e.remoteActive, 0)
		atomic.StoreUint32(&e.localMods, 0)
		atomic.StoreInt32(&e.coverActive, 0)
		if hwnd != 0 {
			procSetWindowPos.Call(hwnd, 0, 0, 0, 0, 0, swpNoActivate|swpHideWindow)
		}
		if e.savedX != 0 || e.savedY != 0 {
			e.lastX = e.savedX
			e.lastY = e.savedY
			e.lastInit = true
			procSetCursorPos.Call(uintptr(int32(e.savedX)), uintptr(int32(e.savedY)))
		}
	}
}

func (e *windowsEngine) applyCursorVisibleOnMsgThread(visible bool) {
	hwnd := e.coverHwnd
	if visible {
		atomic.StoreInt32(&e.coverActive, 0)
		if hwnd != 0 {
			procSetWindowPos.Call(hwnd, 0, 0, 0, 0, 0, swpNoActivate|swpHideWindow)
		}
		return
	}
	// Release any held mouse buttons on leave so Slave never gets stuck
	stuck := atomic.SwapUint32(&e.injBtnMask, 0)
	if stuck&1 != 0 {
		e.InjectMouseButton(1, false)
	}
	if stuck&2 != 0 {
		e.InjectMouseButton(2, false)
	}
	if stuck&4 != 0 {
		e.InjectMouseButton(3, false)
	}
	// Release any held modifier keys on leave so Windows IME never gets stuck with Ctrl/Alt/Shift down
	e.mu.Lock()
	stuckMods := e.injMods
	e.injMods = 0
	e.mu.Unlock()
	if stuckMods&1 != 0 {
		sendVK(vkLShift, false)
		sendVK(vkRShift, false)
	}
	if stuckMods&2 != 0 {
		sendVK(vkLControl, false)
		sendVK(vkRControl, false)
	}
	if stuckMods&4 != 0 {
		sendVK(vkLMenu, false)
		sendVK(vkRMenu, false)
	}
	if stuckMods&8 != 0 {
		sendVK(vkLWin, false)
		sendVK(vkRWin, false)
	}
	b := e.cachedBounds()
	px := b.X + b.W/2
	py := b.Y + b.H/2
	atomic.StoreInt32(&e.coverActive, 1)
	if hwnd != 0 {
		procSetWindowPos.Call(hwnd, hwndTopmost,
			uintptr(int32(px-32)), uintptr(int32(py-32)),
			64, 64, swpNoActivate|swpShowWindow)
	}
	procSetCursorPos.Call(uintptr(int32(px)), uintptr(int32(py)))
}

func winMouseHookProc(nCode int32, wParam uintptr, lParam uintptr) uintptr {
	if nCode < 0 {
		r, _, _ := procCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
		return r
	}
	winInstMu.RLock()
	e := winInst
	winInstMu.RUnlock()
	if e == nil {
		r, _, _ := procCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
		return r
	}

	ms := (*msllHookStruct)(*(*unsafe.Pointer)(unsafe.Pointer(&lParam)))
	if (ms.DwExtraInfo&0xFFFFFFFF) == dfWinExtraMagic || (ms.Flags&llmhfInjected) != 0 {
		r, _, _ := procCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
		return r
	}

	e.mu.Lock()
	h := e.handler
	hwnd := e.coverHwnd
	e.mu.Unlock()
	if h == nil {
		r, _, _ := procCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
		return r
	}

	switch uint32(wParam) {
	case wmMouseMove:
		b := e.cachedBounds()
		px, py := int(ms.Pt.X), int(ms.Pt.Y)

		if atomic.LoadInt32(&e.remoteActive) == 0 {
			if !e.lastInit {
				e.lastX = clampInt(px, b.X, b.X+b.W-1)
				e.lastY = clampInt(py, b.Y, b.Y+b.H-1)
				e.lastInit = true
				r, _, _ := procCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
				return r
			}
			dx := px - e.lastX
			dy := py - e.lastY
			e.lastX = clampInt(px, b.X, b.X+b.W-1)
			e.lastY = clampInt(py, b.Y, b.Y+b.H-1)

			if dx != 0 || dy != 0 {
				// Record safe inward return point BEFORE calling OnLocalMouseMove
				e.savedX = clampInt(e.lastX, b.X+6, b.X+b.W-7)
				e.savedY = clampInt(e.lastY, b.Y+6, b.Y+b.H-7)
				if h.OnLocalMouseMove(px, py, dx, dy, b) {
					return 1
				}
			}
		} else {
			// Dynamic baseline via GetCursorPos + UIPI escape circuit breaker
			var cur point
			procGetCursorPos.Call(uintptr(unsafe.Pointer(&cur)))
			if absInt(int(cur.X)-e.anchorX) > 24 || absInt(int(cur.Y)-e.anchorY) > 24 {
				e.escapeStreak++
				if e.escapeStreak >= 5 {
					// Elevated/UIPI window bypassed suppression: immediately fuse back to local to prevent dual cursors
					atomic.StoreInt32(&e.remoteActive, 0)
					if hwnd != 0 {
						procPostMessageW.Call(hwnd, wmAppSetRemote, 0, 0)
					}
					go h.OnLocalForceReturn()
					r, _, _ := procCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
					return r
				}
				if hwnd != 0 {
					procPostMessageW.Call(hwnd, wmAppReanchor, 0, 0)
				}
				return 1
			}
			e.escapeStreak = 0
			dx := px - int(cur.X)
			dy := py - int(cur.Y)
			if dx == 0 && dy == 0 {
				return 1
			}
			_ = h.OnLocalMouseMove(px, py, dx, dy, b)
			return 1
		}

	case wmLButtonDown:
		if atomic.LoadInt32(&e.remoteActive) != 0 && h.OnLocalMouseButton(1, true) {
			return 1
		}
	case wmLButtonUp:
		if atomic.LoadInt32(&e.remoteActive) != 0 && h.OnLocalMouseButton(1, false) {
			return 1
		}
	case wmRButtonDown:
		if atomic.LoadInt32(&e.remoteActive) != 0 && h.OnLocalMouseButton(2, true) {
			return 1
		}
	case wmRButtonUp:
		if atomic.LoadInt32(&e.remoteActive) != 0 && h.OnLocalMouseButton(2, false) {
			return 1
		}
	case wmMButtonDown:
		if atomic.LoadInt32(&e.remoteActive) != 0 && h.OnLocalMouseButton(3, true) {
			return 1
		}
	case wmMButtonUp:
		if atomic.LoadInt32(&e.remoteActive) != 0 && h.OnLocalMouseButton(3, false) {
			return 1
		}
	case wmMouseWheel:
		if atomic.LoadInt32(&e.remoteActive) != 0 {
			raw := int16(ms.MouseData >> 16)
			delta := int32(raw / 120)
			if delta == 0 && raw != 0 {
				if raw > 0 {
					delta = 1
				} else {
					delta = -1
				}
			}
			if h.OnLocalMouseWheel(0, delta) {
				return 1
			}
		}
	case wmMouseHWheel:
		if atomic.LoadInt32(&e.remoteActive) != 0 {
			raw := int16(ms.MouseData >> 16)
			delta := int32(raw / 120)
			if delta == 0 && raw != 0 {
				if raw > 0 {
					delta = 1
				} else {
					delta = -1
				}
			}
			if h.OnLocalMouseWheel(delta, 0) {
				return 1
			}
		}
	}

	r, _, _ := procCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
	return r
}

func winKeyboardHookProc(nCode int32, wParam uintptr, lParam uintptr) uintptr {
	if nCode < 0 {
		r, _, _ := procCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
		return r
	}
	winInstMu.RLock()
	e := winInst
	winInstMu.RUnlock()
	if e == nil || atomic.LoadInt32(&e.remoteActive) == 0 {
		r, _, _ := procCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
		return r
	}

	kb := (*kbdllHookStruct)(*(*unsafe.Pointer)(unsafe.Pointer(&lParam)))
	if (kb.DwExtraInfo&0xFFFFFFFF) == dfWinExtraMagic || (kb.Flags&llkhfInjected) != 0 {
		r, _, _ := procCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
		return r
	}

	down := uint32(wParam) == wmKeyDown || uint32(wParam) == wmSysKeyDown
	vk := uint16(kb.VkCode)

	curMods := atomic.LoadUint32(&e.localMods)
	if bit := modBitForVK(vk); bit != 0 {
		if down {
			curMods |= bit
		} else {
			curMods &^= bit
		}
		atomic.StoreUint32(&e.localMods, curMods)
	}

	// Emergency release: Ctrl + Alt + Esc immediately returns control to Windows
	if down && vk == vkEscape && (curMods&2 != 0) && (curMods&4 != 0) {
		atomic.StoreInt32(&e.remoteActive, 0)
		atomic.StoreUint32(&e.localMods, 0)
		e.mu.Lock()
		hh := e.handler
		hwnd := e.coverHwnd
		e.mu.Unlock()
		if hwnd != 0 {
			procPostMessageW.Call(hwnd, wmAppSetRemote, 0, 0)
		}
		if hh != nil {
			go hh.OnLocalForceReturn()
		}
		r, _, _ := procCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
		return r
	}

	e.mu.Lock()
	h := e.handler
	e.mu.Unlock()
	if h == nil {
		r, _, _ := procCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
		return r
	}

	kc := vk
	if mapped, ok := winVKToMac[vk]; ok {
		kc = mapped
	}
	if h.OnLocalKey(kc, uint16(curMods), down) {
		return 1
	}

	r, _, _ := procCallNextHookEx.Call(0, uintptr(nCode), wParam, lParam)
	return r
}

func (e *windowsEngine) StartCapture(handler EventHandler) error {
	e.refreshBounds()
	e.mu.Lock()
	e.handler = handler
	if e.running {
		e.mu.Unlock()
		return nil
	}
	e.running = true
	e.lastInit = false
	e.mu.Unlock()

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		sysqos.BoostHookThread()

		tid, _, _ := procGetCurrentThreadId.Call()
		e.mu.Lock()
		e.hookThreadID = uint32(tid)
		e.mu.Unlock()

		hMod, _, _ := procGetModuleHandleW.Call(0)
		hMouse, _, _ := procSetWindowsHookExW.Call(whMouseLL, mouseHookCB, hMod, 0)
		hKbd, _, _ := procSetWindowsHookExW.Call(whKeyboardLL, keyboardHookCB, hMod, 0)

		var msg winMsg
		for {
			ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if int32(ret) <= 0 {
				break
			}
		}

		if hMouse != 0 {
			procUnhookWindowsHookEx.Call(hMouse)
		}
		if hKbd != 0 {
			procUnhookWindowsHookEx.Call(hKbd)
		}

		atomic.StoreInt32(&e.remoteActive, 0)
		atomic.StoreUint32(&e.localMods, 0)
		e.mu.Lock()
		e.running = false
		e.hookThreadID = 0
		hwnd := e.coverHwnd
		e.mu.Unlock()
		if hwnd != 0 {
			procPostMessageW.Call(hwnd, wmAppSetRemote, 0, 0)
		}
	}()

	return nil
}

func (e *windowsEngine) StopCapture() {
	atomic.StoreInt32(&e.remoteActive, 0)
	atomic.StoreUint32(&e.localMods, 0)
	e.mu.Lock()
	tid := e.hookThreadID
	hwnd := e.coverHwnd
	e.handler = nil
	e.mu.Unlock()
	if hwnd != 0 {
		procPostMessageW.Call(hwnd, wmAppSetRemote, 0, 0)
	}
	if tid != 0 {
		procPostThreadMessageW.Call(uintptr(tid), wmQuit, 0, 0)
	}
}

func (e *windowsEngine) SetCursorVisible(visible bool) {
	e.mu.Lock()
	hwnd := e.coverHwnd
	e.mu.Unlock()
	if hwnd != 0 {
		v := uintptr(0)
		if visible {
			v = 1
		}
		procPostMessageW.Call(hwnd, wmAppSetVis, v, 0)
	}
}

func (e *windowsEngine) SetRemoteActive(active bool) {
	e.mu.Lock()
	hwnd := e.coverHwnd
	e.mu.Unlock()
	if !active {
		atomic.StoreInt32(&e.remoteActive, 0)
		atomic.StoreUint32(&e.localMods, 0)
	}
	if hwnd != 0 {
		v := uintptr(0)
		if active {
			v = 1
		}
		procPostMessageW.Call(hwnd, wmAppSetRemote, v, 0)
	}
}

func (e *windowsEngine) InjectMouseMove(normX, normY float64) {
	if normX < 0 {
		normX = 0
	} else if normX > 1 {
		normX = 1
	}
	if normY < 0 {
		normY = 0
	} else if normY > 1 {
		normY = 1
	}
	in := winInput{
		Type: inputMouse,
		Mi: mouseInput{
			DX:          int32(normX * 65535),
			DY:          int32(normY * 65535),
			DwFlags:     mouseEventfMove | mouseEventfAbsolute | mouseEventfVirtualDesk,
			DwExtraInfo: dfWinExtraMagic,
		},
	}
	procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
}

func (e *windowsEngine) InjectMouseButton(button uint8, down bool) {
	var bit uint32 = 4
	if button == 1 {
		bit = 1
	} else if button == 2 {
		bit = 2
	}
	if down {
		for {
			cur := atomic.LoadUint32(&e.injBtnMask)
			if atomic.CompareAndSwapUint32(&e.injBtnMask, cur, cur|bit) {
				break
			}
		}
	} else {
		for {
			cur := atomic.LoadUint32(&e.injBtnMask)
			if atomic.CompareAndSwapUint32(&e.injBtnMask, cur, cur&^bit) {
				break
			}
		}
	}
	var flags uint32
	switch button {
	case 1:
		if down {
			flags = mouseEventfLeftDown
		} else {
			flags = mouseEventfLeftUp
		}
	case 2:
		if down {
			flags = mouseEventfRightDown
		} else {
			flags = mouseEventfRightUp
		}
	default:
		if down {
			flags = mouseEventfMiddleDown
		} else {
			flags = mouseEventfMiddleUp
		}
	}
	in := winInput{
		Type: inputMouse,
		Mi:   mouseInput{DwFlags: flags, DwExtraInfo: dfWinExtraMagic},
	}
	procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
}

func (e *windowsEngine) InjectMouseWheel(dx, dy int32) {
	if dy != 0 {
		in := winInput{
			Type: inputMouse,
			Mi:   mouseInput{MouseData: uint32(dy * 120), DwFlags: mouseEventfWheel, DwExtraInfo: dfWinExtraMagic},
		}
		procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
	}
	if dx != 0 {
		in := winInput{
			Type: inputMouse,
			Mi:   mouseInput{MouseData: uint32(dx * 120), DwFlags: mouseEventfHWheel, DwExtraInfo: dfWinExtraMagic},
		}
		procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
	}
}

func isExtendedVK(vk uint16) bool {
	switch vk {
	case 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x2D, 0x2E,
		vkRControl, vkRMenu, vkLWin, vkRWin:
		return true
	}
	return false
}

func sendVK(vk uint16, down bool) {
	scan, _, _ := procMapVirtualKeyW.Call(uintptr(vk), 0)
	var flags uint32
	if isExtendedVK(vk) {
		flags |= keyEventfExtendedKey
	}
	if !down {
		flags |= keyEventfKeyUp
	}
	in := winKeyInput{
		Type: inputKeyboard,
		Ki:   keybdInput{WVk: vk, WScan: uint16(scan), DwFlags: flags, DwExtraInfo: dfWinExtraMagic},
	}
	procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
}

func (e *windowsEngine) InjectKey(keyCode uint16, modifiers uint16, down bool) {
	vk := keyCode
	if mapped, ok := macToWinVK[keyCode]; ok {
		vk = mapped
	}

	if bit := modBitForVK(vk); bit != 0 {
		e.mu.Lock()
		if down {
			e.injMods |= uint16(bit)
		} else {
			e.injMods &^= uint16(bit)
		}
		e.mu.Unlock()
		sendVK(vk, down)
		return
	}
	if vk == vkCapital {
		sendVK(vk, down)
		return
	}

	e.mu.Lock()
	held := e.injMods
	e.mu.Unlock()

	needShift := (modifiers&1 != 0) && (held&1 == 0)
	needCtrl := (modifiers&2 != 0) && (held&2 == 0)
	needAlt := (modifiers&4 != 0) && (held&4 == 0)
	needWin := (modifiers&8 != 0) && (held&8 == 0)

	if down {
		if needShift {
			sendVK(vkLShift, true)
		}
		if needCtrl {
			sendVK(vkLControl, true)
		}
		if needAlt {
			sendVK(vkLMenu, true)
		}
		if needWin {
			sendVK(vkLWin, true)
		}
		sendVK(vk, true)
	} else {
		sendVK(vk, false)
		if needWin {
			sendVK(vkLWin, false)
		}
		if needAlt {
			sendVK(vkLMenu, false)
		}
		if needCtrl {
			sendVK(vkLControl, false)
		}
		if needShift {
			sendVK(vkLShift, false)
		}
	}
}
