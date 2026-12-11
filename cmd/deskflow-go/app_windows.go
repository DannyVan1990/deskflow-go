//go:build windows

package main

import (
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"deskflow-go/internal/config"
	"deskflow-go/internal/core"
	"deskflow-go/internal/ui"

	"github.com/jchv/go-webview2"
)

var (
	u32                      = syscall.NewLazyDLL("user32.dll")
	k32                      = syscall.NewLazyDLL("kernel32.dll")
	s32                      = syscall.NewLazyDLL("shell32.dll")
	dwmapi                   = syscall.NewLazyDLL("dwmapi.dll")
	procRegisterClassExW     = u32.NewProc("RegisterClassExW")
	procCreateWindowExW      = u32.NewProc("CreateWindowExW")
	procDefWindowProcW       = u32.NewProc("DefWindowProcW")
	procDestroyWindow        = u32.NewProc("DestroyWindow")
	procGetMessageW          = u32.NewProc("GetMessageW")
	procTranslateMessage     = u32.NewProc("TranslateMessage")
	procDispatchMessageW     = u32.NewProc("DispatchMessageW")
	procPostQuitMessage      = u32.NewProc("PostQuitMessage")
	procPostMessageW         = u32.NewProc("PostMessageW")
	procSendMessageW         = u32.NewProc("SendMessageW")
	procCreatePopupMenu      = u32.NewProc("CreatePopupMenu")
	procAppendMenuW          = u32.NewProc("AppendMenuW")
	procTrackPopupMenu       = u32.NewProc("TrackPopupMenu")
	procDestroyMenu          = u32.NewProc("DestroyMenu")
	procGetCursorPosWin      = u32.NewProc("GetCursorPos")
	procSetForegroundWindow  = u32.NewProc("SetForegroundWindow")
	procShowWindow           = u32.NewProc("ShowWindow")
	procCreateIconFromResEx  = u32.NewProc("CreateIconFromResourceEx")
	procLoadIconW            = u32.NewProc("LoadIconW")
	procGetModuleHandleWWin  = k32.NewProc("GetModuleHandleW")
	procShellNotifyIconW     = s32.NewProc("Shell_NotifyIconW")
	procDwmSetWindowAttr     = dwmapi.NewProc("DwmSetWindowAttribute")
)

const (
	wmDestroy     = 0x0002
	wmCommand     = 0x0111
	wmSetIcon     = 0x0080
	wmAppTray     = 0x8000 + 1
	wmLButtonUp   = 0x0202
	wmRButtonUp   = 0x0205
	wmLButtonDbl  = 0x0203

	iconSmall = 0
	iconBig   = 1

	nimAdd    = 0x00000000
	nimDelete = 0x00000002
	nifMsg    = 0x00000001
	nifIcon   = 0x00000002
	nifTip    = 0x00000004

	mfString    = 0x00000000
	mfSeparator = 0x00000800
	tpmBottom   = 0x0020
	tpmRightBtn = 0x0002
	swRestore   = 9

	idMenuOpen     = 1001
	idMenuSettings = 1002
	idMenuQuit     = 1003
)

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

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
}

type winPoint struct {
	X int32
	Y int32
}

type winLoopMsg struct {
	Hwnd    uintptr
	Message uint32
	_pad1   uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
	_pad2   uint32
}

type winDesktopApp struct {
	url    string
	engine *core.Engine
	hIcon  uintptr

	mu        sync.Mutex
	activeWV  webview2.WebView
	activeWnd uintptr
	trayWnd   uintptr
	quitOnce  sync.Once
}

var (
	globalWinApp *winDesktopApp
	trayWndProc  = syscall.NewCallback(winTrayProc)
)

func createPNGIcon(pngBytes []byte, size int32) uintptr {
	if len(pngBytes) == 0 {
		return 0
	}
	h, _, _ := procCreateIconFromResEx.Call(
		uintptr(unsafe.Pointer(&pngBytes[0])),
		uintptr(len(pngBytes)),
		1,          // TRUE = icon
		0x00030000, // version
		uintptr(size),
		uintptr(size),
		0,
	)
	return h
}

func applyDwmDarkMode(hwnd uintptr, dark bool) {
	if hwnd == 0 || procDwmSetWindowAttr.Find() != nil {
		return
	}
	var val int32
	if dark {
		val = 1
	}
	// DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Win11 / Win10 20H1+), fallback 19 (older Win10)
	procDwmSetWindowAttr.Call(hwnd, 20, uintptr(unsafe.Pointer(&val)), unsafe.Sizeof(val))
	procDwmSetWindowAttr.Call(hwnd, 19, uintptr(unsafe.Pointer(&val)), unsafe.Sizeof(val))
}

func (a *winDesktopApp) openCard(openSettings bool) {
	a.mu.Lock()
	if a.activeWV != nil {
		wv := a.activeWV
		hwnd := a.activeWnd
		a.mu.Unlock()
		if hwnd != 0 {
			procShowWindow.Call(hwnd, swRestore)
			procSetForegroundWindow.Call(hwnd)
		}
		if openSettings {
			wv.Dispatch(func() { wv.Eval("if(window.openSettingsView) window.openSettingsView();") })
		} else {
			wv.Dispatch(func() { wv.Eval("if(window.openHomeView) window.openHomeView();") })
		}
		return
	}
	a.mu.Unlock()

	// Spawn on-demand native WebView2 window; closing it destroys WebView2 and frees all UI RAM!
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		dataPath := filepath.Join(config.DefaultDir(), "webview2-data")
		w := webview2.NewWithOptions(webview2.WebViewOptions{
			Debug:     false,
			AutoFocus: true,
			DataPath:  dataPath,
			WindowOptions: webview2.WindowOptions{
				Title:  "Deskflow-Go v" + core.AppVersion,
				Width:  408,
				Height: 616,
				Center: true,
			},
		})
		if w == nil {
			a.engine.Logger().Warn("WebView2 初始化失败，请确认系统已安装 Microsoft Edge WebView2 Runtime")
			return
		}

		hwnd := uintptr(w.Window())
		if a.hIcon != 0 && hwnd != 0 {
			procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, a.hIcon)
			procSendMessageW.Call(hwnd, wmSetIcon, iconBig, a.hIcon)
		}
		applyDwmDarkMode(hwnd, a.engine.Config().Theme != "light")

		_ = w.Bind("setNativeTheme", func(theme string) {
			w.Dispatch(func() {
				applyDwmDarkMode(hwnd, theme != "light")
			})
		})

		a.mu.Lock()
		a.activeWV = w
		a.activeWnd = hwnd
		a.mu.Unlock()

		targetURL := a.url
		if openSettings {
			targetURL += "#settings"
		}
		w.Navigate(targetURL)
		w.Run()

		a.mu.Lock()
		if a.activeWV == w {
			a.activeWV = nil
			a.activeWnd = 0
		}
		a.mu.Unlock()
		w.Destroy()
	}()
}

func (a *winDesktopApp) quit() {
	a.quitOnce.Do(func() {
		a.mu.Lock()
		wv := a.activeWV
		tray := a.trayWnd
		a.mu.Unlock()
		if wv != nil {
			wv.Terminate()
		}
		if tray != 0 {
			procPostMessageW.Call(tray, wmDestroy, 0, 0)
		}
	})
}

func winTrayProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	a := globalWinApp
	switch msg {
	case wmAppTray:
		switch uint32(lParam) {
		case wmLButtonUp, wmLButtonDbl:
			if a != nil {
				a.openCard(false)
			}
			return 0
		case wmRButtonUp:
			hMenu, _, _ := procCreatePopupMenu.Call()
			if hMenu != 0 {
				tOpen, _ := syscall.UTF16PtrFromString("打开 Deskflow-Go 卡片")
				tSet, _ := syscall.UTF16PtrFromString("设置（剪贴板 / 键位 / 外观）")
				tQuit, _ := syscall.UTF16PtrFromString("退出 Deskflow-Go")
				procAppendMenuW.Call(hMenu, mfString, idMenuOpen, uintptr(unsafe.Pointer(tOpen)))
				procAppendMenuW.Call(hMenu, mfString, idMenuSettings, uintptr(unsafe.Pointer(tSet)))
				procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
				procAppendMenuW.Call(hMenu, mfString, idMenuQuit, uintptr(unsafe.Pointer(tQuit)))

				var pt winPoint
				procGetCursorPosWin.Call(uintptr(unsafe.Pointer(&pt)))
				procSetForegroundWindow.Call(hwnd)
				procTrackPopupMenu.Call(hMenu, tpmBottom|tpmRightBtn, uintptr(pt.X), uintptr(pt.Y), 0, hwnd, 0)
				procDestroyMenu.Call(hMenu)
			}
			return 0
		}
	case wmCommand:
		cmd := uint16(wParam & 0xFFFF)
		if a != nil {
			switch cmd {
			case idMenuOpen:
				a.openCard(false)
			case idMenuSettings:
				a.openCard(true)
			case idMenuQuit:
				a.quit()
			}
		}
		return 0
	case wmDestroy:
		if a != nil {
			var nid notifyIconDataW
			nid.CbSize = uint32(unsafe.Sizeof(nid))
			nid.HWnd = hwnd
			nid.UID = 1
			procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
		}
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func runDesktopApp(url string, engine *core.Engine, showWindow bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hIcon := createPNGIcon(ui.FaviconPNG(), 32)
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, 32512) // IDI_APPLICATION fallback
	}

	app := &winDesktopApp{
		url:    url,
		engine: engine,
		hIcon:  hIcon,
	}
	globalWinApp = app
	engine.SetOnPairingWake(func() {
		app.openCard(false)
	})

	hInst, _, _ := procGetModuleHandleWWin.Call(0)
	clsName, _ := syscall.UTF16PtrFromString("DeskflowGoTrayClass")
	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		LpfnWndProc:   trayWndProc,
		HInstance:     hInst,
		LpszClassName: clsName,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(clsName)),
		0, 0, 0, 0, 0, 0, 0, hInst, 0,
	)
	app.trayWnd = hwnd

	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = hwnd
	nid.UID = 1
	nid.UFlags = nifMsg | nifIcon | nifTip
	nid.UCallbackMessage = wmAppTray
	nid.HIcon = hIcon
	tip := syscall.StringToUTF16("Deskflow-Go v" + core.AppVersion + "（点击打开）")
	copy(nid.SzTip[:], tip)
	procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))

	if showWindow {
		app.openCard(false)
	}

	var msg winLoopMsg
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
	engine.Stop()
}
