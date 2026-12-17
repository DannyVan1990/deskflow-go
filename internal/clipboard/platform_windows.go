//go:build windows

package clipboard

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/png"
	"runtime"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	user32                     = syscall.NewLazyDLL("user32.dll")
	kernel32                   = syscall.NewLazyDLL("kernel32.dll")
	procOpenClipboard          = user32.NewProc("OpenClipboard")
	procCloseClipboard         = user32.NewProc("CloseClipboard")
	procEmptyClipboard         = user32.NewProc("EmptyClipboard")
	procGetClipboardData       = user32.NewProc("GetClipboardData")
	procSetClipboardData       = user32.NewProc("SetClipboardData")
	procIsClipboardFormatAvail = user32.NewProc("IsClipboardFormatAvailable")
	procRegisterClipboardFmtW  = user32.NewProc("RegisterClipboardFormatW")
	procGetClipboardSeqNum     = user32.NewProc("GetClipboardSequenceNumber")
	procCreateWindowExW        = user32.NewProc("CreateWindowExW")
	procGetModuleHandleW       = kernel32.NewProc("GetModuleHandleW")

	procGlobalAlloc  = kernel32.NewProc("GlobalAlloc")
	procGlobalLock   = kernel32.NewProc("GlobalLock")
	procGlobalUnlock = kernel32.NewProc("GlobalUnlock")
	procGlobalSize   = kernel32.NewProc("GlobalSize")
	procGlobalFree   = kernel32.NewProc("GlobalFree")
)

const (
	cfUnicodeText = 13
	cfDIB         = 8
	cfHDROP       = 15
	gmemMoveable  = 0x0002
)

var cfPNG uintptr

func init() {
	name, _ := syscall.UTF16PtrFromString("PNG")
	r, _, _ := procRegisterClipboardFmtW.Call(uintptr(unsafe.Pointer(name)))
	cfPNG = r
}

func platformChangeCount() int64 {
	r, _, _ := procGetClipboardSeqNum.Call()
	return int64(r)
}

type clipTask struct {
	fn   func()
	done chan struct{}
}

var (
	clipQueue = make(chan clipTask, 32)
	clipHwnd  uintptr
)

func init() {
	ready := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		cls, _ := syscall.UTF16PtrFromString("STATIC")
		hInst, _, _ := procGetModuleHandleW.Call(0)
		const hwndMessage = ^uintptr(2) // (HWND)-3
		hwnd, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(cls)), 0, 0, 0, 0, 0, 0, hwndMessage, 0, hInst, 0)
		clipHwnd = hwnd
		close(ready)
		for t := range clipQueue {
			t.fn()
			close(t.done)
		}
	}()
	<-ready
}

func runOnClipThread(fn func()) {
	done := make(chan struct{})
	clipQueue <- clipTask{fn: fn, done: done}
	<-done
}

func openClipboardWithRetry() bool {
	// Always pass a real HWND_MESSAGE window so EmptyClipboard/SetClipboardData never fail on Windows 10/11
	for i := 0; i < 15; i++ {
		r, _, _ := procOpenClipboard.Call(clipHwnd)
		if r != 0 {
			return true
		}
		time.Sleep(15 * time.Millisecond)
	}
	return false
}

func ReadPlatform(allowPNG bool, maxBytes int) (Item, bool, error) {
	var res Item
	var ok bool
	var err error
	runOnClipThread(func() {
		res, ok, err = readPlatformLocked(allowPNG, maxBytes)
	})
	return res, ok, err
}

func readPlatformLocked(allowPNG bool, maxBytes int) (Item, bool, error) {
	if !openClipboardWithRetry() {
		return Item{}, false, errors.New("OpenClipboard busy")
	}
	defer procCloseClipboard.Call()

	// 1. Check CF_HDROP (copied files)
	if isAvail(cfHDROP) {
		if raw := readHandleBytes(cfHDROP, maxBytes); len(raw) > 20 {
			paths := parseDropFiles(raw)
			if len(paths) > 0 {
				return Item{Format: FormatFiles, Data: EncodeFiles(paths)}, true, nil
			}
		}
	}

	// 2. Plain UTF-16 text (checked before image formats so Excel/Word/WeChat text doesn't turn into a bitmap)
	if isAvail(cfUnicodeText) {
		if raw := readHandleBytes(cfUnicodeText, maxBytes); len(raw) >= 2 {
			text := utf16BytesToString(raw)
			if text != "" {
				return Item{Format: FormatText, Data: []byte(text)}, true, nil
			}
		}
	}

	// 3. Pure screenshot PNG format
	if allowPNG && cfPNG != 0 && isAvail(cfPNG) {
		if raw := readHandleBytes(cfPNG, maxBytes); len(raw) > 0 {
			return Item{Format: FormatPNG, Data: raw}, true, nil
		}
	}

	// 4. Fallback: pure screenshot CF_DIB -> encode to lossless PNG
	if allowPNG && isAvail(cfDIB) {
		if dib := readHandleBytes(cfDIB, maxBytes*2); len(dib) >= 40 {
			if pngBytes, err := dibToPNG(dib); err == nil && len(pngBytes) <= maxBytes {
				return Item{Format: FormatPNG, Data: pngBytes}, true, nil
			}
		}
	}
	return Item{}, false, nil
}

func WritePlatform(item Item) error {
	var err error
	runOnClipThread(func() {
		err = writePlatformLocked(item)
	})
	return err
}

func writePlatformLocked(item Item) error {
	if !openClipboardWithRetry() {
		return errors.New("OpenClipboard busy")
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()

	switch item.Format {
	case FormatText:
		u16 := utf16.Encode([]rune(string(item.Data) + "\x00"))
		buf := make([]byte, len(u16)*2)
		for i, v := range u16 {
			binary.LittleEndian.PutUint16(buf[i*2:], v)
		}
		return setHandleBytes(cfUnicodeText, buf)

	case FormatPNG:
		var pngErr, dibErr error
		if cfPNG != 0 {
			pngErr = setHandleBytes(cfPNG, item.Data)
		} else {
			pngErr = errors.New("PNG clipboard format unavailable")
		}
		// Also write CF_DIB for legacy Win32 apps
		if dib, err := pngToDIB(item.Data); err == nil {
			dibErr = setHandleBytes(cfDIB, dib)
		} else {
			dibErr = err
		}
		if pngErr != nil && dibErr != nil {
			return pngErr
		}
		return nil

	case FormatFiles:
		paths, err := DecodeFiles(item.Data)
		if err != nil || len(paths) == 0 {
			return errors.New("empty file list")
		}
		buf := buildDropFiles(paths)
		return setHandleBytes(cfHDROP, buf)
	default:
		return errors.New("unsupported format")
	}
}

func isAvail(fmtID uintptr) bool {
	r, _, _ := procIsClipboardFormatAvail.Call(fmtID)
	return r != 0
}

func readHandleBytes(fmtID uintptr, maxBytes int) []byte {
	h, _, _ := procGetClipboardData.Call(fmtID)
	if h == 0 {
		return nil
	}
	sz, _, _ := procGlobalSize.Call(h)
	if sz == 0 || int(sz) > maxBytes {
		return nil
	}
	ptr, _, _ := procGlobalLock.Call(h)
	if ptr == 0 {
		return nil
	}
	defer procGlobalUnlock.Call(h)
	out := make([]byte, sz)
	copy(out, unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&ptr))), sz))
	return out
}

func setHandleBytes(fmtID uintptr, data []byte) error {
	h, _, _ := procGlobalAlloc.Call(gmemMoveable, uintptr(len(data)))
	if h == 0 {
		return errors.New("GlobalAlloc failed")
	}
	ptr, _, _ := procGlobalLock.Call(h)
	if ptr == 0 {
		procGlobalFree.Call(h)
		return errors.New("GlobalLock failed")
	}
	copy(unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&ptr))), len(data)), data)
	procGlobalUnlock.Call(h)
	r, _, _ := procSetClipboardData.Call(fmtID, h)
	if r == 0 {
		procGlobalFree.Call(h)
		return errors.New("SetClipboardData failed")
	}
	return nil
}

func utf16BytesToString(b []byte) string {
	n := len(b) / 2
	u16 := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		v := binary.LittleEndian.Uint16(b[i*2:])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	return string(utf16.Decode(u16))
}

func parseDropFiles(raw []byte) []string {
	if len(raw) < 20 {
		return nil
	}
	offset := binary.LittleEndian.Uint32(raw[0:4])
	wide := binary.LittleEndian.Uint32(raw[16:20]) != 0
	if int(offset) >= len(raw) {
		return nil
	}
	body := raw[offset:]
	var paths []string
	if wide {
		var cur []uint16
		for i := 0; i+1 < len(body); i += 2 {
			v := binary.LittleEndian.Uint16(body[i:])
			if v == 0 {
				if len(cur) == 0 {
					break
				}
				paths = append(paths, string(utf16.Decode(cur)))
				cur = cur[:0]
			} else {
				cur = append(cur, v)
			}
		}
	}
	return paths
}

func buildDropFiles(paths []string) []byte {
	var buf bytes.Buffer
	// DROPFILES header (20 bytes): pFiles=20, pt=(0,0), fNC=0, fWide=1
	var hdr [20]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 20)
	binary.LittleEndian.PutUint32(hdr[16:20], 1)
	buf.Write(hdr[:])
	for _, p := range paths {
		u16 := utf16.Encode([]rune(p))
		for _, v := range u16 {
			_ = binary.Write(&buf, binary.LittleEndian, v)
		}
		_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	}
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	return buf.Bytes()
}

func dibToPNG(dib []byte) ([]byte, error) {
	if len(dib) < 40 {
		return nil, errors.New("dib too short")
	}
	hdrSize := int(binary.LittleEndian.Uint32(dib[0:4]))
	w := int(int32(binary.LittleEndian.Uint32(dib[4:8])))
	hRaw := int(int32(binary.LittleEndian.Uint32(dib[8:12])))
	bpp := int(binary.LittleEndian.Uint16(dib[14:16]))
	comp := binary.LittleEndian.Uint32(dib[16:20])
	if w <= 0 || hRaw == 0 || (bpp != 24 && bpp != 32) || (comp != 0 && comp != 3) {
		return nil, errors.New("unsupported dib format")
	}
	topDown := hRaw < 0
	h := hRaw
	if topDown {
		h = -hRaw
	}
	pixOff := hdrSize
	if comp == 3 && hdrSize == 40 {
		pixOff += 12
	}
	stride := ((w*bpp + 31) / 32) * 4
	if pixOff+stride*h > len(dib) {
		return nil, errors.New("truncated dib pixels")
	}
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		srcY := h - 1 - y
		if topDown {
			srcY = y
		}
		row := dib[pixOff+srcY*stride:]
		for x := 0; x < w; x++ {
			off := x * (bpp / 8)
			b, g, r := row[off], row[off+1], row[off+2]
			a := byte(255)
			if bpp == 32 {
				a = row[off+3]
				if a == 0 {
					a = 255
				}
			}
			dst := y*img.Stride + x*4
			img.Pix[dst] = r
			img.Pix[dst+1] = g
			img.Pix[dst+2] = b
			img.Pix[dst+3] = a
		}
	}
	var out bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestSpeed}
	if err := enc.Encode(&out, img); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func pngToDIB(pngBytes []byte) ([]byte, error) {
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		return nil, err
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	stride := w * 4
	out := make([]byte, 40+stride*h)
	binary.LittleEndian.PutUint32(out[0:4], 40)
	binary.LittleEndian.PutUint32(out[4:8], uint32(int32(w)))
	binary.LittleEndian.PutUint32(out[8:12], uint32(int32(h)))
	binary.LittleEndian.PutUint16(out[12:14], 1)
	binary.LittleEndian.PutUint16(out[14:16], 32)
	binary.LittleEndian.PutUint32(out[16:20], 0)
	binary.LittleEndian.PutUint32(out[20:24], uint32(stride*h))
	for y := 0; y < h; y++ {
		dstRow := out[40+(h-1-y)*stride:]
		for x := 0; x < w; x++ {
			r, g, bl, a := img.At(b.Min.X+x, b.Min.Y+y).RGBA()
			dstRow[x*4+0] = byte(bl >> 8)
			dstRow[x*4+1] = byte(g >> 8)
			dstRow[x*4+2] = byte(r >> 8)
			dstRow[x*4+3] = byte(a >> 8)
		}
	}
	return out, nil
}
