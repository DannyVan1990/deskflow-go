//go:build darwin && cgo

package input

/*
#cgo CFLAGS: -Wno-deprecated-declarations
#cgo LDFLAGS: -framework ApplicationServices -framework CoreGraphics -framework CoreFoundation
#include <ApplicationServices/ApplicationServices.h>
#include <CoreGraphics/CoreGraphics.h>
#include <dlfcn.h>
#include <math.h>
#include <stdatomic.h>
#include <sys/time.h>

#define DF_DARWIN_MAGIC 0x44464731LL // "DFG1"

extern int goDarwinOnMouseMove(int x, int y, int dx, int dy, int sx, int sy, int sw, int sh);
extern int goDarwinOnMouseButton(int button, int down);
extern int goDarwinOnMouseWheel(int dx, int dy);
extern int goDarwinOnKey(int keycode, int mods, int down);
extern void goDarwinEmergencyRelease(void);


static CFMachPortRef g_tap = NULL;
static CFMachPortRef g_scroll_hid_tap = NULL;
static CFRunLoopRef g_loop = NULL;
static atomic_int g_mos_running = 0;

static void df_darwin_set_mos_running(int running) {
    atomic_store(&g_mos_running, running ? 1 : 0);
}
static CGEventSourceRef g_kbd_src = NULL;
static CGEventSourceRef g_mouse_src = NULL;
static atomic_int g_remote_active = 0;
static atomic_int g_cursor_hidden = 0;
static int g_sx = 0, g_sy = 0, g_sw = 1920, g_sh = 1080;

static double g_saved_x = 0.0, g_saved_y = 0.0;
static atomic_int g_has_saved = 0;

static atomic_int g_inj_btn_mask = 0; // bit0=left, bit1=right, bit2=middle
static double g_inj_x = 400.0, g_inj_y = 300.0;
static double g_last_click_x = 0.0, g_last_click_y = 0.0;
static long long g_last_click_ms = 0;
static int g_click_count = 1;
static int64_t g_mouse_event_num = 0;
static CGEventFlags g_inj_mod_flags = 0;
static CGEventFlags g_inj_dev_flags = 0;

static long long now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000LL + tv.tv_usec / 1000LL;
}

static void df_darwin_init_source(void) {
    if (!g_kbd_src) {
        // Keyboard uses Private state + kCGSessionEventTap so injected keys never corrupt the physical keyboard's modifier/IME state
        g_kbd_src = CGEventSourceCreate(kCGEventSourceStatePrivate);
        if (g_kbd_src) {
            CGEventSourceSetUserData(g_kbd_src, DF_DARWIN_MAGIC);
            CGEventSourceSetLocalEventsSuppressionInterval(g_kbd_src, 0.0);
        }
    }
    if (!g_mouse_src) {
        // Mouse uses HIDSystemState so macOS WindowServer treats injected clicks as foreground-activating pointer events
        g_mouse_src = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
        if (g_mouse_src) {
            CGEventSourceSetUserData(g_mouse_src, DF_DARWIN_MAGIC);
            CGEventSourceSetLocalEventsSuppressionInterval(g_mouse_src, 0.0);
        }
    }
}

static void df_darwin_enable_bg_cursor(void) {
    typedef int (*CGSDefaultConnFn)(void);
    typedef int (*CGSSetConnPropFn)(int, int, CFStringRef, CFTypeRef);
    CGSDefaultConnFn getConn = (CGSDefaultConnFn)dlsym(RTLD_DEFAULT, "_CGSDefaultConnection");
    CGSSetConnPropFn setProp = (CGSSetConnPropFn)dlsym(RTLD_DEFAULT, "CGSSetConnectionProperty");
    if (getConn && setProp) {
        int cid = getConn();
        CFStringRef key = CFSTR("SetsCursorInBackground");
        setProp(cid, cid, key, kCFBooleanTrue);
    }
}

static void df_darwin_set_cursor_visible(int visible) {
    df_darwin_init_source();
    df_darwin_enable_bg_cursor();
    if (visible) {
        atomic_store(&g_inj_btn_mask, 0);
        g_inj_mod_flags = 0;
        g_inj_dev_flags = 0;
        if (atomic_exchange(&g_cursor_hidden, 0) == 1) {
            CGDisplayShowCursor(CGMainDisplayID());
        }
    } else {
        int stuck = atomic_exchange(&g_inj_btn_mask, 0);
        if (stuck) {
            CGPoint pt = CGPointMake(g_inj_x, g_inj_y);
            if (stuck & 1) {
                CGEventRef u = CGEventCreateMouseEvent(g_mouse_src, kCGEventLeftMouseUp, pt, kCGMouseButtonLeft);
                if (u) {
                    CGEventSetIntegerValueField(u, kCGEventSourceUserData, DF_DARWIN_MAGIC);
                    CGEventSetFlags(u, 0);
                    CGEventPost(kCGHIDEventTap, u);
                    CFRelease(u);
                }
            }
            if (stuck & 2) {
                CGEventRef u = CGEventCreateMouseEvent(g_mouse_src, kCGEventRightMouseUp, pt, kCGMouseButtonRight);
                if (u) {
                    CGEventSetIntegerValueField(u, kCGEventSourceUserData, DF_DARWIN_MAGIC);
                    CGEventSetFlags(u, 0);
                    CGEventPost(kCGHIDEventTap, u);
                    CFRelease(u);
                }
            }
            if (stuck & 4) {
                CGEventRef u = CGEventCreateMouseEvent(g_mouse_src, kCGEventOtherMouseUp, pt, kCGMouseButtonCenter);
                if (u) {
                    CGEventSetIntegerValueField(u, kCGEventSourceUserData, DF_DARWIN_MAGIC);
                    CGEventSetFlags(u, 0);
                    CGEventPost(kCGHIDEventTap, u);
                    CFRelease(u);
                }
            }
        }
        if (g_inj_mod_flags != 0 || g_inj_dev_flags != 0) {
            g_inj_mod_flags = 0;
            g_inj_dev_flags = 0;
            CGEventRef mr = CGEventCreateKeyboardEvent(g_kbd_src, (CGKeyCode)56, false);
            if (mr) {
                CGEventSetIntegerValueField(mr, kCGEventSourceUserData, DF_DARWIN_MAGIC);
                CGEventSetType(mr, kCGEventFlagsChanged);
                CGEventSetFlags(mr, 0);
                CGEventPost(kCGSessionEventTap, mr);
                CFRelease(mr);
            }
        }
        if (atomic_exchange(&g_cursor_hidden, 1) == 0) {
            CGDisplayHideCursor(CGMainDisplayID());
        }
    }
}

static int df_darwin_check_accessibility(void) {
    return AXIsProcessTrusted() ? 1 : 0;
}

// Multi-monitor union bounds (fixes false edge triggers when secondary displays are attached)
static void df_darwin_refresh_bounds(void) {
    CGDirectDisplayID ids[16];
    uint32_t count = 0;
    if (CGGetActiveDisplayList(16, ids, &count) == kCGErrorSuccess && count > 0) {
        CGRect uni = CGDisplayBounds(ids[0]);
        for (uint32_t i = 1; i < count; i++) {
            uni = CGRectUnion(uni, CGDisplayBounds(ids[i]));
        }
        g_sx = (int)uni.origin.x;
        g_sy = (int)uni.origin.y;
        g_sw = (int)uni.size.width;
        g_sh = (int)uni.size.height;
    } else {
        CGRect r = CGDisplayBounds(CGMainDisplayID());
        g_sx = (int)r.origin.x;
        g_sy = (int)r.origin.y;
        g_sw = (int)r.size.width;
        g_sh = (int)r.size.height;
    }
    if (g_sw <= 0) g_sw = 1920;
    if (g_sh <= 0) g_sh = 1080;
}

static void df_darwin_screen_bounds(int *x, int *y, int *w, int *h) {
    df_darwin_refresh_bounds();
    *x = g_sx; *y = g_sy; *w = g_sw; *h = g_sh;
}

// Hide BEFORE dissociating; on restore, re-associate & show immediately WITHOUT CGWarpMouseCursorPosition
// (calling CGWarpMouseCursorPosition / CGEventCreate inside a CGEventTap callback suppresses local clicks on macOS).
static void df_darwin_set_remote_active(int active) {
    df_darwin_init_source();
    if (active) {
        atomic_store(&g_remote_active, 1);
        df_darwin_set_cursor_visible(0);
        CGAssociateMouseAndMouseCursorPosition(false);
    } else {
        atomic_store(&g_remote_active, 0);
        CGAssociateMouseAndMouseCursorPosition(true);
        df_darwin_set_cursor_visible(1);
    }
}

// 500ms reconcile timer: if macOS WindowServer/notifications unexpectedly unhide cursor while
// g_cursor_hidden==1, perform a balanced Show+Hide pair (never stacks refcount).
static void df_darwin_hide_reconcile_timer(CFRunLoopTimerRef timer, void *info) {
    if (atomic_load(&g_cursor_hidden) == 1 && CGCursorIsVisible()) {
        df_darwin_enable_bg_cursor();
        CGDisplayShowCursor(CGMainDisplayID());
        CGDisplayHideCursor(CGMainDisplayID());
        if (atomic_load(&g_remote_active) == 1) {
            CGAssociateMouseAndMouseCursorPosition(false);
        }
    }
}

static int extract_mods(CGEventFlags f) {
    int m = 0;
    if (f & kCGEventFlagMaskShift) m |= 1;
    if (f & kCGEventFlagMaskControl) m |= 2;
    if (f & kCGEventFlagMaskAlternate) m |= 4;
    if (f & kCGEventFlagMaskCommand) m |= 8;
    return m;
}

static CGEventRef df_event_callback(CGEventTapProxy proxy, CGEventType type, CGEventRef event, void *refcon) {
    if (type == kCGEventTapDisabledByTimeout || type == kCGEventTapDisabledByUserInput) {
        df_darwin_set_remote_active(0);
        goDarwinEmergencyRelease();
        if (g_tap != NULL) {
            CGEventTapEnable(g_tap, true);
        }
        return event;
    }

    // Anti-loopback: immediately pass through events injected by Deskflow-Go itself
    if (CGEventGetIntegerValueField(event, kCGEventSourceUserData) == DF_DARWIN_MAGIC) {
        return event;
    }

    int remote = atomic_load(&g_remote_active);

    // Emergency escape: Ctrl+Option+Esc immediately restores local cursor and control
    if (type == kCGEventKeyDown) {
        int kc = (int)CGEventGetIntegerValueField(event, kCGKeyboardEventKeycode);
        int mods = extract_mods(CGEventGetFlags(event));
        if (kc == 53 && ((mods & 2) || (mods & 4))) {
            df_darwin_set_remote_active(0);
            goDarwinEmergencyRelease();
            return event;
        }
    }

    int swallow = 0;
    if (type == kCGEventMouseMoved ||
        type == kCGEventLeftMouseDragged ||
        type == kCGEventRightMouseDragged ||
        type == kCGEventOtherMouseDragged) {
        CGPoint p = CGEventGetLocation(event);
        int dx = (int)CGEventGetIntegerValueField(event, kCGMouseEventDeltaX);
        int dy = (int)CGEventGetIntegerValueField(event, kCGMouseEventDeltaY);
        swallow = goDarwinOnMouseMove((int)p.x, (int)p.y, dx, dy, g_sx, g_sy, g_sw, g_sh);
    } else if (remote) {
        if (type == kCGEventLeftMouseDown || type == kCGEventLeftMouseUp) {
            swallow = goDarwinOnMouseButton(1, type == kCGEventLeftMouseDown ? 1 : 0);
        } else if (type == kCGEventRightMouseDown || type == kCGEventRightMouseUp) {
            swallow = goDarwinOnMouseButton(2, type == kCGEventRightMouseDown ? 1 : 0);
        } else if (type == kCGEventOtherMouseDown || type == kCGEventOtherMouseUp) {
            swallow = goDarwinOnMouseButton(3, type == kCGEventOtherMouseDown ? 1 : 0);
        } else if (type == kCGEventScrollWheel) {
            if (g_scroll_hid_tap != NULL && atomic_load(&g_mos_running) == 1) {
                return event;
            }
            int dy = (int)CGEventGetIntegerValueField(event, kCGScrollWheelEventDeltaAxis1);
            int dx = (int)CGEventGetIntegerValueField(event, kCGScrollWheelEventDeltaAxis2);
            if (dy == 0) {
                int pdy = (int)CGEventGetIntegerValueField(event, kCGScrollWheelEventPointDeltaAxis1);
                if (pdy != 0) dy = (pdy > 0) ? ((pdy + 9) / 10) : ((pdy - 9) / 10);
            }
            if (dx == 0) {
                int pdx = (int)CGEventGetIntegerValueField(event, kCGScrollWheelEventPointDeltaAxis2);
                if (pdx != 0) dx = (pdx > 0) ? ((pdx + 9) / 10) : ((pdx - 9) / 10);
            }
            if (dx != 0 || dy != 0) {
                swallow = goDarwinOnMouseWheel(dx, dy);
            } else {
                swallow = 1;
            }
        } else if (type == kCGEventKeyDown || type == kCGEventKeyUp) {
            int kc = (int)CGEventGetIntegerValueField(event, kCGKeyboardEventKeycode);
            int mods = extract_mods(CGEventGetFlags(event));
            swallow = goDarwinOnKey(kc, mods, type == kCGEventKeyDown ? 1 : 0);
        } else if (type == kCGEventFlagsChanged) {
            int kc = (int)CGEventGetIntegerValueField(event, kCGKeyboardEventKeycode);
            CGEventFlags fl = CGEventGetFlags(event);
            int mods = extract_mods(fl);
            int down = 0;
            if (kc == 56 || kc == 60) down = (fl & kCGEventFlagMaskShift) ? 1 : 0;
            else if (kc == 59 || kc == 62) down = (fl & kCGEventFlagMaskControl) ? 1 : 0;
            else if (kc == 58 || kc == 61) down = (fl & kCGEventFlagMaskAlternate) ? 1 : 0;
            else if (kc == 55 || kc == 54) down = (fl & kCGEventFlagMaskCommand) ? 1 : 0;
            else if (kc == 57) down = (fl & kCGEventFlagMaskAlphaShift) ? 1 : 0;
            swallow = goDarwinOnKey(kc, mods, down);
        }
    }

    if (swallow && atomic_load(&g_remote_active)) {
        return NULL;
    }
    return event;
}

// Original Deskflow OSXComputer.mm:1700 scroll capture at kCGHIDEventTap (active only when Mos is running)
static CGEventRef df_scroll_hid_callback(CGEventTapProxy proxy, CGEventType type, CGEventRef event, void *refcon) {
    if (type == kCGEventTapDisabledByTimeout || type == kCGEventTapDisabledByUserInput) {
        if (g_scroll_hid_tap != NULL) {
            CGEventTapEnable(g_scroll_hid_tap, true);
        }
        return event;
    }
    if (atomic_load(&g_mos_running) == 0 || atomic_load(&g_remote_active) == 0) {
        return event;
    }
    if (type == kCGEventScrollWheel) {
        int dy = (int)CGEventGetIntegerValueField(event, kCGScrollWheelEventDeltaAxis1);
        int dx = (int)CGEventGetIntegerValueField(event, kCGScrollWheelEventDeltaAxis2);
        if (dx != 0 || dy != 0) {
            if (goDarwinOnMouseWheel(dx, dy)) {
                return NULL;
            }
        }
    }
    return event;
}

static int df_darwin_start_tap(void) {
    df_darwin_init_source();
    df_darwin_refresh_bounds();
    df_darwin_enable_bg_cursor();
    CGEventMask mask =
        CGEventMaskBit(kCGEventMouseMoved) |
        CGEventMaskBit(kCGEventLeftMouseDown) |
        CGEventMaskBit(kCGEventLeftMouseUp) |
        CGEventMaskBit(kCGEventRightMouseDown) |
        CGEventMaskBit(kCGEventRightMouseUp) |
        CGEventMaskBit(kCGEventOtherMouseDown) |
        CGEventMaskBit(kCGEventOtherMouseUp) |
        CGEventMaskBit(kCGEventLeftMouseDragged) |
        CGEventMaskBit(kCGEventRightMouseDragged) |
        CGEventMaskBit(kCGEventOtherMouseDragged) |
        CGEventMaskBit(kCGEventScrollWheel) |
        CGEventMaskBit(kCGEventKeyDown) |
        CGEventMaskBit(kCGEventKeyUp) |
        CGEventMaskBit(kCGEventFlagsChanged);

    // Use kCGSessionEventTap so scroll utilities like Mos (which intercept at kCGHIDEventTap and re-emit at session layer)
    // still deliver scroll events cleanly into DeskflowGo without requiring a whitelist.
    g_tap = CGEventTapCreate(kCGSessionEventTap, kCGHeadInsertEventTap, kCGEventTapOptionDefault, mask, df_event_callback, NULL);
    if (!g_tap) {
        return -1;
    }
    CFRunLoopSourceRef src = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, g_tap, 0);
    g_loop = CFRunLoopGetCurrent();
    CFRunLoopAddSource(g_loop, src, kCFRunLoopCommonModes);

    CFRunLoopTimerRef timer = CFRunLoopTimerCreate(
        kCFAllocatorDefault,
        CFAbsoluteTimeGetCurrent() + 0.5,
        0.5,
        0, 0,
        df_darwin_hide_reconcile_timer,
        NULL
    );
    if (timer) {
        CFRunLoopAddTimer(g_loop, timer, kCFRunLoopCommonModes);
    }

    CFRunLoopSourceRef scrollSrc = NULL;
    g_scroll_hid_tap = CGEventTapCreate(
        kCGHIDEventTap,
        kCGHeadInsertEventTap,
        kCGEventTapOptionDefault,
        CGEventMaskBit(kCGEventScrollWheel),
        df_scroll_hid_callback,
        NULL
    );
    if (g_scroll_hid_tap) {
        scrollSrc = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, g_scroll_hid_tap, 0);
        CFRunLoopAddSource(g_loop, scrollSrc, kCFRunLoopCommonModes);
        CGEventTapEnable(g_scroll_hid_tap, true);
    }

    CGEventTapEnable(g_tap, true);
    CFRunLoopRun();

    if (timer) {
        CFRunLoopTimerInvalidate(timer);
        CFRelease(timer);
    }
    if (scrollSrc) {
        CFRelease(scrollSrc);
    }
    if (g_scroll_hid_tap) {
        CFRelease(g_scroll_hid_tap);
        g_scroll_hid_tap = NULL;
    }
    CFRelease(src);
    CFRelease(g_tap);
    g_tap = NULL;
    g_loop = NULL;
    df_darwin_set_remote_active(0);
    return 0;
}

static void df_darwin_stop_tap(void) {
    df_darwin_set_remote_active(0);
    if (g_loop != NULL) {
        CFRunLoopStop(g_loop);
    }
}

static void df_darwin_inject_move(double x, double y);
static void df_darwin_inject_move_norm(double nx, double ny) {
    df_darwin_inject_move((double)g_sx + nx * (double)g_sw, (double)g_sy + ny * (double)g_sh);
}

static void df_darwin_inject_move(double x, double y) {
    df_darwin_init_source();
    g_inj_x = x;
    g_inj_y = y;
    CGPoint pt = CGPointMake(x, y);
    int mask = atomic_load(&g_inj_btn_mask);

    CGEventType t = kCGEventMouseMoved;
    CGMouseButton b = kCGMouseButtonLeft;
    if (mask & 1) {
        t = kCGEventLeftMouseDragged;
        b = kCGMouseButtonLeft;
    } else if (mask & 2) {
        t = kCGEventRightMouseDragged;
        b = kCGMouseButtonRight;
    } else if (mask & 4) {
        t = kCGEventOtherMouseDragged;
        b = kCGMouseButtonCenter;
    }

    CGEventRef e = CGEventCreateMouseEvent(g_mouse_src, t, pt, b);
    if (e) {
        CGEventSetIntegerValueField(e, kCGEventSourceUserData, DF_DARWIN_MAGIC);
        CGEventSetFlags(e, g_inj_mod_flags | g_inj_dev_flags);
        CGEventPost(kCGHIDEventTap, e);
        CFRelease(e);
    }
}

static void df_darwin_inject_button(int button, int down) {
    df_darwin_init_source();
    CGPoint pt = CGPointMake(g_inj_x, g_inj_y);
    int bit = (button == 1) ? 1 : (button == 2 ? 2 : 4);
    if (down) {
        atomic_fetch_or(&g_inj_btn_mask, bit);
    } else {
        atomic_fetch_and(&g_inj_btn_mask, ~bit);
    }

    CGEventType t = kCGEventLeftMouseDown;
    CGMouseButton b = kCGMouseButtonLeft;
    if (button == 1) {
        t = down ? kCGEventLeftMouseDown : kCGEventLeftMouseUp;
        b = kCGMouseButtonLeft;
    } else if (button == 2) {
        t = down ? kCGEventRightMouseDown : kCGEventRightMouseUp;
        b = kCGMouseButtonRight;
    } else {
        t = down ? kCGEventOtherMouseDown : kCGEventOtherMouseUp;
        b = kCGMouseButtonCenter;
    }

    if (down) {
        long long tnow = now_ms();
        double dist = fabs(g_inj_x - g_last_click_x) + fabs(g_inj_y - g_last_click_y);
        if (tnow - g_last_click_ms <= 450 && dist <= 8.0) {
            g_click_count = (g_click_count < 3) ? (g_click_count + 1) : 1;
        } else {
            g_click_count = 1;
        }
        g_last_click_ms = tnow;
        g_last_click_x = g_inj_x;
        g_last_click_y = g_inj_y;
        g_mouse_event_num++;
    }

    CGEventRef e = CGEventCreateMouseEvent(g_mouse_src, t, pt, b);
    if (e) {
        CGEventSetIntegerValueField(e, kCGEventSourceUserData, DF_DARWIN_MAGIC);
        CGEventSetIntegerValueField(e, kCGMouseEventClickState, g_click_count);
        CGEventSetIntegerValueField(e, kCGMouseEventNumber, g_mouse_event_num);
        CGEventSetFlags(e, g_inj_mod_flags | g_inj_dev_flags);
        CGEventPost(kCGHIDEventTap, e);
        CFRelease(e);
    }
}

static void df_darwin_inject_wheel(int dx, int dy) {
    if (atomic_load(&g_mos_running) == 1) {
        // Mos detected: use exact original Deskflow OSXComputer.mm:633-640 logic
        CGEventRef e = CGEventCreateScrollWheelEvent(NULL, kCGScrollEventUnitLine, 2, dy, dx);
        if (e) {
            CGEventSetFlags(e, g_inj_mod_flags);
            CGEventPost(kCGHIDEventTap, e);
            CFRelease(e);
        }
        return;
    }
    df_darwin_init_source();
    CGEventRef e = CGEventCreateScrollWheelEvent(g_mouse_src, kCGScrollEventUnitPixel, 2, dy * 28, dx * 28);
    if (e) {
        CGEventSetIntegerValueField(e, kCGScrollWheelEventIsContinuous, 1);
        CGEventSetIntegerValueField(e, kCGEventSourceUserData, DF_DARWIN_MAGIC);
        CGEventSetFlags(e, g_inj_mod_flags | g_inj_dev_flags);
        CGEventPost(kCGHIDEventTap, e);
        CFRelease(e);
    }
}

static CGEventFlags darwin_dev_bit_for_kc(int kc) {
    switch (kc) {
        case 56: return (CGEventFlags)0x00000002; // NX_DEVICELSHIFTKEYMASK
        case 60: return (CGEventFlags)0x00000004; // NX_DEVICERSHIFTKEYMASK
        case 59: return (CGEventFlags)0x00000001; // NX_DEVICELCTLKEYMASK
        case 62: return (CGEventFlags)0x00002000; // NX_DEVICERCTLKEYMASK
        case 58: return (CGEventFlags)0x00000020; // NX_DEVICELALTKEYMASK
        case 61: return (CGEventFlags)0x00000040; // NX_DEVICERALTKEYMASK
        case 55: return (CGEventFlags)0x00000008; // NX_DEVICELCMDKEYMASK
        case 54: return (CGEventFlags)0x00000010; // NX_DEVICERCMDKEYMASK
        default: return 0;
    }
}

static int is_darwin_mod_kc(int kc, CGEventFlags *bit) {
    if (kc == 56 || kc == 60) { *bit = kCGEventFlagMaskShift; return 1; }
    if (kc == 59 || kc == 62) { *bit = kCGEventFlagMaskControl; return 1; }
    if (kc == 58 || kc == 61) { *bit = kCGEventFlagMaskAlternate; return 1; }
    if (kc == 55 || kc == 54) { *bit = kCGEventFlagMaskCommand; return 1; }
    if (kc == 57) { *bit = kCGEventFlagMaskAlphaShift; return 1; }
    return 0;
}

static void df_darwin_inject_key(int keycode, int mods, int down) {
    df_darwin_init_source();
    CGEventFlags modBit = 0;
    if (is_darwin_mod_kc(keycode, &modBit)) {
        CGEventFlags devBit = darwin_dev_bit_for_kc(keycode);
        if (keycode == 57) {
            if (down) g_inj_mod_flags ^= kCGEventFlagMaskAlphaShift;
        } else {
            if (down) {
                g_inj_mod_flags |= modBit;
                g_inj_dev_flags |= devBit;
            } else {
                g_inj_dev_flags &= ~devBit;
                // Only clear generic modifier mask when neither left nor right key for that modifier is held
                if (modBit == kCGEventFlagMaskShift && (g_inj_dev_flags & 0x00000006) == 0) g_inj_mod_flags &= ~modBit;
                else if (modBit == kCGEventFlagMaskControl && (g_inj_dev_flags & 0x00002001) == 0) g_inj_mod_flags &= ~modBit;
                else if (modBit == kCGEventFlagMaskAlternate && (g_inj_dev_flags & 0x00000060) == 0) g_inj_mod_flags &= ~modBit;
                else if (modBit == kCGEventFlagMaskCommand && (g_inj_dev_flags & 0x00000018) == 0) g_inj_mod_flags &= ~modBit;
            }
        }
        CGEventRef e = CGEventCreateKeyboardEvent(g_kbd_src, (CGKeyCode)keycode, down ? true : false);
        if (e) {
            CGEventSetIntegerValueField(e, kCGEventSourceUserData, DF_DARWIN_MAGIC);
            CGEventSetType(e, kCGEventFlagsChanged);
            CGEventSetFlags(e, g_inj_mod_flags | g_inj_dev_flags | kCGEventFlagMaskNonCoalesced);
            CGEventPost(kCGSessionEventTap, e);
            CFRelease(e);
        }
        return;
    }
    CGEventRef e = CGEventCreateKeyboardEvent(g_kbd_src, (CGKeyCode)keycode, down ? true : false);
    if (e) {
        CGEventSetIntegerValueField(e, kCGEventSourceUserData, DF_DARWIN_MAGIC);
        CGEventFlags f = kCGEventFlagMaskNonCoalesced | (g_inj_mod_flags & kCGEventFlagMaskAlphaShift);
        if (mods & 1) f |= kCGEventFlagMaskShift | (g_inj_dev_flags & 0x00000006);
        if (mods & 2) f |= kCGEventFlagMaskControl | (g_inj_dev_flags & 0x00002001);
        if (mods & 4) f |= kCGEventFlagMaskAlternate | (g_inj_dev_flags & 0x00000060);
        if (mods & 8) f |= kCGEventFlagMaskCommand | (g_inj_dev_flags & 0x00000018);
        CGEventSetFlags(e, f);
        CGEventPost(kCGSessionEventTap, e);
        CFRelease(e);
    }
}
*/
import "C"
import (
	"errors"
	"os/exec"
	"runtime"
	"sync"
	"time"

	"deskflow-go/internal/sysqos"
)

var (
	darwinMu      sync.RWMutex
	darwinHandler EventHandler
	darwinRunning bool
)

//export goDarwinOnMouseMove
func goDarwinOnMouseMove(x, y, dx, dy, sx, sy, sw, sh C.int) C.int {
	darwinMu.RLock()
	h := darwinHandler
	darwinMu.RUnlock()
	if h != nil && h.OnLocalMouseMove(int(x), int(y), int(dx), int(dy), ScreenBounds{X: int(sx), Y: int(sy), W: int(sw), H: int(sh)}) {
		return 1
	}
	return 0
}

//export goDarwinOnMouseButton
func goDarwinOnMouseButton(button, down C.int) C.int {
	darwinMu.RLock()
	h := darwinHandler
	darwinMu.RUnlock()
	if h != nil && h.OnLocalMouseButton(uint8(button), down != 0) {
		return 1
	}
	return 0
}

//export goDarwinOnMouseWheel
func goDarwinOnMouseWheel(dx, dy C.int) C.int {
	darwinMu.RLock()
	h := darwinHandler
	darwinMu.RUnlock()
	if h != nil && h.OnLocalMouseWheel(int32(dx), int32(dy)) {
		return 1
	}
	return 0
}

//export goDarwinOnKey
func goDarwinOnKey(kc, mods, down C.int) C.int {
	darwinMu.RLock()
	h := darwinHandler
	darwinMu.RUnlock()
	if h != nil && h.OnLocalKey(uint16(kc), uint16(mods), down != 0) {
		return 1
	}
	return 0
}

//export goDarwinEmergencyRelease
func goDarwinEmergencyRelease() {
	darwinMu.RLock()
	h := darwinHandler
	darwinMu.RUnlock()
	if h != nil {
		go h.OnLocalForceReturn()
	}
}

type darwinEngine struct{}

func detectMosRunning() bool {
	return exec.Command("pgrep", "-x", "Mos").Run() == nil
}

func refreshMosFlag() {
	if detectMosRunning() {
		C.df_darwin_set_mos_running(1)
	} else {
		C.df_darwin_set_mos_running(0)
	}
}

func NewEngine() Engine {
	C.df_darwin_refresh_bounds()
	refreshMosFlag()
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			C.df_darwin_refresh_bounds()
			refreshMosFlag()
		}
	}()
	return &darwinEngine{}
}

func (e *darwinEngine) CheckPermissions() (bool, string) {
	if C.df_darwin_check_accessibility() == 1 {
		return true, "macOS 辅助功能权限已授予"
	}
	return false, "需授予「辅助功能」权限（点击下方按钮直达系统设置勾选 DeskflowGo）"
}

func (e *darwinEngine) GetScreenBounds() ScreenBounds {
	var x, y, w, h C.int
	C.df_darwin_screen_bounds(&x, &y, &w, &h)
	return ScreenBounds{X: int(x), Y: int(y), W: int(w), H: int(h)}
}

func (e *darwinEngine) StartCapture(handler EventHandler) error {
	if ok, msg := e.CheckPermissions(); !ok {
		return errors.New(msg)
	}
	darwinMu.Lock()
	if darwinRunning {
		darwinHandler = handler
		darwinMu.Unlock()
		return nil
	}
	darwinRunning = true
	darwinHandler = handler
	darwinMu.Unlock()

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		sysqos.BoostHookThread()
		C.df_darwin_start_tap()
		darwinMu.Lock()
		darwinRunning = false
		darwinMu.Unlock()
	}()
	return nil
}

func (e *darwinEngine) StopCapture() {
	C.df_darwin_stop_tap()
	darwinMu.Lock()
	darwinHandler = nil
	darwinMu.Unlock()
}

func (e *darwinEngine) SetRemoteActive(active bool) {
	if active {
		C.df_darwin_set_remote_active(1)
	} else {
		C.df_darwin_set_remote_active(0)
	}
}

func (e *darwinEngine) SetCursorVisible(visible bool) {
	if visible {
		C.df_darwin_set_cursor_visible(1)
	} else {
		C.df_darwin_set_cursor_visible(0)
	}
}

func (e *darwinEngine) InjectMouseMove(normX, normY float64) {
	C.df_darwin_inject_move_norm(C.double(normX), C.double(normY))
}

func (e *darwinEngine) InjectMouseButton(button uint8, down bool) {
	d := C.int(0)
	if down {
		d = 1
	}
	C.df_darwin_inject_button(C.int(button), d)
}

func (e *darwinEngine) InjectMouseWheel(dx, dy int32) {
	C.df_darwin_inject_wheel(C.int(dx), C.int(dy))
}

func (e *darwinEngine) InjectKey(keyCode uint16, modifiers uint16, down bool) {
	d := C.int(0)
	if down {
		d = 1
	}
	C.df_darwin_inject_key(C.int(keyCode), C.int(modifiers), d)
}
