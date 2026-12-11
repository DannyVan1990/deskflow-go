//go:build darwin && cgo

package clipboard

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa
#import <Cocoa/Cocoa.h>
#include <dispatch/dispatch.h>
#include <stdlib.h>
#include <string.h>

static void run_on_main(void (^block)(void)) {
    if ([NSThread isMainThread]) {
        block();
    } else if (NSApp != nil && [NSApp isRunning]) {
        dispatch_sync(dispatch_get_main_queue(), block);
    } else {
        block();
    }
}

static long long df_pb_change_count(void) {
    __block long long count = 0;
    run_on_main(^{
        @autoreleasepool {
            count = (long long)[[NSPasteboard generalPasteboard] changeCount];
        }
    });
    return count;
}

// returns: 0=none, 1=text, 2=png, 3=files (newline separated paths)
static int df_pb_read(int allow_png, int max_bytes, void **out_data, int *out_len) {
    __block int result = 0;
    __block void *buf = NULL;
    __block int blen = 0;
    run_on_main(^{
        @autoreleasepool {
            NSPasteboard *pb = [NSPasteboard generalPasteboard];
            if (!pb) return;

            // 1. Check file URLs first
            NSArray<NSURL *> *urls = [pb readObjectsForClasses:@[[NSURL class]]
                                                       options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}];
            if (urls && [urls count] > 0) {
                NSMutableString *joined = [NSMutableString string];
                for (NSURL *u in urls) {
                    if ([u isFileURL] && [u path]) {
                        if ([joined length] > 0) [joined appendString:@"\n"];
                        [joined appendString:[u path]];
                    }
                }
                if ([joined length] > 0) {
                    NSData *d = [joined dataUsingEncoding:NSUTF8StringEncoding];
                    if (d && (int)[d length] <= max_bytes) {
                        blen = (int)[d length];
                        buf = malloc(blen);
                        memcpy(buf, [d bytes], blen);
                        result = 3;
                        return;
                    }
                }
            }

            // 2. Check plain UTF-8 text first (prevents rich text / Excel cells from pasting as images)
            NSString *str = [pb stringForType:NSPasteboardTypeString];
            if (str && [str length] > 0) {
                NSData *d = [str dataUsingEncoding:NSUTF8StringEncoding];
                if (d && (int)[d length] <= max_bytes) {
                    blen = (int)[d length];
                    buf = malloc(blen);
                    memcpy(buf, [d bytes], blen);
                    result = 1;
                    return;
                }
            }

            // 3. Pure PNG or TIFF screenshot
            if (allow_png) {
                NSData *pngData = [pb dataForType:NSPasteboardTypePNG];
                if (!pngData) {
                    NSData *tiffData = [pb dataForType:NSPasteboardTypeTIFF];
                    if (tiffData) {
                        NSBitmapImageRep *rep = [NSBitmapImageRep imageRepWithData:tiffData];
                        if (rep) {
                            pngData = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
                        }
                    }
                }
                if (pngData && [pngData length] > 0 && (int)[pngData length] <= max_bytes) {
                    blen = (int)[pngData length];
                    buf = malloc(blen);
                    memcpy(buf, [pngData bytes], blen);
                    result = 2;
                    return;
                }
            }
        }
    });
    *out_data = buf;
    *out_len = blen;
    return result;
}

static int df_pb_write(int kind, const void *data, int len) {
    __block int rc = -1;
    @autoreleasepool {
    NSData *nsData = [NSData dataWithBytes:data length:(NSUInteger)len];
    run_on_main(^{
        @autoreleasepool {
            NSPasteboard *pb = [NSPasteboard generalPasteboard];
            if (!pb) return;
            [pb clearContents];
            if (kind == 1) {
                NSString *s = [[NSString alloc] initWithData:nsData encoding:NSUTF8StringEncoding];
                if (!s) return;
                rc = [pb setString:s forType:NSPasteboardTypeString] ? 0 : -1;
            } else if (kind == 2) {
                BOOL ok = [pb setData:nsData forType:NSPasteboardTypePNG];
                NSImage *img = [[NSImage alloc] initWithData:nsData];
                if (img) {
                    NSData *tiff = [img TIFFRepresentation];
                    if (tiff) [pb setData:tiff forType:NSPasteboardTypeTIFF];
                }
                rc = ok ? 0 : -1;
            } else if (kind == 3) {
                NSString *s = [[NSString alloc] initWithData:nsData encoding:NSUTF8StringEncoding];
                if (!s) return;
                NSArray<NSString *> *lines = [s componentsSeparatedByString:@"\n"];
                NSMutableArray<NSURL *> *urls = [NSMutableArray array];
                for (NSString *p in lines) {
                    if ([p length] > 0) {
                        [urls addObject:[NSURL fileURLWithPath:p]];
                    }
                }
                if ([urls count] == 0) return;
                rc = [pb writeObjects:urls] ? 0 : -1;
            }
        }
    });
    }
    return rc;
}
*/
import "C"
import (
	"errors"
	"strings"
	"unsafe"
)

func platformChangeCount() int64 {
	return int64(C.df_pb_change_count())
}

func ReadPlatform(allowPNG bool, maxBytes int) (Item, bool, error) {
	var ptr unsafe.Pointer
	var length C.int
	ap := C.int(0)
	if allowPNG {
		ap = 1
	}
	kind := C.df_pb_read(ap, C.int(maxBytes), &ptr, &length)
	if kind == 0 || ptr == nil || length <= 0 {
		if ptr != nil {
			C.free(ptr)
		}
		return Item{}, false, nil
	}
	defer C.free(ptr)
	raw := C.GoBytes(ptr, length)
	switch kind {
	case 1:
		return Item{Format: FormatText, Data: raw}, true, nil
	case 2:
		return Item{Format: FormatPNG, Data: raw}, true, nil
	case 3:
		paths := strings.Split(string(raw), "\n")
		return Item{Format: FormatFiles, Data: EncodeFiles(paths)}, true, nil
	default:
		return Item{}, false, nil
	}
}

func WritePlatform(item Item) error {
	var kind C.int
	var payload []byte
	switch item.Format {
	case FormatText:
		kind = 1
		payload = item.Data
	case FormatPNG:
		kind = 2
		payload = item.Data
	case FormatFiles:
		paths, err := DecodeFiles(item.Data)
		if err != nil || len(paths) == 0 {
			return errors.New("empty file list")
		}
		kind = 3
		payload = []byte(strings.Join(paths, "\n"))
	default:
		return errors.New("unsupported clipboard format")
	}
	if len(payload) == 0 {
		return nil
	}
	rc := C.df_pb_write(kind, unsafe.Pointer(&payload[0]), C.int(len(payload)))
	if rc != 0 {
		return errors.New("NSPasteboard write failed")
	}
	return nil
}
