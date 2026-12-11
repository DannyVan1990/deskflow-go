#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="${TARGET_ARCH:-$(uname -m)}"
GOARCH="amd64"
if [[ "$ARCH" == "arm64" || "$ARCH" == "aarch64" ]]; then
  GOARCH="arm64"
fi

OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist/macos-$GOARCH}"
BUILD_DIR="$OUT_DIR/build-tmp"
APP_DIR="$OUT_DIR/DeskflowGo.app"
DMG_STAGING="$OUT_DIR/dmg-staging"
DMG_PATH="$ROOT_DIR/dist/DeskflowGo-$GOARCH.dmg"

if pgrep -x DeskflowGo >/dev/null 2>&1; then
  echo "==> [0/5] 检测到正在运行的 DeskflowGo，先优雅退出以释放键鼠钩子..."
  osascript -e 'tell application "DeskflowGo" to quit' >/dev/null 2>&1 || true
  sleep 1
  pkill -x DeskflowGo >/dev/null 2>&1 || true
fi

echo "==> [1/5] 将 Go 核心编译为 C 静态库 (darwin/$GOARCH, 单进程零子进程)..."
rm -rf "$BUILD_DIR" "$APP_DIR"
mkdir -p "$BUILD_DIR" "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"
cd "$ROOT_DIR"
MACOSX_DEPLOYMENT_TARGET=13.0 CGO_CFLAGS="-mmacosx-version-min=13.0" CGO_LDFLAGS="-mmacosx-version-min=13.0" CGO_ENABLED=1 GOOS=darwin GOARCH="$GOARCH" go build -buildmode=c-archive -trimpath -ldflags="-s -w" \
  -o "$BUILD_DIR/libdeskflowgo.a" ./cmd/deskflow-go-lib

echo "==> [2/5] 静态链接为单一 macOS 原生二进制 DeskflowGo..."
SWIFT_ARCH="x86_64"; [[ "$GOARCH" == "arm64" ]] && SWIFT_ARCH="arm64"
swiftc -O -target "${SWIFT_ARCH}-apple-macos13.0" -import-objc-header "$BUILD_DIR/libdeskflowgo.h" \
  "$ROOT_DIR/macos/DeskflowGoApp.swift" \
  "$BUILD_DIR/libdeskflowgo.a" \
  -framework Cocoa -framework WebKit -framework ApplicationServices \
  -framework CoreGraphics -framework CoreFoundation -framework Security \
  -lresolv \
  -o "$APP_DIR/Contents/MacOS/DeskflowGo"
rm -rf "$BUILD_DIR"

APP_VER="$(grep -E 'const AppVersion' "$ROOT_DIR/internal/core/engine.go" | sed -E 's/.*"([^"]+)".*/\1/' | head -n 1)"
APP_VER="${APP_VER:-1.0.25}"
echo "==> [3/5] 写入 Info.plist (v${APP_VER})..."
cat > "$APP_DIR/Contents/Info.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>DeskflowGo</string>
  <key>CFBundleDisplayName</key>
  <string>DeskflowGo</string>
  <key>CFBundleIdentifier</key>
  <string>com.personal.deskflowgo</string>
  <key>CFBundleVersion</key>
  <string>${APP_VER}</string>
  <key>CFBundleShortVersionString</key>
  <string>${APP_VER}</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleExecutable</key>
  <string>DeskflowGo</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF


if [[ -f "$ROOT_DIR/macos/AppIcon.png" ]]; then
  echo "==> 生成 macOS AppIcon.icns（Dock 与应用图标）..."
  ICONSET="$OUT_DIR/AppIcon.iconset"
  rm -rf "$ICONSET"
  mkdir -p "$ICONSET"
  for sz in 16 32 128 256 512; do
    sips -z $sz $sz "$ROOT_DIR/macos/AppIcon.png" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    sips -z $sz2 $sz2 "$ROOT_DIR/macos/AppIcon.png" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
  done
  cp "$ROOT_DIR/macos/AppIcon.png" "$APP_DIR/Contents/Resources/AppIcon.png"
  iconutil -c icns "$ICONSET" -o "$APP_DIR/Contents/Resources/AppIcon.icns"
  rm -rf "$ICONSET"
fi

echo "==> [4/5] 签名并清理旧 TCC 缓存..."
codesign --force --sign - --identifier com.personal.deskflowgo "$APP_DIR"
codesign --verify --deep --strict "$APP_DIR"
touch "$APP_DIR"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP_DIR" >/dev/null 2>&1 || true
tccutil reset Accessibility com.personal.deskflowgo >/dev/null 2>&1 || true

echo "==> [5/5] 打包 DMG 安装镜像..."
rm -rf "$DMG_STAGING" "$DMG_PATH"
mkdir -p "$DMG_STAGING"
cp -R "$APP_DIR" "$DMG_STAGING/"
ln -s /Applications "$DMG_STAGING/Applications"
hdiutil create -volname "DeskflowGo" -srcfolder "$DMG_STAGING" -ov -format UDZO "$DMG_PATH" >/dev/null
rm -rf "$DMG_STAGING"

echo ""
echo "✅ 单进程 App 编译完成: $APP_DIR"
echo "💿 DMG 打包完成: $DMG_PATH"
echo "👉 彻底取消子进程，在辅助功能里勾一次 DeskflowGo 即可永久生效！"
