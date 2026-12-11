# Deskflow-Go

轻量、安全、零外部 C/Qt 依赖的跨平台局域网键鼠共享（KVM）、无损截图剪贴板与文件快传工具，支持 **macOS (Apple Silicon / Intel)** 与 **Windows (x64)** 双向互联。

## 核心特性

- **单进程原生架构**：
  - **macOS**：Go 核心静态编译为 `c-archive` 后直接链接至原生 Swift App（`WKWebView` + `NSStatusItem` + `CGEventTap`），无子进程，仅需在「辅助功能」授权一次即可长期生效。
  - **Windows**：纯 Go 编译（`CGO_ENABLED=0`），原生 Win32 托盘常驻 + 按需创建/销毁 `WebView2` 窗口，关闭卡片后后台内存约 15 MB。
- **6 位数字 SPAKE2 + TLS 1.3 安全配对**：
  - 首次连接通过 6 位数字配对码完成 SPAKE2-P256 双向密钥交换并绑定 TLS 1.3 证书指纹（私钥 `0600` 权限落盘）。
  - 配对后自动记住设备并在后续直连；支持在「已配对电脑」卡片中随时撤销单台或全部信任记录。
- **双通道低延迟设计**：
  - 控制通道（`TCP_NODELAY`）专跑键鼠事件与切屏指令，配合高频鼠标移动合并（coalescing）与 Wi-Fi/LAN QoS Pacer，大文件传输期间鼠标依然跟手。
  - 独立数据通道负责剪贴板与 64 KiB 分块文件传输，并自带双向实时进度条与 10 秒完成提醒。
- **跨机剪贴板与截图同步**：
  - 支持文本与无损 PNG 截图（带回声防循环保护与 Windows `HWND_MESSAGE` 专用剪贴板线程，避免截图粘贴冲突）。
  - 完整双向小键盘（Numpad）与修饰键映射，支持 Mac ↔ Win `Cmd/Ctrl` 互换与 Mos 滚轮兼容。
- **原生文件拖拽快传**：
  - 支持从 Finder / 资源管理器直接拖入窗口或点击选择文件发送，对端自动保存至接收目录并支持一键打开。
- **外观持久化**：
  - 支持深色 / 浅色模式与通透玻璃 / 纯色材质切换，配置持久保存于本地 `config.json`。

## 快速构建

### macOS (Apple Silicon & Intel)

前置要求：Go 1.19+、Xcode Command Line Tools（`xcode-select --install`）。

```bash
chmod +x scripts/build-macos.sh
bash scripts/build-macos.sh
```

构建完成后会在 `dist/` 目录生成 `DeskflowGo-<arch>.app` 与 `DeskflowGo-<arch>.dmg`（支持通过 `TARGET_ARCH=x86_64 bash scripts/build-macos.sh` 在 Apple Silicon Mac 上交叉构建 Intel 版本）。

> 首次启动请在 **系统设置 → 隐私与安全性 → 辅助功能** 中勾选 `DeskflowGo`。

### Windows (amd64)

前置要求：Go 1.19+（无需 Visual Studio 或 CGO）。

```powershell
.\scripts\build-win.ps1
```

生成的单文件可执行程序位于 `dist\windows-amd64\DeskflowGo.exe`，双击即可运行（首次运行请在 Windows 防火墙允许局域网访问）。

## 运行测试

```bash
go vet ./...
go test -v ./...
```

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
