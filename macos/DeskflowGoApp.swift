import Cocoa
import WebKit
import ApplicationServices

class DropWebView: WKWebView {
    var onFilesDropped: (([String]) -> Void)?
    var onDropHover: ((Bool) -> Void)?

    override init(frame: CGRect, configuration: WKWebViewConfiguration) {
        super.init(frame: frame, configuration: configuration)
        registerForDraggedTypes([.fileURL])
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        registerForDraggedTypes([.fileURL])
    }

    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        if hasFileURLs(sender) {
            onDropHover?(true)
            return .copy
        }
        return super.draggingEntered(sender)
    }

    override func draggingUpdated(_ sender: NSDraggingInfo) -> NSDragOperation {
        if hasFileURLs(sender) {
            return .copy
        }
        return super.draggingUpdated(sender)
    }

    override func draggingExited(_ sender: NSDraggingInfo?) {
        onDropHover?(false)
        super.draggingExited(sender)
    }

    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        onDropHover?(false)
        let paths = extractFilePaths(sender)
        if !paths.isEmpty {
            onFilesDropped?(paths)
            return true
        }
        return super.performDragOperation(sender)
    }

    private func hasFileURLs(_ sender: NSDraggingInfo) -> Bool {
        return !extractFilePaths(sender).isEmpty
    }

    private func extractFilePaths(_ sender: NSDraggingInfo) -> [String] {
        let pb = sender.draggingPasteboard
        let opts: [NSPasteboard.ReadingOptionKey: Any] = [.urlReadingFileURLsOnly: true]
        guard let urls = pb.readObjects(forClasses: [NSURL.self], options: opts) as? [URL] else {
            return []
        }
        return urls.filter { $0.isFileURL }.map { $0.path }
    }
}

class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKScriptMessageHandler, WKUIDelegate, WKNavigationDelegate {
    var statusItem: NSStatusItem!
    var window: NSWindow!
        var webView: DropWebView!
    var uiBaseURL: String = ""
    var noNapToken: NSObjectProtocol?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Prevent macOS App Nap from throttling input/network threads when window is hidden in menu bar
        noNapToken = ProcessInfo.processInfo.beginActivity(
            options: [.userInitiatedAllowingIdleSystemSleep, .latencyCritical],
            reason: "Deskflow-Go low-latency KVM sharing"
        )
        if !AXIsProcessTrusted() {
            let opts = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
            AXIsProcessTrustedWithOptions(opts)
        }

        // Force crisp Dock icon immediately (bypasses macOS LaunchServices icon cache)
        if let iconPath = Bundle.main.path(forResource: "AppIcon", ofType: "png"),
           let iconImg = NSImage(contentsOfFile: iconPath) {
            NSApp.applicationIconImage = iconImg
        }

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let btn = statusItem.button {
            if #available(macOS 11.0, *), let img = NSImage(systemSymbolName: "rectangle.on.rectangle", accessibilityDescription: "DeskflowGo") {
                img.isTemplate = true
                btn.image = img
            } else {
                btn.title = "⇄"
            }
            btn.action = #selector(handleStatusBarClick(_:))
            btn.sendAction(on: [.leftMouseUp, .rightMouseUp])
            btn.target = self
        }

        let frame = NSRect(x: 0, y: 0, width: 390, height: 585)
        window = NSWindow(
            contentRect: frame,
            styleMask: [.titled, .closable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        let appVer = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.1.19"
        window.title = "Deskflow-Go v\(appVer)"
        window.titlebarAppearsTransparent = true
        let savedTheme = UserDefaults.standard.string(forKey: "dfg_theme") ?? "dark"
        applyWindowTheme(dark: savedTheme != "light")
        window.isReleasedWhenClosed = false
        window.center()
        window.delegate = self

        let config = WKWebViewConfiguration()
        config.userContentController.add(self, name: "setTheme")
        webView = DropWebView(frame: frame, configuration: config)
        webView.uiDelegate = self
        webView.navigationDelegate = self
        webView.autoresizingMask = [.width, .height]
        webView.onDropHover = { [weak self] hover in
            let js = "if(window.setDropHover) window.setDropHover(\(hover ? "true" : "false"));"
            self?.webView.evaluateJavaScript(js, completionHandler: nil)
        }
        webView.onFilesDropped = { [weak self] paths in
            guard let data = try? JSONSerialization.data(withJSONObject: paths, options: []),
                  let json = String(data: data, encoding: .utf8) else { return }
            let js = "if(window.sendLocalFiles) window.sendLocalFiles(\(json));"
            self?.webView.evaluateJavaScript(js, completionHandler: nil)
        }
        window.contentView = webView

        if let cUrl = StartDeskflowGoCore() {
            uiBaseURL = String(cString: cUrl)
            free(cUrl)
            if let url = URL(string: uiBaseURL) {
                webView.load(URLRequest(url: url))
            }
        }

        showCard(openSettings: false, anchorToStatusBar: false)
    }

    func applyWindowTheme(dark: Bool) {
        if dark {
            window.appearance = NSAppearance(named: .darkAqua)
            window.backgroundColor = NSColor(calibratedRed: 34/255.0, green: 35/255.0, blue: 46/255.0, alpha: 1.0)
        } else {
            window.appearance = NSAppearance(named: .aqua)
            window.backgroundColor = NSColor(calibratedRed: 244/255.0, green: 245/255.0, blue: 248/255.0, alpha: 1.0)
        }
    }

    // Native macOS file picker when clicking the drop box (<input type="file">)
    func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        panel.beginSheetModal(for: window) { resp in
            completionHandler(resp == .OK ? panel.urls : nil)
        }
    }

    // Prevent accidental file:// navigation inside WKWebView
    func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        if let url = navigationAction.request.url, url.isFileURL {
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        if message.name == "setTheme", let theme = message.body as? String {
            UserDefaults.standard.set(theme, forKey: "dfg_theme")
            DispatchQueue.main.async { [weak self] in
                self?.applyWindowTheme(dark: theme != "light")
            }
        }
    }

    @objc func handleStatusBarClick(_ sender: Any?) {
        guard let event = NSApp.currentEvent else {
            toggleCard()
            return
        }
        if event.type == .rightMouseUp {
            showContextMenu()
        } else {
            toggleCard()
        }
    }

    func showContextMenu() {
        let menu = NSMenu()
        menu.addItem(NSMenuItem(title: "打开 Deskflow-Go 卡片", action: #selector(menuOpenHome), keyEquivalent: ""))
        menu.addItem(NSMenuItem(title: "设置（剪贴板 / 键位 / 外观）", action: #selector(menuOpenSettings), keyEquivalent: ","))
        menu.addItem(NSMenuItem.separator())
        menu.addItem(NSMenuItem(title: "退出 Deskflow-Go", action: #selector(menuQuit), keyEquivalent: "q"))
        statusItem.menu = menu
        statusItem.button?.performClick(nil)
        statusItem.menu = nil
    }

    @objc func menuOpenHome() { showCard(openSettings: false) }
    @objc func menuOpenSettings() { showCard(openSettings: true) }
    @objc func menuQuit() {
        StopDeskflowGoCore()
        NSApp.terminate(nil)
    }

    func toggleCard() {
        if window.isVisible && NSApp.isActive {
            window.orderOut(nil)
        } else {
            showCard(openSettings: false)
        }
    }

    func showCard(openSettings: Bool, anchorToStatusBar: Bool = true) {
        if anchorToStatusBar,
           let btn = statusItem.button,
           let btnWin = btn.window,
           btnWin.frame.width > 1,
           btnWin.frame.origin.x > 1 {
            let btnRect = btnWin.convertToScreen(btn.frame)
            let w = window.frame.width
            let h = window.frame.height
            let screenFrame = (btnWin.screen ?? NSScreen.main)?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
            let rawX = btnRect.midX - w / 2
            let x = min(max(screenFrame.minX + 12, rawX), screenFrame.maxX - w - 12)
            let y = max(screenFrame.minY + 12, btnRect.minY - h - 6)
            window.setFrameOrigin(NSPoint(x: x, y: y))
        } else {
            window.center()
        }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        if openSettings {
            webView.evaluateJavaScript("if(window.openSettingsView) window.openSettingsView();", completionHandler: nil)
        } else {
            webView.evaluateJavaScript("if(window.openHomeView) window.openHomeView();", completionHandler: nil)
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showCard(openSettings: false, anchorToStatusBar: false)
        return true
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        window.orderOut(nil)
        return false
    }

    func applicationWillTerminate(_ notification: Notification) {
        StopDeskflowGoCore()
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
