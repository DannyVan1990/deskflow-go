package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"

	"deskflow-go/internal/config"
	"deskflow-go/internal/core"
	"deskflow-go/internal/tlsauth"
	"deskflow-go/internal/ui"
)

func main() {
	uiAddr := flag.String("ui-addr", "127.0.0.1:0", "local UI listen address")
	headless := flag.Bool("headless", false, "do not auto-open UI window")
	autoStart := flag.Bool("autostart", false, "automatically start server/client engine on launch")
	flag.Parse()

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config warning: %v\n", err)
	}
	tlsMgr, err := tlsauth.NewManager(config.DefaultDir())
	if err != nil {
		fmt.Fprintf(os.Stderr, "tls init failed: %v\n", err)
		os.Exit(1)
	}

	logger := core.NewLogger(500)
	engine := core.NewEngine(cfg, tlsMgr, logger)
	logger.Info("Deskflow-Go %s 启动（%s/%s）", core.AppVersion, runtime.GOOS, runtime.GOARCH)
	logger.Info("本机 TLS SHA-256 指纹: %s", tlsMgr.Fingerprint())

	uiSrv := ui.NewServer(engine)
	url, err := uiSrv.Start(*uiAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ui server failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("DESKFLOW_UI_URL=%s\n", url)
	logger.Info("本地控制界面就绪: %s", url)

	if *autoStart || (cfg.AutoConnect && (cfg.Mode == "server" || cfg.ServerHost != "")) {
		if err := engine.Start(); err != nil {
			logger.Warn("自动启动失败: %v", err)
		}
	}

	showWin := !*headless && !cfg.StartMinimized
	runDesktopApp(url, engine, showWin)
}
