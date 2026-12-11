package main

import "C"
import (
	"fmt"
	"os"
	"runtime"

	"deskflow-go/internal/config"
	"deskflow-go/internal/core"
	"deskflow-go/internal/tlsauth"
	"deskflow-go/internal/ui"
)

var globalEngine *core.Engine

//export StartDeskflowGoCore
func StartDeskflowGoCore() *C.char {
	cfg, _ := config.Load()
	tlsMgr, err := tlsauth.NewManager(config.DefaultDir())
	if err != nil {
		fmt.Fprintf(os.Stderr, "tls init failed: %v\n", err)
		return C.CString("")
	}
	logger := core.NewLogger(500)
	engine := core.NewEngine(cfg, tlsMgr, logger)
	globalEngine = engine
	logger.Info("Deskflow-Go %s 启动（%s/%s · 单进程融合模式）", core.AppVersion, runtime.GOOS, runtime.GOARCH)
	logger.Info("本机 TLS SHA-256 指纹: %s", tlsMgr.Fingerprint())

	uiSrv := ui.NewServer(engine)
	url, err := uiSrv.Start("127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "ui server failed: %v\n", err)
		return C.CString("")
	}
	logger.Info("本地控制界面就绪: %s", url)
	if cfg.AutoConnect {
		if cfg.Mode == "server" || cfg.ServerHost != "" {
			_ = engine.Start()
		}
	}
	return C.CString(url)
}

//export StopDeskflowGoCore
func StopDeskflowGoCore() {
	if globalEngine != nil {
		globalEngine.Stop()
	}
}

func main() {}
