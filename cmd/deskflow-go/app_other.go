//go:build !windows

package main

import (
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"

	"deskflow-go/internal/core"
)

func runDesktopApp(url string, engine *core.Engine, showWindow bool) {
	if showWindow {
		if runtime.GOOS == "darwin" {
			_ = exec.Command("open", url).Start()
		} else {
			_ = exec.Command("xdg-open", url).Start()
		}
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	engine.Stop()
}
