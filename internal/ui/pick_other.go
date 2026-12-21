//go:build !windows

package ui

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

func pickFolderNative() (string, error) {
	if runtime.GOOS == "darwin" {
		out, err := exec.Command("osascript", "-e", `POSIX path of (choose folder with prompt "选择 Deskflow-Go 文件接收目录")`).Output()
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(out)), nil
	}
	return "", nil
}

func openPermissionNative(kind string) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("当前平台不支持自动打开权限设置")
	}
	url := "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
	if kind == "input_monitoring" {
		url = "x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent"
	}
	return exec.Command("open", url).Start()
}

func openDirNative(dir string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", dir).Start()
	case "linux":
		return exec.Command("xdg-open", dir).Start()
	default:
		return fmt.Errorf("当前平台不支持自动打开目录")
	}
}
