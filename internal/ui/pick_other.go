//go:build !windows

package ui

import (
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
