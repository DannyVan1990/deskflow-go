//go:build windows

package ui

import (
	"os/exec"
	"strings"
	"syscall"
)

func pickFolderNative() (string, error) {
	ps := `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ` +
		`Add-Type -AssemblyName System.Windows.Forms; ` +
		`$owner = New-Object System.Windows.Forms.Form; $owner.TopMost = $true; ` +
		`$f = New-Object System.Windows.Forms.FolderBrowserDialog; ` +
		`$f.Description = '选择 Deskflow-Go 文件接收目录'; ` +
		`$f.UseDescriptionForTitle = $true; ` +
		`if ($f.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $f.SelectedPath }; ` +
		`$owner.Dispose()`
	cmd := exec.Command("powershell", "-NoProfile", "-STA", "-WindowStyle", "Hidden", "-Command", ps)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func openPermissionNative(kind string) error {
	return nil
}

func openDirNative(dir string) error {
	return exec.Command("explorer", dir).Start()
}
