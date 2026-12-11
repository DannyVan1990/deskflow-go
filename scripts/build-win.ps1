param(
    [string]$OutDir = "dist\windows-amd64"
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $RootDir

Write-Host "==> 编译 DeskflowGo.exe (windows/amd64, 纯 Go 零 CGO)..."
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"

go build -trimpath -ldflags="-s -w -H windowsgui" -o "$OutDir\DeskflowGo.exe" ./cmd/deskflow-go

Write-Host ""
Write-Host "✅ 编译完成: $RootDir\$OutDir\DeskflowGo.exe"
Write-Host "👉 双击 DeskflowGo.exe 即可启动（首次连接请在 Windows 防火墙允许局域网 24800 端口）。"
