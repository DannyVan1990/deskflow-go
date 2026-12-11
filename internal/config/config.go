package config

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
)

type Config struct {
	ComputerName      string `json:"computerName"`
	Mode              string `json:"mode"` // "server" or "client"
	Port              int    `json:"port"`
	BindAddress       string `json:"bindAddress"`
	ServerHost        string `json:"serverHost"`
	TLSEnabled        bool   `json:"tlsEnabled"`
	RequireClientCert bool   `json:"requireClientCert"`
	AutoPair          bool   `json:"autoPair"`
	AutoConnect       bool   `json:"autoConnect"` // Auto-start sharing & reconnect on app launch
	ClientEdge        string `json:"clientEdge"`
	ClipboardEnabled  bool   `json:"clipboardEnabled"`
	ClipboardMaxMB    int    `json:"clipboardMaxMB"`
	ClipboardPNG      bool   `json:"clipboardPNG"`
	FileTransfer      bool   `json:"fileTransfer"`
	FileInboxDir      string `json:"fileInboxDir"`
	AutoAcceptFileMB  int    `json:"autoAcceptFileMB"`
	MapCapsLockToCtrl bool   `json:"mapCapsLockToCtrl"`
	SwapCmdCtrl       bool   `json:"swapCmdCtrl"`
	PreventSleep      bool   `json:"preventSleep"`
	LogLevel          string `json:"logLevel"`
	LogToFile         bool   `json:"logToFile"`
	LogFilePath       string `json:"logFilePath"`
	StartMinimized    bool   `json:"startMinimized"`
	CloseToTray       bool   `json:"closeToTray"`
	Language          string `json:"language"`
	Theme             string `json:"theme"`    // "dark" or "light"
	Material          string `json:"material"` // "glass" or "solid"
}

func DefaultDir() string {
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "DeskflowGo")
}

func DefaultInboxDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(DefaultDir(), "Inbox")
	}
	return filepath.Join(home, "Downloads", "DeskflowInbox")
}

func Default() *Config {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "Deskflow-PC"
	}
	host = SanitizeName(host)
	return &Config{
		ComputerName:      host,
		Mode:              "server",
		Port:              24800,
		BindAddress:       "0.0.0.0",
		ServerHost:        "",
		TLSEnabled:        true,
		RequireClientCert: true,
		AutoPair:          false,
		AutoConnect:       true,
		ClientEdge:        "right",
		ClipboardEnabled:  true,
		ClipboardMaxMB:    64,
		ClipboardPNG:      true,
		FileTransfer:      true,
		FileInboxDir:      DefaultInboxDir(),
		AutoAcceptFileMB:  50,
		MapCapsLockToCtrl: false,
		SwapCmdCtrl:       false,
		PreventSleep:      false,
		LogLevel:          "info",
		LogToFile:         false,
		LogFilePath:       filepath.Join(DefaultDir(), "deskflow-go.log"),
		StartMinimized:    false,
		CloseToTray:       true,
		Language:          "zh-CN",
		Theme:             "dark",
		Material:          "glass",
	}
}

func SanitizeName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	res := b.String()
	if res == "" {
		return "Deskflow-Node"
	}
	if len(res) > 48 {
		res = res[:48]
	}
	return res
}

func Path() string {
	return filepath.Join(DefaultDir(), "config.json")
}

func Load() (*Config, error) {
	cfg := Default()
	data, err := os.ReadFile(Path())
	if err != nil {
		if os.IsNotExist(err) {
			_ = Save(cfg)
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return Default(), err
	}
	cfg.Normalize()
	return cfg, nil
}

func (c *Config) Normalize() {
	c.ComputerName = SanitizeName(c.ComputerName)
	if c.Mode != "server" && c.Mode != "client" {
		c.Mode = "server"
	}
	if c.Port < 1024 || c.Port > 65535 {
		c.Port = 24800
	}
	if c.BindAddress == "" {
		c.BindAddress = "0.0.0.0"
	}
	switch c.ClientEdge {
	case "left", "right", "top", "bottom":
	default:
		c.ClientEdge = "right"
	}
	if c.ClipboardMaxMB < 1 {
		c.ClipboardMaxMB = 64
	}
	if c.ClipboardMaxMB > 512 {
		c.ClipboardMaxMB = 512
	}
	if c.FileInboxDir == "" {
		c.FileInboxDir = DefaultInboxDir()
	}
	if c.AutoAcceptFileMB < 0 {
		c.AutoAcceptFileMB = 0
	}
	if c.Theme != "light" && c.Theme != "dark" {
		c.Theme = "dark"
	}
	if c.Material != "solid" && c.Material != "glass" {
		c.Material = "glass"
	}
}

func Save(cfg *Config) error {
	cfg.Normalize()
	dir := DefaultDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := Path() + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, Path())
}

// LocalIPs returns valid LAN IPv4 addresses, filtering out loopback and 169.254.x.x link-local addresses.
func LocalIPs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var ips []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			v4 := ip.To4()
			if v4 == nil {
				continue
			}
			ips = append(ips, v4.String())
		}
	}
	return ips
}
