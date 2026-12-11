package ui

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"deskflow-go/internal/config"
	"deskflow-go/internal/core"
)

//go:embed web/*
var webFS embed.FS

func FaviconPNG() []byte {
	data, _ := fs.ReadFile(webFS, "web/favicon.png")
	return data
}

type Server struct {
	engine *core.Engine
	token  string
	addr   string
	srv    *http.Server
}

func NewServer(engine *core.Engine) *Server {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return &Server{
		engine: engine,
		token:  hex.EncodeToString(b[:]),
	}
}

func (s *Server) Start(listenAddr string) (string, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", err
	}
	s.addr = ln.Addr().String()

	mux := http.NewServeMux()
	sub, _ := fs.Sub(webFS, "web")
	fileServer := http.FileServer(http.FS(sub))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
		if data, err := fs.ReadFile(sub, "favicon.png"); err == nil {
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(data)
			return
		}
	}
	if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			data, err := fs.ReadFile(sub, "index.html")
			if err != nil {
				http.Error(w, "ui missing", 500)
				return
			}
			cfg := s.engine.Config()
			theme := cfg.Theme
			if theme != "light" {
				theme = "dark"
			}
			material := cfg.Material
			if material != "solid" {
				material = "glass"
			}
			html := strings.ReplaceAll(string(data), "__DF_TOKEN__", s.token)
			html = strings.ReplaceAll(html, "__DF_THEME__", theme)
			html = strings.ReplaceAll(html, "__DF_MATERIAL__", material)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(html))
			return
		}
		fileServer.ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/state", s.auth(s.handleState))
	mux.HandleFunc("/api/config", s.auth(s.handleConfig))
	mux.HandleFunc("/api/connect", s.auth(s.handleQuickConnect))
	mux.HandleFunc("/api/pair/start", s.auth(s.handlePairStart))
	mux.HandleFunc("/api/pair/submit", s.auth(s.handlePairSubmit))
	mux.HandleFunc("/api/pair/cancel", s.auth(s.handlePairCancel))
	mux.HandleFunc("/api/start", s.auth(s.handleStart))
	mux.HandleFunc("/api/stop", s.auth(s.handleStop))
	mux.HandleFunc("/api/restart", s.auth(s.handleRestart))
	mux.HandleFunc("/api/tls/trust", s.auth(s.handleTrust))
	mux.HandleFunc("/api/tls/reject", s.auth(s.handleReject))
	mux.HandleFunc("/api/open-inbox", s.auth(s.handleOpenInbox))
	mux.HandleFunc("/api/pick-inbox", s.auth(s.handlePickInbox))
	mux.HandleFunc("/api/tls/revoke", s.auth(s.handleRevoke))
	mux.HandleFunc("/api/tls/revoke-all", s.auth(s.handleRevokeAll))
	mux.HandleFunc("/api/tls/regenerate", s.auth(s.handleRegen))
	mux.HandleFunc("/api/upload", s.auth(s.handleUpload))
	mux.HandleFunc("/api/send-local-files", s.auth(s.handleSendLocalFiles))
	mux.HandleFunc("/api/logs/clear", s.auth(s.handleClearLogs))
	mux.HandleFunc("/api/logs/stream", s.auth(s.handleLogStream))
	mux.HandleFunc("/api/permissions/open", s.auth(s.handleOpenPermission))

	s.srv = &http.Server{Handler: mux}
	go func() {
		_ = s.srv.Serve(ln)
	}()
	return fmt.Sprintf("http://%s/", s.addr), nil
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("X-DF-Token")
		if tok == "" {
			tok = r.URL.Query().Get("token")
		}
		if tok != s.token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"config":  s.engine.Config(),
		"status":  s.engine.Status(),
		"trusted": s.engine.TLSManager().TrustedList(),
		"logs":    s.engine.Logger().Snapshot(),
	})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var cfg config.Config
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&cfg); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if err := s.engine.UpdateConfig(&cfg); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "config": s.engine.Config()})
}

func (s *Server) handleQuickConnect(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP          string `json:"ip"`
		Port        int    `json:"port"`
		Fingerprint string `json:"fingerprint"`
		Name        string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.IP == "" {
		writeJSON(w, map[string]any{"ok": false, "error": "无效的设备地址"})
		return
	}
	if err := s.engine.QuickConnect(body.IP, body.Port, body.Fingerprint, body.Name); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handlePairStart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP   string `json:"ip"`
		Port int    `json:"port"`
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.IP == "" {
		writeJSON(w, map[string]any{"ok": false, "error": "无效的设备地址"})
		return
	}
	if err := s.engine.StartPairing(body.IP, body.Port, body.Name); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handlePairSubmit(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PairID string `json:"pairId"`
		Code   string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": "无效的配对请求"})
		return
	}
	if err := s.engine.SubmitPairCode(body.PairID, body.Code); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handlePairCancel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PairID string `json:"pairId"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	s.engine.CancelPairing(body.PairID)
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.Start(); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	s.engine.Stop()
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.Restart(); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleTrust(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Fingerprint string `json:"fingerprint"`
		Label       string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if err := s.engine.TLSManager().TrustFingerprint(body.Fingerprint, body.Label); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	s.engine.Logger().Info("已信任设备证书指纹: %s", body.Fingerprint)
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	_ = s.engine.TLSManager().RevokeFingerprint(body.Fingerprint)
	s.engine.Logger().Info("已取消配对设备")
	if s.engine.Status().Connected {
		if s.engine.Config().Mode == "server" {
			_ = s.engine.Restart()
		} else {
			s.engine.Stop()
		}
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleRevokeAll(w http.ResponseWriter, r *http.Request) {
	for fp := range s.engine.TLSManager().TrustedList() {
		_ = s.engine.TLSManager().RevokeFingerprint(fp)
	}
	s.engine.Logger().Info("已清空所有已配对电脑")
	if s.engine.Status().Connected {
		if s.engine.Config().Mode == "server" {
			_ = s.engine.Restart()
		} else {
			s.engine.Stop()
		}
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleRegen(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.TLSManager().Regenerate(); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	s.engine.Logger().Info("已重新生成本机 TLS 1.3 证书")
	writeJSON(w, map[string]any{"ok": true, "fingerprint": s.engine.TLSManager().Fingerprint()})
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 256<<20))
	if err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if err := s.engine.SendFileBytes(hdr.Filename, data); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "fileName": hdr.Filename, "size": len(data)})
}

func (s *Server) handleSendLocalFiles(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Paths []string `json:"paths"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || len(body.Paths) == 0 {
		writeJSON(w, map[string]any{"ok": false, "error": "未收到文件路径"})
		return
	}
	sent := 0
	var lastName string
	for _, p := range body.Paths {
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if info.IsDir() {
			writeJSON(w, map[string]any{"ok": false, "error": "暂不支持直接拖入文件夹，请拖入文件或压缩包"})
			return
		}
		if err := s.engine.SendFile(p); err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		sent++
		lastName = info.Name()
	}
	if sent == 0 {
		writeJSON(w, map[string]any{"ok": false, "error": "未找到可发送的文件"})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "count": sent, "fileName": lastName})
}

func (s *Server) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	s.engine.Logger().Clear()
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleLogStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := s.engine.Logger().Subscribe()
	defer s.engine.Logger().Unsubscribe(ch)

	for {
		select {
		case <-r.Context().Done():
			return
		case entry := <-ch:
			b, _ := json.Marshal(entry)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			flusher.Flush()
		}
	}
}

func (s *Server) handleOpenPermission(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind string `json:"kind"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if runtime.GOOS == "darwin" {
		url := "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
		if body.Kind == "input_monitoring" {
			url = "x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent"
		}
		_ = exec.Command("open", url).Start()
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleReject(w http.ResponseWriter, r *http.Request) {
	s.engine.TLSManager().ClearUntrusted()
	s.engine.Logger().Info("已拒绝未知设备的连接请求")
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleOpenInbox(w http.ResponseWriter, r *http.Request) {
	dir := s.engine.Config().FileInboxDir
	if runtime.GOOS == "darwin" {
		_ = exec.Command("open", dir).Start()
	} else if runtime.GOOS == "windows" {
		_ = exec.Command("explorer", dir).Start()
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handlePickInbox(w http.ResponseWriter, r *http.Request) {
	chosen, err := pickFolderNative()
	if err != nil {
		writeJSON(w, map[string]any{"ok": false, "canceled": true})
		return
	}
	if chosen == "" {
		writeJSON(w, map[string]any{"ok": false, "canceled": true})
		return
	}
	cfg := s.engine.Config()
	cfg.FileInboxDir = chosen
	if err := s.engine.UpdateConfig(cfg); err != nil {
		writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "path": chosen})
}
