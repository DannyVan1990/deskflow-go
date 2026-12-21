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
	"strings"

	"deskflow-go/internal/core"
)

const defaultMaxJSONBytes int64 = 1 << 20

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

func writeErr(w http.ResponseWriter, msg string) {
	writeJSON(w, map[string]any{"ok": false, "error": msg})
}

func decodeJSON(r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = defaultMaxJSONBytes
	}
	return json.NewDecoder(io.LimitReader(r.Body, maxBytes)).Decode(dst)
}

func (s *Server) disconnectAfterRevoke() {
	if !s.engine.Status().Connected {
		return
	}
	if s.engine.Config().Mode == "server" {
		_ = s.engine.Restart()
	} else {
		s.engine.Stop()
	}
}
