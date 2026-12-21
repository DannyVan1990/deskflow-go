package ui

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"

	"deskflow-go/internal/config"
)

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
	if err := decodeJSON(r, &cfg, defaultMaxJSONBytes); err != nil {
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
	if err := decodeJSON(r, &body, defaultMaxJSONBytes); err != nil || body.IP == "" {
		writeErr(w, "无效的设备地址")
		return
	}
	if err := s.engine.QuickConnect(body.IP, body.Port, body.Fingerprint, body.Name); err != nil {
		writeErr(w, err.Error())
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
	if err := decodeJSON(r, &body, defaultMaxJSONBytes); err != nil || body.IP == "" {
		writeErr(w, "无效的设备地址")
		return
	}
	if err := s.engine.StartPairing(body.IP, body.Port, body.Name); err != nil {
		writeErr(w, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handlePairSubmit(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PairID string `json:"pairId"`
		Code   string `json:"code"`
	}
	if err := decodeJSON(r, &body, defaultMaxJSONBytes); err != nil {
		writeErr(w, "无效的配对请求")
		return
	}
	if err := s.engine.SubmitPairCode(body.PairID, body.Code); err != nil {
		writeErr(w, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handlePairCancel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PairID string `json:"pairId"`
	}
	_ = decodeJSON(r, &body, defaultMaxJSONBytes)
	s.engine.CancelPairing(body.PairID)
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.Start(); err != nil {
		writeErr(w, err.Error())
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
		writeErr(w, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleTrust(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Fingerprint string `json:"fingerprint"`
		Label       string `json:"label"`
	}
	if err := decodeJSON(r, &body, defaultMaxJSONBytes); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if err := s.engine.TLSManager().TrustFingerprint(body.Fingerprint, body.Label); err != nil {
		writeErr(w, err.Error())
		return
	}
	s.engine.Logger().Info("已信任设备证书指纹: %s", body.Fingerprint)
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := decodeJSON(r, &body, defaultMaxJSONBytes); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	_ = s.engine.TLSManager().RevokeFingerprint(body.Fingerprint)
	s.engine.Logger().Info("已取消配对设备")
	s.disconnectAfterRevoke()
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleRevokeAll(w http.ResponseWriter, r *http.Request) {
	for fp := range s.engine.TLSManager().TrustedList() {
		_ = s.engine.TLSManager().RevokeFingerprint(fp)
	}
	s.engine.Logger().Info("已清空所有已配对电脑")
	s.disconnectAfterRevoke()
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleRegen(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.TLSManager().Regenerate(); err != nil {
		writeErr(w, err.Error())
		return
	}
	s.engine.Logger().Info("已重新生成本机 TLS 1.3 证书")
	writeJSON(w, map[string]any{"ok": true, "fingerprint": s.engine.TLSManager().Fingerprint()})
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeErr(w, err.Error())
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, err.Error())
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 256<<20))
	if err != nil {
		writeErr(w, err.Error())
		return
	}
	if err := s.engine.SendFileBytes(hdr.Filename, data); err != nil {
		writeErr(w, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "fileName": hdr.Filename, "size": len(data)})
}

func (s *Server) handleSendLocalFiles(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Paths []string `json:"paths"`
	}
	if err := decodeJSON(r, &body, defaultMaxJSONBytes); err != nil || len(body.Paths) == 0 {
		writeErr(w, "未收到文件路径")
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
			writeErr(w, "暂不支持直接拖入文件夹，请拖入文件或压缩包")
			return
		}
		if err := s.engine.SendFile(p); err != nil {
			writeErr(w, err.Error())
			return
		}
		sent++
		lastName = info.Name()
	}
	if sent == 0 {
		writeErr(w, "未找到可发送的文件")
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
	_ = decodeJSON(r, &body, defaultMaxJSONBytes)
	_ = openPermissionNative(body.Kind)
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleReject(w http.ResponseWriter, r *http.Request) {
	s.engine.TLSManager().ClearUntrusted()
	s.engine.Logger().Info("已拒绝未知设备的连接请求")
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleOpenInbox(w http.ResponseWriter, r *http.Request) {
	dir := s.engine.Config().FileInboxDir
	_ = openDirNative(dir)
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
		writeErr(w, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "path": chosen})
}
