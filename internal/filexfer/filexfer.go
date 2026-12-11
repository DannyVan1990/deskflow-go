package filexfer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const ChunkSize = 64 * 1024 // 256 KiB per chunk

type TransferStatus struct {
	ID         string `json:"id"`
	Direction  string `json:"direction"` // "send" or "recv"
	FileName   string `json:"fileName"`
	TotalBytes int64  `json:"totalBytes"`
	DoneBytes  int64  `json:"doneBytes"`
	State      string `json:"state"` // "pending", "transferring", "done", "error", "canceled"
	SavedPath  string `json:"savedPath,omitempty"`
	Error      string `json:"error,omitempty"`
	UpdatedAt  string `json:"updatedAt"`
}

type incomingTransfer struct {
	id         string
	fileName   string
	totalBytes int64
	doneBytes  int64
	expected   string
	tmpPath    string
	finalPath  string
	file       *os.File
	hasher     hash.Hash
}

type Manager struct {
	mu       sync.Mutex
	inboxDir string
	incoming map[string]*incomingTransfer
	history  []TransferStatus
	onDone   func(st TransferStatus)
}

func NewManager(inboxDir string) *Manager {
	return &Manager{
		inboxDir: inboxDir,
		incoming: make(map[string]*incomingTransfer),
	}
}

func (m *Manager) SetInboxDir(dir string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inboxDir = dir
}

func (m *Manager) SetOnDone(fn func(st TransferStatus)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onDone = fn
}

func NewTransferID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func SanitizeFileName(name string) (string, error) {
	name = strings.ReplaceAll(name, "\\", "/")
	base := filepath.Base(name)
	base = strings.TrimSpace(base)
	if base == "" || base == "." || base == ".." || strings.ContainsRune(base, 0) {
		return "", errors.New("invalid file name")
	}
	return base, nil
}

func ComputeFileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func (m *Manager) StartReceive(id, rawFileName string, totalBytes int64, expectedSHA string) error {
	cleanName, err := SanitizeFileName(rawFileName)
	if err != nil {
		return err
	}
	if totalBytes < 0 {
		return errors.New("negative file size")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := os.MkdirAll(m.inboxDir, 0755); err != nil {
		return err
	}
	finalPath := uniquePath(m.inboxDir, cleanName)
	tmpPath := finalPath + ".part"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	m.incoming[id] = &incomingTransfer{
		id:         id,
		fileName:   cleanName,
		totalBytes: totalBytes,
		expected:   strings.ToLower(strings.TrimSpace(expectedSHA)),
		tmpPath:    tmpPath,
		finalPath:  finalPath,
		file:       f,
		hasher:     sha256.New(),
	}
	m.upsertHistoryLocked(TransferStatus{
		ID:         id,
		Direction:  "recv",
		FileName:   cleanName,
		TotalBytes: totalBytes,
		DoneBytes:  0,
		State:      "transferring",
		UpdatedAt:  time.Now().Format("15:04:05"),
	})
	return nil
}

func (m *Manager) WriteChunk(id string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tr, ok := m.incoming[id]
	if !ok {
		return errors.New("unknown transfer id")
	}
	if tr.doneBytes+int64(len(data)) > tr.totalBytes {
		m.abortLocked(tr, "received bytes exceed declared file size")
		return errors.New("received bytes exceed declared file size")
	}
	if _, err := tr.file.Write(data); err != nil {
		m.abortLocked(tr, err.Error())
		return err
	}
	_, _ = tr.hasher.Write(data)
	tr.doneBytes += int64(len(data))
	m.upsertHistoryLocked(TransferStatus{
		ID:         id,
		Direction:  "recv",
		FileName:   tr.fileName,
		TotalBytes: tr.totalBytes,
		DoneBytes:  tr.doneBytes,
		State:      "transferring",
		UpdatedAt:  time.Now().Format("15:04:05"),
	})
	return nil
}

func (m *Manager) FinishReceive(id, announcedSHA string) (TransferStatus, error) {
	m.mu.Lock()
	tr, ok := m.incoming[id]
	if !ok {
		m.mu.Unlock()
		return TransferStatus{}, errors.New("unknown transfer id")
	}
	delete(m.incoming, id)
	_ = tr.file.Close()

	actual := hex.EncodeToString(tr.hasher.Sum(nil))
	want := tr.expected
	if want == "" {
		want = strings.ToLower(strings.TrimSpace(announcedSHA))
	}
	if tr.doneBytes != tr.totalBytes || (want != "" && actual != want) {
		_ = os.Remove(tr.tmpPath)
		errMsg := fmt.Sprintf("integrity check failed (bytes %d/%d)", tr.doneBytes, tr.totalBytes)
		st := TransferStatus{
			ID:         id,
			Direction:  "recv",
			FileName:   tr.fileName,
			TotalBytes: tr.totalBytes,
			DoneBytes:  tr.doneBytes,
			State:      "error",
			Error:      errMsg,
			UpdatedAt:  time.Now().Format("15:04:05"),
		}
		m.upsertHistoryLocked(st)
		m.mu.Unlock()
		return st, errors.New(errMsg)
	}
	if err := os.Rename(tr.tmpPath, tr.finalPath); err != nil {
		_ = os.Remove(tr.tmpPath)
		st := TransferStatus{
			ID:        id,
			Direction: "recv",
			FileName:  tr.fileName,
			State:     "error",
			Error:     err.Error(),
			UpdatedAt: time.Now().Format("15:04:05"),
		}
		m.upsertHistoryLocked(st)
		m.mu.Unlock()
		return st, err
	}
	st := TransferStatus{
		ID:         id,
		Direction:  "recv",
		FileName:   tr.fileName,
		TotalBytes: tr.totalBytes,
		DoneBytes:  tr.doneBytes,
		State:      "done",
		SavedPath:  tr.finalPath,
		UpdatedAt:  time.Now().Format("15:04:05"),
	}
	m.upsertHistoryLocked(st)
	cb := m.onDone
	m.mu.Unlock()
	if cb != nil {
		cb(st)
	}
	return st, nil
}

func (m *Manager) RecordSend(st TransferStatus) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st.UpdatedAt = time.Now().Format("15:04:05")
	m.upsertHistoryLocked(st)
}

func (m *Manager) History() []TransferStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]TransferStatus, len(m.history))
	copy(out, m.history)
	return out
}

func (m *Manager) abortLocked(tr *incomingTransfer, reason string) {
	delete(m.incoming, tr.id)
	_ = tr.file.Close()
	_ = os.Remove(tr.tmpPath)
	m.upsertHistoryLocked(TransferStatus{
		ID:         tr.id,
		Direction:  "recv",
		FileName:   tr.fileName,
		TotalBytes: tr.totalBytes,
		DoneBytes:  tr.doneBytes,
		State:      "error",
		Error:      reason,
		UpdatedAt:  time.Now().Format("15:04:05"),
	})
}

func (m *Manager) upsertHistoryLocked(st TransferStatus) {
	for i := range m.history {
		if m.history[i].ID == st.ID {
			m.history[i] = st
			return
		}
	}
	m.history = append([]TransferStatus{st}, m.history...)
	if len(m.history) > 30 {
		m.history = m.history[:30]
	}
}

func uniquePath(dir, name string) string {
	candidate := filepath.Join(dir, name)
	if _, err := os.Stat(candidate); os.IsNotExist(err) {
		return candidate
	}
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	for i := 1; i < 1000; i++ {
		c := filepath.Join(dir, fmt.Sprintf("%s (%d)%s", base, i, ext))
		if _, err := os.Stat(c); os.IsNotExist(err) {
			return c
		}
	}
	return filepath.Join(dir, fmt.Sprintf("%s_%d%s", base, time.Now().Unix(), ext))
}
