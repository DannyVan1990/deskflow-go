package clipboard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"
)

const (
	FormatText  = "text"
	FormatPNG   = "png"
	FormatFiles = "files"
)

type Item struct {
	Format string
	Data   []byte
	Hash   string
}

func ComputeHash(format string, data []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(format))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func EncodeFiles(paths []string) []byte {
	b, _ := json.Marshal(paths)
	return b
}

func DecodeFiles(data []byte) ([]string, error) {
	var paths []string
	err := json.Unmarshal(data, &paths)
	return paths, err
}

type Watcher struct {
	ioMu           sync.Mutex // serializes platform clipboard read/write so ApplyRemote and pollOnce never race
	mu             sync.Mutex
	lastHash       string
	lastRemoteHash string
	lastFromRemote bool
	lastAppliedAt  time.Time
	lastChange     int64
	maxBytes       int
	pngEnabled     bool
	stopCh         chan struct{}
	running        bool
	onChange       func(Item)
}

func NewWatcher(maxMB int, pngEnabled bool, onChange func(Item)) *Watcher {
	if maxMB <= 0 {
		maxMB = 64
	}
	return &Watcher{
		maxBytes:   maxMB * 1024 * 1024,
		pngEnabled: pngEnabled,
		onChange:   onChange,
	}
}

func (w *Watcher) UpdateOptions(maxMB int, pngEnabled bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if maxMB <= 0 {
		maxMB = 64
	}
	w.maxBytes = maxMB * 1024 * 1024
	w.pngEnabled = pngEnabled
}

func (w *Watcher) Start() {
	w.mu.Lock()
	if w.running {
		w.mu.Unlock()
		return
	}
	w.running = true
	w.stopCh = make(chan struct{})
	w.lastChange = platformChangeCount()
	stopCh := w.stopCh
	w.mu.Unlock()

	go func() {
		ticker := time.NewTicker(120 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				w.pollOnce()
			}
		}
	}()
}

func (w *Watcher) Stop() {
	w.mu.Lock()
	if !w.running {
		w.mu.Unlock()
		return
	}
	w.running = false
	close(w.stopCh)
	w.mu.Unlock()
}

func (w *Watcher) ApplyRemote(item Item) error {
	w.ioMu.Lock()
	defer w.ioMu.Unlock()

	if item.Hash == "" {
		item.Hash = ComputeHash(item.Format, item.Data)
	}
	w.mu.Lock()
	if item.Hash == w.lastHash {
		w.lastFromRemote = true
		w.lastRemoteHash = item.Hash
		w.mu.Unlock()
		return nil
	}
	w.lastHash = item.Hash
	w.lastRemoteHash = item.Hash
	w.lastFromRemote = true
	w.mu.Unlock()

	if err := WritePlatform(item); err != nil {
		return err
	}
	w.mu.Lock()
	w.lastChange = platformChangeCount()
	w.lastAppliedAt = time.Now()
	w.mu.Unlock()
	return nil
}

func (w *Watcher) pollOnce() {
	w.ioMu.Lock()
	defer w.ioMu.Unlock()

	cc := platformChangeCount()
	w.mu.Lock()
	if cc != 0 && cc == w.lastChange {
		w.mu.Unlock()
		return
	}
	// Do NOT commit w.lastChange before the settle window expires or ReadPlatform succeeds,
	// otherwise copies made inside the 800ms window or during OpenClipboard contention are permanently lost.
	if !w.lastAppliedAt.IsZero() && time.Since(w.lastAppliedAt) < 800*time.Millisecond {
		w.mu.Unlock()
		return
	}
	maxBytes := w.maxBytes
	pngEnabled := w.pngEnabled
	w.mu.Unlock()

	item, ok, err := ReadPlatform(pngEnabled, maxBytes)
	if err != nil {
		return
	}
	w.mu.Lock()
	w.lastChange = cc
	w.mu.Unlock()
	if !ok || len(item.Data) == 0 || len(item.Data) > maxBytes {
		return
	}
	item.Hash = ComputeHash(item.Format, item.Data)

	w.mu.Lock()
	if item.Hash == w.lastHash || item.Hash == w.lastRemoteHash {
		w.mu.Unlock()
		return
	}
	w.lastHash = item.Hash
	w.lastFromRemote = false
	cb := w.onChange
	w.mu.Unlock()

	if cb != nil {
		cb(item)
	}
}

// ForcePush reads the current local clipboard (text/PNG only, never files or remote-originated items)
// and emits onChange so the peer receives the latest clipboard right on screen enter.
func (w *Watcher) ForcePush() {
	w.ioMu.Lock()
	defer w.ioMu.Unlock()

	cc := platformChangeCount()
	w.mu.Lock()
	// If local clipboard changeCount moved after the 800ms settle window, user copied something new locally.
	if cc != 0 && cc != w.lastChange {
		if w.lastAppliedAt.IsZero() || time.Since(w.lastAppliedAt) >= 800*time.Millisecond {
			w.lastChange = cc
			w.lastFromRemote = false
		}
	}
	if w.lastFromRemote {
		w.mu.Unlock()
		return
	}
	maxBytes := w.maxBytes
	pngEnabled := w.pngEnabled
	cb := w.onChange
	w.mu.Unlock()

	item, ok, err := ReadPlatform(pngEnabled, maxBytes)
	if err != nil || !ok || len(item.Data) == 0 || len(item.Data) > maxBytes {
		return
	}
	// Never auto-re-send files on every screen switch (prevents file bounce-back loops)
	if item.Format == FormatFiles {
		return
	}
	item.Hash = ComputeHash(item.Format, item.Data)
	w.mu.Lock()
	if item.Hash == w.lastRemoteHash {
		w.mu.Unlock()
		return
	}
	w.lastHash = item.Hash
	w.mu.Unlock()
	if cb != nil {
		cb(item)
	}
}
