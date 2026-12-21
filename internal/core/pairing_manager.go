package core

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"sync"
	"time"

	"deskflow-go/internal/protocol"
)

const (
	pairTTL         = 120 * time.Second
	pairMaxAttempts = 5
	pairLockoutDur  = 60 * time.Second
)

// PairingStatus is exposed to the local UI (zero crypto jargon).
type PairingStatus struct {
	Active       bool   `json:"active"`
	Role         string `json:"role,omitempty"` // "server" (show code) | "client" (enter code)
	PairID       string `json:"pairId,omitempty"`
	PeerName     string `json:"peerName,omitempty"`
	PeerOS       string `json:"peerOS,omitempty"`
	Code         string `json:"code,omitempty"` // only populated on server
	AttemptsLeft int    `json:"attemptsLeft,omitempty"`
	ExpiresAt    int64  `json:"expiresAt,omitempty"`
	ErrorMsg     string `json:"errorMsg,omitempty"`
}

type pairRateEntry struct {
	tokens    float64
	lastRefil time.Time
	lockedTil time.Time
}

type activePairSession struct {
	status PairingStatus
	conn   net.Conn

	// client-side fields for SubmitPairCode
	targetIP    string
	targetPort  int
	serverFP    string
	clientNonce []byte
	serverNonce []byte
	serverPub   []byte
	attempt     uint8
	resultCh    chan protocol.PairResultPayload
}

type pairManager struct {
	mu     sync.Mutex
	active *activePairSession
	rates  map[string]*pairRateEntry
	onWake func()
}

func newPairManager() *pairManager {
	return &pairManager{
		rates: make(map[string]*pairRateEntry),
	}
}

func (pm *pairManager) setOnWake(fn func()) {
	pm.mu.Lock()
	pm.onWake = fn
	pm.mu.Unlock()
}

func (pm *pairManager) status() *PairingStatus {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if pm.active == nil {
		return nil
	}
	st := pm.active.status
	if st.ExpiresAt > 0 && time.Now().Unix() > st.ExpiresAt {
		return nil
	}
	return &st
}

func (pm *pairManager) clearIfActive(sess *activePairSession) {
	pm.mu.Lock()
	if pm.active == sess {
		pm.active = nil
	}
	pm.mu.Unlock()
}

func (pm *pairManager) allowRequest(key string) (bool, string) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	now := time.Now()
	ent, ok := pm.rates[key]
	if !ok {
		ent = &pairRateEntry{tokens: 4, lastRefil: now}
		pm.rates[key] = ent
	}
	if now.Before(ent.lockedTil) {
		return false, "locked"
	}
	elapsed := now.Sub(ent.lastRefil).Seconds()
	ent.tokens += elapsed / 10.0 // 1 token per 10s
	if ent.tokens > 4 {
		ent.tokens = 4
	}
	ent.lastRefil = now
	if ent.tokens < 1 {
		return false, "locked"
	}
	ent.tokens -= 1
	return true, ""
}

func (pm *pairManager) allowPeer(fp, ip string) (bool, string) {
	if ok, reason := pm.allowRequest("fp:" + fp); !ok {
		return false, reason
	}
	if ip != "" {
		if ok, reason := pm.allowRequest("ip:" + ip); !ok {
			return false, reason
		}
	}
	return true, ""
}

func (pm *pairManager) lockKey(key string) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	ent, ok := pm.rates[key]
	if !ok {
		ent = &pairRateEntry{lastRefil: time.Now()}
		pm.rates[key] = ent
	}
	ent.lockedTil = time.Now().Add(pairLockoutDur)
}

func (pm *pairManager) lockPeer(fp, ip string) {
	pm.lockKey("fp:" + fp)
	if ip != "" {
		pm.lockKey("ip:" + ip)
	}
}

func newPairID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func randomNonce32() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

// CancelPairing cancels/rejects the current pairing session on either side.
func (e *Engine) CancelPairing(pairID string) {
	e.pairMgr.mu.Lock()
	sess := e.pairMgr.active
	if sess == nil || (pairID != "" && sess.status.PairID != pairID) {
		e.pairMgr.mu.Unlock()
		return
	}
	e.pairMgr.active = nil
	conn := sess.conn
	e.pairMgr.mu.Unlock()

	if conn != nil {
		_ = protocol.WriteFrame(conn, protocol.MsgPairCancel, nil, protocol.MaxControlFrameSize)
		_ = conn.Close()
	}
}

func (e *Engine) SetOnPairingWake(fn func()) {
	e.pairMgr.setOnWake(fn)
}
