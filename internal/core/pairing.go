package core

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	"deskflow-go/internal/protocol"
	"deskflow-go/internal/tlsauth"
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
	mu      sync.Mutex
	active  *activePairSession
	rates   map[string]*pairRateEntry
	onWake  func()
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

// servePairConn handles an incoming ChannelPair ('P') connection on the server.
func (e *Engine) servePairConn(conn net.Conn, clientFP string) {
	defer conn.Close()
	if clientFP == "" {
		return
	}
	remoteIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	if ok, reason := e.pairMgr.allowRequest("fp:" + clientFP); !ok {
		_ = protocol.WriteJSON(conn, protocol.MsgPairResult, protocol.PairResultPayload{OK: false, Reason: reason}, protocol.MaxControlFrameSize)
		return
	}
	if remoteIP != "" {
		if ok, reason := e.pairMgr.allowRequest("ip:" + remoteIP); !ok {
			_ = protocol.WriteJSON(conn, protocol.MsgPairResult, protocol.PairResultPayload{OK: false, Reason: reason}, protocol.MaxControlFrameSize)
			return
		}
	}

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	frame, err := protocol.ReadFrame(conn, protocol.MaxControlFrameSize)
	if err != nil || frame.Type != protocol.MsgPairInit {
		return
	}
	var initMsg protocol.PairInitPayload
	if err := json.Unmarshal(frame.Payload, &initMsg); err != nil || len(initMsg.ClientNonce) < 16 {
		return
	}
	if initMsg.DeviceName == "" {
		initMsg.DeviceName = "附近设备"
	}

	code, err := tlsauth.GenerateSixDigitCode()
	if err != nil {
		return
	}
	pairID := newPairID()
	spakeSrv, err := tlsauth.NewSPAKE2Server(code, pairID)
	if err != nil {
		return
	}
	srvNonce := randomNonce32()
	expiresAt := time.Now().Add(pairTTL)

	e.pairMgr.mu.Lock()
	if e.pairMgr.active != nil && time.Now().Unix() <= e.pairMgr.active.status.ExpiresAt {
		e.pairMgr.mu.Unlock()
		_ = protocol.WriteJSON(conn, protocol.MsgPairResult, protocol.PairResultPayload{OK: false, Reason: "busy"}, protocol.MaxControlFrameSize)
		return
	}
	sess := &activePairSession{
		status: PairingStatus{
			Active:       true,
			Role:         "server",
			PairID:       pairID,
			PeerName:     initMsg.DeviceName,
			PeerOS:       initMsg.OS,
			Code:         code,
			AttemptsLeft: pairMaxAttempts,
			ExpiresAt:    expiresAt.Unix(),
		},
		conn: conn,
	}
	e.pairMgr.active = sess
	wake := e.pairMgr.onWake
	e.pairMgr.mu.Unlock()

	defer func() {
		e.pairMgr.mu.Lock()
		if e.pairMgr.active == sess {
			e.pairMgr.active = nil
		}
		e.pairMgr.mu.Unlock()
	}()

	cfg := e.Config()
	ch := protocol.PairChallengePayload{
		PairID:       pairID,
		ServerName:   cfg.ComputerName,
		ServerOS:     runtime.GOOS,
		ServerNonce:  srvNonce,
		ServerPub:    spakeSrv.PublicY(),
		ExpiresInSec: int(pairTTL.Seconds()),
		MaxAttempts:  pairMaxAttempts,
	}
	if err := protocol.WriteJSON(conn, protocol.MsgPairChallenge, ch, protocol.MaxControlFrameSize); err != nil {
		return
	}

	e.logger.Info("收到配对请求: %s (%s)，已弹出 6 位配对码", initMsg.DeviceName, remoteIP)
	if wake != nil {
		go wake()
	}

	myFP := e.tlsMgr.Fingerprint()
	attemptsLeft := pairMaxAttempts

	for attemptsLeft > 0 {
		_ = conn.SetReadDeadline(expiresAt)
		f, err := protocol.ReadFrame(conn, protocol.MaxControlFrameSize)
		if err != nil {
			return
		}
		switch f.Type {
		case protocol.MsgPairCancel:
			e.logger.Info("对方已取消配对请求: %s", initMsg.DeviceName)
			return
		case protocol.MsgPairProof:
			var proof protocol.PairProofPayload
			if err := json.Unmarshal(f.Payload, &proof); err != nil || proof.PairID != pairID {
				return
			}
			srvConfirm, ok := spakeSrv.VerifyClient(proof.ClientPub, proof.ClientConfirm, clientFP, myFP, initMsg.ClientNonce, srvNonce)
			if ok {
				_ = e.tlsMgr.TrustFingerprint(clientFP, initMsg.DeviceName)
				_ = protocol.WriteJSON(conn, protocol.MsgPairResult, protocol.PairResultPayload{
					PairID:        pairID,
					OK:            true,
					ServerConfirm: srvConfirm,
					AttemptsLeft:  uint8(attemptsLeft),
				}, protocol.MaxControlFrameSize)
				e.logger.Info("配对成功并已记住设备: %s", initMsg.DeviceName)
				return
			}
			attemptsLeft--
			reason := "wrong_code"
			if attemptsLeft == 0 {
				reason = "locked"
				e.pairMgr.lockKey("fp:" + clientFP)
				if remoteIP != "" {
					e.pairMgr.lockKey("ip:" + remoteIP)
				}
			}
			e.pairMgr.mu.Lock()
			if e.pairMgr.active == sess {
				sess.status.AttemptsLeft = attemptsLeft
			}
			e.pairMgr.mu.Unlock()
			_ = protocol.WriteJSON(conn, protocol.MsgPairResult, protocol.PairResultPayload{
				PairID:       pairID,
				OK:           false,
				AttemptsLeft: uint8(attemptsLeft),
				Reason:       reason,
			}, protocol.MaxControlFrameSize)
		}
	}
}

// StartPairing initiates a first-time 6-digit pairing modal against target server ip:port.
func (e *Engine) StartPairing(ip string, port int, peerName string) error {
	if port < 1024 || port > 65535 {
		port = 24800
	}
	e.CancelPairing("")

	addr := fmt.Sprintf("%s:%d", ip, port)
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, e.tlsMgr.ClientTLSConfigForPair())
	if err != nil {
		return fmt.Errorf("无法连接目标电脑 %s: %w", ip, err)
	}
	serverFP := tlsauth.PeerCertFingerprint(conn)
	if serverFP == "" {
		_ = conn.Close()
		return errors.New("目标设备身份校验失败")
	}
	if _, err := conn.Write([]byte{protocol.ChannelPair}); err != nil {
		_ = conn.Close()
		return err
	}

	cfg := e.Config()
	cliNonce := randomNonce32()
	initMsg := protocol.PairInitPayload{
		DeviceName:  cfg.ComputerName,
		OS:          runtime.GOOS,
		ClientNonce: cliNonce,
	}
	if err := protocol.WriteJSON(conn, protocol.MsgPairInit, initMsg, protocol.MaxControlFrameSize); err != nil {
		_ = conn.Close()
		return err
	}

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	frame, err := protocol.ReadFrame(conn, protocol.MaxControlFrameSize)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("等待对方配对响应超时: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	if frame.Type == protocol.MsgPairResult {
		_ = conn.Close()
		var res protocol.PairResultPayload
		_ = json.Unmarshal(frame.Payload, &res)
		switch res.Reason {
		case "busy":
			return errors.New("对方正在处理其他配对请求，请稍后再试")
		case "locked":
			return errors.New("尝试过于频繁，请 1 分钟后再试")
		default:
			return errors.New("对方拒绝了配对请求")
		}
	}
	if frame.Type != protocol.MsgPairChallenge {
		_ = conn.Close()
		return errors.New("配对握手响应异常")
	}

	var ch protocol.PairChallengePayload
	if err := json.Unmarshal(frame.Payload, &ch); err != nil || ch.PairID == "" || len(ch.ServerPub) == 0 {
		_ = conn.Close()
		return errors.New("配对参数异常")
	}
	if ch.ServerName == "" {
		ch.ServerName = peerName
	}
	if ch.ExpiresInSec <= 0 {
		ch.ExpiresInSec = int(pairTTL.Seconds())
	}
	if ch.MaxAttempts <= 0 {
		ch.MaxAttempts = pairMaxAttempts
	}

	sess := &activePairSession{
		status: PairingStatus{
			Active:       true,
			Role:         "client",
			PairID:       ch.PairID,
			PeerName:     ch.ServerName,
			PeerOS:       ch.ServerOS,
			AttemptsLeft: ch.MaxAttempts,
			ExpiresAt:    time.Now().Add(time.Duration(ch.ExpiresInSec) * time.Second).Unix(),
		},
		conn:        conn,
		targetIP:    ip,
		targetPort:  port,
		serverFP:    serverFP,
		clientNonce: cliNonce,
		serverNonce: ch.ServerNonce,
		serverPub:   ch.ServerPub,
		resultCh:    make(chan protocol.PairResultPayload, 4),
	}

	e.pairMgr.mu.Lock()
	e.pairMgr.active = sess
	e.pairMgr.mu.Unlock()

	// Background reader listens for MsgPairResult or server-side MsgPairCancel/close
	go func() {
		defer func() {
			_ = conn.Close()
			e.pairMgr.mu.Lock()
			if e.pairMgr.active == sess {
				e.pairMgr.active = nil
			}
			e.pairMgr.mu.Unlock()
		}()
		for {
			f, err := protocol.ReadFrame(conn, protocol.MaxControlFrameSize)
			if err != nil {
				select {
				case sess.resultCh <- protocol.PairResultPayload{OK: false, Reason: "rejected"}:
				default:
				}
				return
			}
			switch f.Type {
			case protocol.MsgPairCancel:
				select {
				case sess.resultCh <- protocol.PairResultPayload{OK: false, Reason: "rejected"}:
				default:
				}
				return
			case protocol.MsgPairResult:
				var res protocol.PairResultPayload
				if json.Unmarshal(f.Payload, &res) == nil {
					select {
					case sess.resultCh <- res:
					default:
					}
					if res.OK || res.AttemptsLeft == 0 {
						return
					}
				}
			}
		}
	}()

	return nil
}

// SubmitPairCode submits the user-entered 6-digit pairing code to the server.
func (e *Engine) SubmitPairCode(pairID, rawCode string) error {
	code := strings.ReplaceAll(strings.TrimSpace(rawCode), " ", "")
	if len(code) != 6 {
		return errors.New("请输入 6 位数字配对码")
	}

	e.pairMgr.mu.Lock()
	sess := e.pairMgr.active
	if sess == nil || sess.status.Role != "client" || (pairID != "" && sess.status.PairID != pairID) {
		e.pairMgr.mu.Unlock()
		return errors.New("当前没有进行中的配对，请重新点击连接")
	}
	sess.attempt++
	attempt := sess.attempt
	conn := sess.conn
	pid := sess.status.PairID
	srvFP := sess.serverFP
	cliNonce := sess.clientNonce
	srvNonce := sess.serverNonce
	srvPub := sess.serverPub
	targetIP := sess.targetIP
	targetPort := sess.targetPort
	peerName := sess.status.PeerName
	resCh := sess.resultCh
	e.pairMgr.mu.Unlock()

	spakeCli, err := tlsauth.ComputeSPAKE2Client(code, pid, srvPub, e.tlsMgr.Fingerprint(), srvFP, cliNonce, srvNonce)
	if err != nil {
		return errors.New("配对校验异常，请重试")
	}
	if err := protocol.WriteJSON(conn, protocol.MsgPairProof, protocol.PairProofPayload{
		PairID:        pid,
		Attempt:       attempt,
		ClientPub:     spakeCli.PublicX(),
		ClientConfirm: spakeCli.ClientConfirm(),
	}, protocol.MaxControlFrameSize); err != nil {
		return errors.New("配对连接已断开，请重新发起")
	}

	select {
	case res := <-resCh:
		if res.OK {
			if !spakeCli.VerifyServer(res.ServerConfirm) {
				e.CancelPairing(pid)
				return errors.New("配对验证未通过，请重试")
			}
			_ = e.tlsMgr.TrustFingerprint(srvFP, peerName)
			e.pairMgr.mu.Lock()
			if e.pairMgr.active == sess {
				e.pairMgr.active = nil
			}
			e.pairMgr.mu.Unlock()
			_ = conn.Close()

			cfg := e.Config()
			cfg.Mode = "client"
			cfg.ServerHost = targetIP
			cfg.Port = targetPort
			if err := e.UpdateConfig(cfg); err != nil {
				return err
			}
			e.logger.Info("配对成功，正在自动连接 %s...", peerName)
			return e.Restart()
		}

		msg := "配对码不正确，请重新输入"
		switch res.Reason {
		case "wrong_code":
			if res.AttemptsLeft > 0 {
				msg = fmt.Sprintf("配对码不正确，还可尝试 %d 次", res.AttemptsLeft)
			} else {
				msg = "输错次数过多，已暂时锁定，请 1 分钟后再试"
			}
		case "locked":
			msg = "输错次数过多，已暂时锁定，请 1 分钟后再试"
		case "rejected":
			msg = "对方已拒绝或取消本次配对"
		}
		e.pairMgr.mu.Lock()
		if e.pairMgr.active == sess {
			sess.status.AttemptsLeft = int(res.AttemptsLeft)
			sess.status.ErrorMsg = msg
			if res.AttemptsLeft == 0 || res.Reason == "rejected" || res.Reason == "locked" {
				e.pairMgr.active = nil
			}
		}
		e.pairMgr.mu.Unlock()
		return errors.New(msg)

	case <-time.After(10 * time.Second):
		return errors.New("验证超时，请重试")
	}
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
