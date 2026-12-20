package core

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"deskflow-go/internal/clipboard"
	"deskflow-go/internal/config"
	"deskflow-go/internal/discovery"
	"deskflow-go/internal/filexfer"
	"deskflow-go/internal/input"
	"deskflow-go/internal/netqos"
	"deskflow-go/internal/sysqos"
	"deskflow-go/internal/protocol"
	"deskflow-go/internal/tlsauth"
)

const AppVersion = "1.1.24"

var errPairRequired = errors.New("peer requires fresh pairing")

type Status struct {
	Running         bool                      `json:"running"`
	Mode            string                    `json:"mode"`
	Connected       bool                      `json:"connected"`
	PeerName        string                    `json:"peerName"`
	PeerOS          string                    `json:"peerOS"`
	PeerAddr        string                    `json:"peerAddr"`
	TLSEnabled      bool                      `json:"tlsEnabled"`
	Fingerprint     string                    `json:"fingerprint"`
	UntrustedPeer   string                    `json:"untrustedPeer"`
	LocalIPs        []string                  `json:"localIPs"`
	PermOK          bool                      `json:"permOK"`
	PermMessage     string                    `json:"permMessage"`
	RemoteActive    bool                      `json:"remoteActive"`
	Transfers       []filexfer.TransferStatus `json:"transfers"`
	DiscoveredPeers []discovery.Peer          `json:"discoveredPeers"`
	Pairing         *PairingStatus            `json:"pairing,omitempty"`
	Version         string                    `json:"version"`
}

type ctrlOutMsg struct {
	msgType protocol.MsgType
	payload any
}

type Engine struct {
	mu          sync.Mutex
	cfg         *config.Config
	tlsMgr      *tlsauth.Manager
	logger      *Logger
	inputEng    input.Engine
	clipWatcher *clipboard.Watcher
	fileMgr     *filexfer.Manager
	pacer       *filexfer.Pacer
	disc        *discovery.Service
	pairMgr     *pairManager

	running  bool
	stopCh   chan struct{}
	listener net.Listener

	ctrlMu     sync.Mutex
	ctrlConn   net.Conn
	ctrlHigh   chan ctrlOutMsg
	moveMu     sync.Mutex
	pendingMov    protocol.MouseMovePayload
	hasPendingMov bool
	moveWake   chan struct{}

	dataMu   sync.Mutex
	dataConn net.Conn

	// Hot-path lock dedicated to OS input hooks (isolated from UI/file/network locks to prevent hook timeouts)
	inputMu      sync.Mutex
	connected    bool
	peerName     string
	peerOS       string
	peerAddr     string
	peerW        int
	peerH        int
	remoteActive bool
	remoteX      float64
	remoteY      float64
	activeEpoch  uint64
	lastReturn   time.Time

	// Client-side Epoch & Entered gating (prevents stale/out-of-order move frames from moving local cursor)
	clientEntered int32  // atomic 0/1
	clientEpoch   uint64 // atomic
}

func NewEngine(cfg *config.Config, tlsMgr *tlsauth.Manager, logger *Logger) *Engine {
	cfg.AutoPair = false
	tlsMgr.SetAutoPair(false)
	disc := discovery.NewService(tlsMgr.Fingerprint())
	disc.StartListener()

	e := &Engine{
		cfg:      cfg,
		tlsMgr:   tlsMgr,
		logger:   logger,
		inputEng: input.NewEngine(),
		fileMgr:  filexfer.NewManager(cfg.FileInboxDir),
		pacer:    filexfer.NewPacer(),
		disc:     disc,
		pairMgr:  newPairManager(),
		ctrlHigh: make(chan ctrlOutMsg, 256),
		moveWake: make(chan struct{}, 1),
		peerW:    1920,
		peerH:    1080,
	}
	e.tlsMgr.SetUntrustedCallback(func(fp string) {
		e.logger.Warn("拦截到未配对设备的连接请求，请通过 6 位配对码完成首次配对")
	})
	e.fileMgr.SetOnDone(func(st filexfer.TransferStatus) {
		e.logger.Info("文件接收完成: %s -> %s", st.FileName, st.SavedPath)
		if st.SavedPath != "" {
			item := clipboard.Item{
				Format: clipboard.FormatFiles,
				Data:   clipboard.EncodeFiles([]string{st.SavedPath}),
			}
			if err := e.clipWatcher.ApplyRemote(item); err != nil {
				e.logger.Warn("将接收文件写入本地剪贴板失败: %v", err)
			} else {
				e.logger.Info("已写入本地剪贴板，可直接 Cmd/Ctrl+V 粘贴文件")
			}
		}
	})
	e.clipWatcher = clipboard.NewWatcher(cfg.ClipboardMaxMB, cfg.ClipboardPNG, e.onLocalClipboard)
	return e
}

func (e *Engine) Config() *config.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := *e.cfg
	return &cp
}

func (e *Engine) UpdateConfig(newCfg *config.Config) error {
	newCfg.AutoPair = false
	newCfg.Normalize()
	if err := config.Save(newCfg); err != nil {
		return err
	}
	e.mu.Lock()
	e.cfg = newCfg
	e.mu.Unlock()
	e.tlsMgr.SetAutoPair(false)
	e.clipWatcher.UpdateOptions(newCfg.ClipboardMaxMB, newCfg.ClipboardPNG)
	e.fileMgr.SetInboxDir(newCfg.FileInboxDir)
	e.logger.Info("配置已保存（模式: %s，端口: %d）", newCfg.Mode, newCfg.Port)
	return nil
}

// QuickConnect connects immediately if the peer is already paired/trusted;
// otherwise starts the first-time 6-digit SPAKE2 pairing modal (never blindly trusts UDP broadcasts).
func (e *Engine) QuickConnect(ip string, port int, peerFP, peerName string) error {
	if port < 1024 || port > 65535 {
		port = 24800
	}
	if peerFP == "" || !e.tlsMgr.IsTrusted(peerFP) {
		return e.StartPairing(ip, port, peerName)
	}
	cfg := e.Config()
	cfg.Mode = "client"
	cfg.ServerHost = ip
	cfg.Port = port
	if err := e.UpdateConfig(cfg); err != nil {
		return err
	}
	return e.Restart()
}

func (e *Engine) TLSManager() *tlsauth.Manager   { return e.tlsMgr }
func (e *Engine) Logger() *Logger                { return e.logger }
func (e *Engine) FileManager() *filexfer.Manager { return e.fileMgr }

func (e *Engine) Status() Status {
	permOK, permMsg := e.inputEng.CheckPermissions()
	e.mu.Lock()
	running := e.running
	mode := e.cfg.Mode
	tlsOn := e.cfg.TLSEnabled
	e.mu.Unlock()

	e.inputMu.Lock()
	connected := e.connected
	peerName := e.peerName
	peerOS := e.peerOS
	peerAddr := e.peerAddr
	remoteActive := e.remoteActive
	e.inputMu.Unlock()

	return Status{
		Running:         running,
		Mode:            mode,
		Connected:       connected,
		PeerName:        peerName,
		PeerOS:          peerOS,
		PeerAddr:        peerAddr,
		TLSEnabled:      tlsOn,
		Fingerprint:     e.tlsMgr.Fingerprint(),
		UntrustedPeer:   e.tlsMgr.LastUntrusted(),
		LocalIPs:        config.LocalIPs(),
		PermOK:          permOK,
		PermMessage:     permMsg,
		RemoteActive:    remoteActive,
		Transfers:       e.fileMgr.History(),
		DiscoveredPeers: e.disc.Peers(),
		Pairing:         e.pairMgr.status(),
		Version:         AppVersion,
	}
}

func (e *Engine) Start() error {
	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return nil
	}
	e.running = true
	e.stopCh = make(chan struct{})
	cfg := *e.cfg
	stopCh := e.stopCh
	e.mu.Unlock()

	sysqos.ProtectProcess()
	go e.controlWriterLoop(stopCh)

	if cfg.ClipboardEnabled {
		e.clipWatcher.Start()
	}

	if cfg.Mode == "server" {
		if err := e.startServer(cfg, stopCh); err != nil {
			e.Stop()
			return err
		}
		e.disc.StartBroadcast(cfg.ComputerName, cfg.Port, e.tlsMgr.Fingerprint())
	} else {
		if cfg.ServerHost == "" {
			e.Stop()
			return errors.New("请点击上方发现的局域网设备「连接」，或填写目标电脑 IP")
		}
		go e.clientLoop(cfg, stopCh)
	}
	return nil
}

func (e *Engine) Stop() {
	e.mu.Lock()
	if !e.running {
		e.mu.Unlock()
		return
	}
	e.running = false
	close(e.stopCh)
	if e.listener != nil {
		_ = e.listener.Close()
		e.listener = nil
	}
	e.mu.Unlock()

	e.inputMu.Lock()
	e.connected = false
	e.peerName = ""
	e.peerOS = ""
	e.peerAddr = ""
	e.remoteActive = false
	e.inputMu.Unlock()
	atomic.StoreInt32(&e.clientEntered, 0)

	e.disc.StopBroadcast()
	e.inputEng.StopCapture()
	e.clipWatcher.Stop()
	e.closePeerConns()
	e.logger.Info("Deskflow-Go 核心已停止")
}

func (e *Engine) Restart() error {
	e.Stop()
	time.Sleep(150 * time.Millisecond)
	return e.Start()
}

// controlWriterLoop always drains ctrlHigh (Enter/Leave/Buttons/Keys/Ping) before sending
// the single coalesced latest MouseMove frame, eliminating lag and post-leave ghost movement.
func (e *Engine) controlWriterLoop(stopCh chan struct{}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	sysqos.BoostInputThread()

	const minMoveInterval = 8 * time.Millisecond // ~125 Hz cap prevents high-polling JSON/lock contention
	var lastMoveSend time.Time
	var moveTimer *time.Timer

	stopTimer := func() {
		if moveTimer != nil {
			if !moveTimer.Stop() {
				select {
				case <-moveTimer.C:
				default:
				}
			}
		}
	}
	defer stopTimer()

	flushMove := func() {
		e.moveMu.Lock()
		has := e.hasPendingMov
		mov := e.pendingMov
		e.hasPendingMov = false
		e.moveMu.Unlock()
		if has {
			lastMoveSend = time.Now()
			_ = e.sendControlSync(protocol.MsgMouseMove, mov)
		}
	}

	for {
		select {
		case <-stopCh:
			return
		case msg := <-e.ctrlHigh:
			_ = e.sendControlSync(msg.msgType, msg.payload)
			continue
		default:
		}

		var timerCh <-chan time.Time
		if moveTimer != nil {
			timerCh = moveTimer.C
		}

		select {
		case <-stopCh:
			return
		case msg := <-e.ctrlHigh:
			_ = e.sendControlSync(msg.msgType, msg.payload)
		case <-e.moveWake:
			wait := minMoveInterval - time.Since(lastMoveSend)
			if wait <= 0 {
				stopTimer()
				flushMove()
			} else {
				if moveTimer == nil {
					moveTimer = time.NewTimer(wait)
				} else {
					stopTimer()
					moveTimer.Reset(wait)
				}
			}
		case <-timerCh:
			flushMove()
		}
	}
}

func (e *Engine) enqueueHigh(msgType protocol.MsgType, v any) {
	if msgType == protocol.MsgLeave {
		e.moveMu.Lock()
		e.hasPendingMov = false
		e.moveMu.Unlock()
	}
	select {
	case e.ctrlHigh <- ctrlOutMsg{msgType: msgType, payload: v}:
	default:
		go func() { _ = e.sendControlSync(msgType, v) }()
	}
}

func (e *Engine) enqueueMouseMove(p protocol.MouseMovePayload) {
	e.moveMu.Lock()
	e.pendingMov = p
	e.hasPendingMov = true
	e.moveMu.Unlock()
	select {
	case e.moveWake <- struct{}{}:
	default:
	}
}

func (e *Engine) closePeerConns() {
	e.ctrlMu.Lock()
	if e.ctrlConn != nil {
		_ = e.ctrlConn.Close()
		e.ctrlConn = nil
	}
	e.ctrlMu.Unlock()

	e.dataMu.Lock()
	if e.dataConn != nil {
		_ = e.dataConn.Close()
		e.dataConn = nil
	}
	e.dataMu.Unlock()
}

func (e *Engine) startServer(cfg config.Config, stopCh chan struct{}) error {
	addr := fmt.Sprintf("%s:%d", cfg.BindAddress, cfg.Port)
	lc := net.ListenConfig{Control: netqos.ControlSocketControl}
	rawLn, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", addr, err)
	}
	var ln net.Listener = rawLn
	if cfg.TLSEnabled {
		ln = tls.NewListener(rawLn, e.tlsMgr.ServerTLSConfigAllowPair())
	}
	e.mu.Lock()
	e.listener = ln
	e.mu.Unlock()
	e.logger.Info("主控服务已启动，监听 %s（已开启局域网发现与配对保护）", addr)

	handshakeSem := make(chan struct{}, 8)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-stopCh:
					return
				default:
					e.logger.Warn("Accept 异常: %v", err)
					continue
				}
			}
			select {
			case handshakeSem <- struct{}{}:
				go func(c net.Conn) {
					defer func() { <-handshakeSem }()
					e.handleServerConn(c, cfg)
				}(conn)
			default:
				_ = conn.Close()
			}
		}
	}()
	return nil
}

func (e *Engine) handleServerConn(conn net.Conn, cfg config.Config) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if tc, ok := conn.(*tls.Conn); ok {
		if err := tc.Handshake(); err != nil {
			e.logger.Warn("TLS 握手失败 (%s): %v", conn.RemoteAddr(), err)
			_ = conn.Close()
			return
		}
	}
	var chByte [1]byte
	if _, err := io.ReadFull(conn, chByte[:]); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	peerFP := tlsauth.PeerCertFingerprint(conn)

	// Isolated pairing channel: allowed for untrusted peers to perform 6-digit SPAKE2 pairing
	if chByte[0] == protocol.ChannelPair {
		e.servePairConn(conn, peerFP)
		return
	}

	// Control and Data channels strictly require an already-paired trusted certificate
	if cfg.TLSEnabled && cfg.RequireClientCert && !e.tlsMgr.IsTrusted(peerFP) {
		e.logger.Warn("未配对设备尝试接入控制通道，已通知对方发起 6 位配对码配对 (%s)", conn.RemoteAddr())
		if chByte[0] == protocol.ChannelControl {
			_ = protocol.WriteJSON(conn, protocol.MsgPairResult, protocol.PairResultPayload{
				OK:     false,
				Reason: "pair_required",
			}, protocol.MaxControlFrameSize)
		}
		_ = conn.Close()
		return
	}

	switch chByte[0] {
	case protocol.ChannelControl:
		e.serveControlConn(conn, cfg)
	case protocol.ChannelData:
		e.serveDataConn(conn)
	default:
		_ = conn.Close()
	}
}

func (e *Engine) serveControlConn(conn net.Conn, cfg config.Config) {
	if tcp, ok := underlyingTCP(conn); ok {
		_ = tcp.SetNoDelay(true)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	frame, err := protocol.ReadFrame(conn, protocol.MaxControlFrameSize)
	if err != nil || frame.Type != protocol.MsgHello {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	var hello protocol.HelloPayload
	if err := json.Unmarshal(frame.Payload, &hello); err != nil {
		_ = conn.Close()
		return
	}

	bounds := e.inputEng.GetScreenBounds()
	ack := protocol.HelloPayload{
		Name:       cfg.ComputerName,
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		Version:    AppVersion,
		ScreenW:    bounds.W,
		ScreenH:    bounds.H,
		Edge:       cfg.ClientEdge,
		SwapCmd:    cfg.SwapCmdCtrl,
		CapsToCtrl: cfg.MapCapsLockToCtrl,
	}
	if err := protocol.WriteJSON(conn, protocol.MsgHelloAck, ack, protocol.MaxControlFrameSize); err != nil {
		_ = conn.Close()
		return
	}

	e.ctrlMu.Lock()
	if e.ctrlConn != nil {
		_ = e.ctrlConn.Close()
	}
	e.ctrlConn = conn
	e.ctrlMu.Unlock()

	e.inputMu.Lock()
	e.connected = true
	e.peerName = hello.Name
	e.peerOS = hello.OS
	e.peerAddr = conn.RemoteAddr().String()
	e.remoteActive = false
	if hello.ScreenW > 0 {
		e.peerW = hello.ScreenW
	}
	if hello.ScreenH > 0 {
		e.peerH = hello.ScreenH
	}
	e.inputMu.Unlock()

	if err := e.inputEng.StartCapture(e); err != nil {
		e.logger.Warn("输入捕获未就绪: %v（剪贴板与文件传输仍可正常使用）", err)
	}
	e.logger.Info("客户端已连接: %s (%s/%s, %dx%d, %s)", hello.Name, hello.OS, hello.Arch, hello.ScreenW, hello.ScreenH, conn.RemoteAddr())

	e.readControlLoop(conn)

	e.ctrlMu.Lock()
	isCurrent := e.ctrlConn == conn
	if isCurrent {
		e.ctrlConn = nil
	}
	e.ctrlMu.Unlock()
	if isCurrent {
		e.inputEng.StopCapture()
		e.inputMu.Lock()
		e.connected = false
		e.remoteActive = false
		e.inputMu.Unlock()
	}
	e.logger.Info("客户端已断开: %s", hello.Name)
}

func (e *Engine) serveDataConn(conn net.Conn) {
	if tcp, ok := underlyingTCP(conn); ok {
		_ = tcp.SetWriteBuffer(512 * 1024)
		_ = tcp.SetReadBuffer(1024 * 1024)
	}
	e.dataMu.Lock()
	if e.dataConn != nil {
		_ = e.dataConn.Close()
	}
	e.dataConn = conn
	e.dataMu.Unlock()
	e.logger.Info("独立数据通道已建立（高速模式 + 键鼠延迟保护）")
	e.readDataLoop(conn)
}

func (e *Engine) clientLoop(cfg config.Config, stopCh chan struct{}) {
	addr := fmt.Sprintf("%s:%d", cfg.ServerHost, cfg.Port)
	e.logger.Info("客户端启动，正在连接 %s...", addr)
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		if err := e.connectOnce(addr, cfg, stopCh); err != nil {
			if errors.Is(err, errPairRequired) {
				e.logger.Info("对端尚未记住本机，正自动发起 6 位配对码配对...")
				go func(host string, port int) {
					e.Stop()
					if perr := e.StartPairing(host, port, host); perr != nil {
						e.logger.Warn("自动发起配对失败: %v", perr)
					}
				}(cfg.ServerHost, cfg.Port)
				return
			}
			select {
			case <-stopCh:
				return
			default:
				e.logger.Warn("连接服务端失败: %v，2 秒后重试...", err)
			}
		}
		select {
		case <-stopCh:
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (e *Engine) dialChannel(addr string, cfg config.Config, ch byte) (net.Conn, error) {
	ctrlFn := netqos.ControlSocketControl
	if ch == protocol.ChannelData {
		ctrlFn = netqos.DataSocketControl
	}
	dialer := &net.Dialer{Timeout: 8 * time.Second, Control: ctrlFn}
	var conn net.Conn
	var err error
	if cfg.TLSEnabled {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, e.tlsMgr.ClientTLSConfig())
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	if ch == protocol.ChannelControl {
		if tcp, ok := underlyingTCP(conn); ok {
			_ = tcp.SetNoDelay(true)
		}
	}
	if _, err := conn.Write([]byte{ch}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (e *Engine) connectOnce(addr string, cfg config.Config, stopCh chan struct{}) error {
	ctrlConn, err := e.dialChannel(addr, cfg, protocol.ChannelControl)
	if err != nil {
		return err
	}
	bounds := e.inputEng.GetScreenBounds()
	hello := protocol.HelloPayload{
		Name:    cfg.ComputerName,
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
		Version: AppVersion,
		ScreenW: bounds.W,
		ScreenH: bounds.H,
	}
	if err := protocol.WriteJSON(ctrlConn, protocol.MsgHello, hello, protocol.MaxControlFrameSize); err != nil {
		_ = ctrlConn.Close()
		return err
	}
	_ = ctrlConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	frame, err := protocol.ReadFrame(ctrlConn, protocol.MaxControlFrameSize)
	if err != nil {
		_ = ctrlConn.Close()
		return fmt.Errorf("握手应答异常: %v", err)
	}
	if frame.Type == protocol.MsgPairResult {
		_ = ctrlConn.Close()
		var pr protocol.PairResultPayload
		if json.Unmarshal(frame.Payload, &pr) == nil && pr.Reason == "pair_required" {
			return errPairRequired
		}
		return errors.New("对端拒绝了连接")
	}
	if frame.Type != protocol.MsgHelloAck {
		_ = ctrlConn.Close()
		return fmt.Errorf("握手应答异常: unexpected type %d", frame.Type)
	}
	_ = ctrlConn.SetReadDeadline(time.Time{})

	var ack protocol.HelloPayload
	_ = json.Unmarshal(frame.Payload, &ack)

	e.ctrlMu.Lock()
	e.ctrlConn = ctrlConn
	e.ctrlMu.Unlock()

	e.inputMu.Lock()
	e.connected = true
	e.peerName = ack.Name
	e.peerOS = ack.OS
	e.peerAddr = addr
	e.inputMu.Unlock()
	atomic.StoreInt32(&e.clientEntered, 0)
	atomic.StoreUint64(&e.clientEpoch, 0)
	e.inputEng.SetCursorVisible(false)
	e.logger.Info("已连接主控端: %s (%s/%s)", ack.Name, ack.OS, ack.Arch)

	// Maintain data channel independently so a data drop never interrupts mouse/keyboard control
	dataDone := make(chan struct{})
	go func() {
		for {
			dc, derr := e.dialChannel(addr, cfg, protocol.ChannelData)
			if derr == nil {
				e.dataMu.Lock()
				e.dataConn = dc
				e.dataMu.Unlock()
				e.readDataLoop(dc)
			}
			select {
			case <-dataDone:
				return
			case <-stopCh:
				return
			case <-time.After(2 * time.Second):
			}
		}
	}()

	e.readControlLoop(ctrlConn)
	close(dataDone)

	atomic.StoreInt32(&e.clientEntered, 0)
	e.inputEng.SetCursorVisible(true)
	e.closePeerConns()
	e.inputMu.Lock()
	e.connected = false
	e.inputMu.Unlock()
	return nil
}

func (e *Engine) readControlLoop(conn net.Conn) {
	defer conn.Close()
	var lastSeen int64
	atomic.StoreInt64(&lastSeen, time.Now().UnixNano())

	done := make(chan struct{})
	defer close(done)

	// Adaptive keep-alive + RTT probe:
	// 3s normally; dynamically switches to 50ms during active file transfer + active input for QoS Pacer!
	go func() {
		lastPing := time.Now()
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case now := <-ticker.C:
				if now.Sub(time.Unix(0, atomic.LoadInt64(&lastSeen))) > 9*time.Second {
					e.logger.Warn("心跳超时（9 秒无响应），自动断开并释放控制权")
					_ = conn.Close()
					return
				}
				interval := 3 * time.Second
				if e.pacer.NeedFastProbe() {
					interval = filexfer.PacerPeriod // 50ms RTT feedback while transferring + moving mouse
				}
				if now.Sub(lastPing) >= interval {
					lastPing = now
					e.enqueueHigh(protocol.MsgPing, protocol.PingPayload{SentUnixNano: now.UnixNano()})
				}
			}
		}
	}()

	for {
		frame, err := protocol.ReadFrame(conn, protocol.MaxControlFrameSize)
		if err != nil {
			return
		}
		atomic.StoreInt64(&lastSeen, time.Now().UnixNano())
		switch frame.Type {
		case protocol.MsgPing:
			var p protocol.PingPayload
			if len(frame.Payload) > 0 {
				_ = json.Unmarshal(frame.Payload, &p)
			}
			e.enqueueHigh(protocol.MsgPong, p)
		case protocol.MsgPong:
			var p protocol.PingPayload
			if len(frame.Payload) > 0 && json.Unmarshal(frame.Payload, &p) == nil && p.SentUnixNano > 0 {
				rtt := time.Since(time.Unix(0, p.SentUnixNano))
				if rtt > 0 && rtt < 5*time.Second {
					e.pacer.ObserveRTT(rtt)
				}
			}
		case protocol.MsgEnter:
			var p protocol.EnterPayload
			if json.Unmarshal(frame.Payload, &p) == nil {
				if p.Epoch >= atomic.LoadUint64(&e.clientEpoch) {
					atomic.StoreUint64(&e.clientEpoch, p.Epoch)
					atomic.StoreInt32(&e.clientEntered, 1)
					e.inputEng.SetCursorVisible(true)
					e.inputEng.InjectMouseMove(p.NormX, p.NormY)
				}
			}
		case protocol.MsgLeave:
			var p protocol.LeavePayload
			if len(frame.Payload) > 0 {
				_ = json.Unmarshal(frame.Payload, &p)
			}
			if p.Epoch == 0 || p.Epoch >= atomic.LoadUint64(&e.clientEpoch) {
				atomic.StoreInt32(&e.clientEntered, 0)
				e.inputEng.SetCursorVisible(false)
				go e.clipWatcher.ForcePush()
			}
		case protocol.MsgMouseMove:
			if atomic.LoadInt32(&e.clientEntered) == 0 {
				break
			}
			var p protocol.MouseMovePayload
			if json.Unmarshal(frame.Payload, &p) == nil {
				if p.Epoch == 0 || p.Epoch == atomic.LoadUint64(&e.clientEpoch) {
					e.pacer.NoteInput()
					e.inputEng.InjectMouseMove(p.NormX, p.NormY)
				}
			}
		case protocol.MsgMouseButton:
			if atomic.LoadInt32(&e.clientEntered) == 0 {
				break
			}
			var p protocol.MouseButtonPayload
			if json.Unmarshal(frame.Payload, &p) == nil {
				if p.Epoch == 0 || p.Epoch == atomic.LoadUint64(&e.clientEpoch) {
					e.pacer.NoteInput()
					e.inputEng.InjectMouseButton(p.Button, p.Down)
				}
			}
		case protocol.MsgMouseWheel:
			if atomic.LoadInt32(&e.clientEntered) == 0 {
				break
			}
			var p protocol.MouseWheelPayload
			if json.Unmarshal(frame.Payload, &p) == nil {
				if p.Epoch == 0 || p.Epoch == atomic.LoadUint64(&e.clientEpoch) {
					e.pacer.NoteInput()
					e.inputEng.InjectMouseWheel(p.DX, p.DY)
				}
			}
		case protocol.MsgKeyEvent:
			if atomic.LoadInt32(&e.clientEntered) == 0 {
				break
			}
			var p protocol.KeyEventPayload
			if json.Unmarshal(frame.Payload, &p) == nil {
				if p.Epoch == 0 || p.Epoch == atomic.LoadUint64(&e.clientEpoch) {
					e.pacer.NoteInput()
					e.inputEng.InjectKey(p.KeyCode, p.Modifiers, p.Down)
				}
			}
		}
	}
}

func (e *Engine) readDataLoop(conn net.Conn) {
	defer func() {
		_ = conn.Close()
		e.dataMu.Lock()
		if e.dataConn == conn {
			e.dataConn = nil
		}
		e.dataMu.Unlock()
	}()
	for {
		frame, err := protocol.ReadFrame(conn, protocol.MaxDataFrameSize)
		if err != nil {
			return
		}
		switch frame.Type {
		case protocol.MsgClipSync:
			var p protocol.ClipSyncPayload
			if err := json.Unmarshal(frame.Payload, &p); err == nil {
				e.logger.Info("收到对端剪贴板 [%s] (%d 字节)", p.Format, len(p.Data))
				if err := e.clipWatcher.ApplyRemote(clipboard.Item{
					Format: p.Format,
					Data:   p.Data,
					Hash:   p.Hash,
				}); err != nil {
					e.logger.Warn("写入本地剪贴板失败: %v", err)
				}
			}
		case protocol.MsgFileOffer:
			var p protocol.FileOfferPayload
			if err := json.Unmarshal(frame.Payload, &p); err == nil {
				e.logger.Info("收到文件传输请求: %s (%d 字节)", p.FileName, p.Size)
				if err := e.fileMgr.StartReceive(p.TransferID, p.FileName, p.Size, p.SHA256); err != nil {
					e.logger.Error("无法接收文件 %s: %v", p.FileName, err)
				}
			}
		case protocol.MsgFileChunkBin:
			tid, _, chunk, err := protocol.DecodeFileChunkBin(frame.Payload)
			if err == nil {
				if err := e.fileMgr.WriteChunk(tid, chunk); err != nil {
					e.logger.Error("文件分块写入失败: %v", err)
				}
			}
		case protocol.MsgFileChunk:
			var p protocol.FileChunkPayload
			if err := json.Unmarshal(frame.Payload, &p); err == nil {
				if err := e.fileMgr.WriteChunk(p.TransferID, p.Data); err != nil {
					e.logger.Error("文件分块写入失败: %v", err)
				}
			}
		case protocol.MsgFileDone:
			var p protocol.FileDonePayload
			if err := json.Unmarshal(frame.Payload, &p); err == nil {
				if _, err := e.fileMgr.FinishReceive(p.TransferID, p.SHA256); err != nil {
					e.logger.Error("文件校验失败: %v", err)
				}
			}
		}
	}
}

func (e *Engine) sendControlSync(msgType protocol.MsgType, v any) error {
	e.ctrlMu.Lock()
	conn := e.ctrlConn
	if conn == nil {
		e.ctrlMu.Unlock()
		return errors.New("control channel not connected")
	}
	var err error
	if v == nil {
		err = protocol.WriteFrame(conn, msgType, nil, protocol.MaxControlFrameSize)
	} else {
		err = protocol.WriteJSON(conn, msgType, v, protocol.MaxControlFrameSize)
	}
	e.ctrlMu.Unlock()
	return err
}

func (e *Engine) sendData(msgType protocol.MsgType, v any) error {
	e.dataMu.Lock()
	conn := e.dataConn
	if conn == nil {
		e.dataMu.Unlock()
		return errors.New("data channel not connected")
	}
	err := protocol.WriteJSON(conn, msgType, v, protocol.MaxDataFrameSize)
	e.dataMu.Unlock()
	return err
}

func (e *Engine) sendDataRaw(msgType protocol.MsgType, payload []byte) error {
	e.dataMu.Lock()
	conn := e.dataConn
	if conn == nil {
		e.dataMu.Unlock()
		return errors.New("data channel not connected")
	}
	err := protocol.WriteFrame(conn, msgType, payload, protocol.MaxDataFrameSize)
	e.dataMu.Unlock()
	return err
}

func (e *Engine) onLocalClipboard(item clipboard.Item) {
	cfg := e.Config()
	if !cfg.ClipboardEnabled {
		return
	}
	// Local file Ctrl+C/Cmd+C stays strictly local (never auto-sends files to peer's inbox);
	// cross-machine file transfer is triggered explicitly via the drop box / file picker.
	if item.Format == clipboard.FormatFiles {
		return
	}

	if len(item.Data) > protocol.MaxDataFrameSize-4096 {
		e.logger.Info("大图剪贴板 [%s] (%d 字节)，正以文件流形式传输...", item.Format, len(item.Data))
		_ = e.SendFileBytes(fmt.Sprintf("screenshot_%s.png", time.Now().Format("20060102_150405")), item.Data)
		return
	}
	err := e.sendData(protocol.MsgClipSync, protocol.ClipSyncPayload{
		Format: item.Format,
		Hash:   item.Hash,
		Data:   item.Data,
	})
	if err == nil {
		e.logger.Info("已同步本地剪贴板 [%s] (%d 字节)", item.Format, len(item.Data))
	}
}

func (e *Engine) SendFile(path string) error {
	sha, size, err := filexfer.ComputeFileSHA256(path)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	name, err := filexfer.SanitizeFileName(path)
	if err != nil {
		return err
	}
	return e.streamFile(name, f, size, sha)
}

func (e *Engine) SendFileBytes(fileName string, data []byte) error {
	name, err := filexfer.SanitizeFileName(fileName)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	return e.streamFile(name, newBytesReader(data), int64(len(data)), sha)
}

func (e *Engine) streamFile(fileName string, r io.Reader, size int64, sha string) error {
	defer e.pacer.EnterTransfer()()
	id := filexfer.NewTransferID()
	cfg := e.Config()
	e.fileMgr.RecordSend(filexfer.TransferStatus{
		ID:         id,
		Direction:  "send",
		FileName:   fileName,
		TotalBytes: size,
		DoneBytes:  0,
		State:      "transferring",
	})
	if err := e.sendData(protocol.MsgFileOffer, protocol.FileOfferPayload{
		TransferID: id,
		FileName:   fileName,
		Size:       size,
		SHA256:     sha,
		SenderName: cfg.ComputerName,
	}); err != nil {
		e.fileMgr.RecordSend(filexfer.TransferStatus{ID: id, Direction: "send", FileName: fileName, State: "error", Error: err.Error()})
		return err
	}

	ctx := context.Background()
	buf := make([]byte, filexfer.ChunkSize) // 16 KiB micro-chunks matching TLS 1.3 record size
	var seq uint32
	var sent int64
	lastUI := time.Now()
	for {
		n, err := r.Read(buf)
		if n > 0 {
			// Dynamic QoS Pacer: full speed when idle, yields & throttles smoothly while mouse/keyboard active
			if perr := e.pacer.Wait(ctx, n); perr != nil {
				return perr
			}
			pkt := protocol.EncodeFileChunkBin(id, seq, buf[:n])
			if werr := e.sendDataRaw(protocol.MsgFileChunkBin, pkt); werr != nil {
				e.fileMgr.RecordSend(filexfer.TransferStatus{ID: id, Direction: "send", FileName: fileName, TotalBytes: size, DoneBytes: sent, State: "error", Error: werr.Error()})
				return werr
			}
			seq++
			sent += int64(n)
			if time.Since(lastUI) >= 60*time.Millisecond || sent == size {
				lastUI = time.Now()
				e.fileMgr.RecordSend(filexfer.TransferStatus{ID: id, Direction: "send", FileName: fileName, TotalBytes: size, DoneBytes: sent, State: "transferring"})
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if err := e.sendData(protocol.MsgFileDone, protocol.FileDonePayload{
		TransferID: id,
		SHA256:     sha,
	}); err != nil {
		return err
	}
	e.fileMgr.RecordSend(filexfer.TransferStatus{ID: id, Direction: "send", FileName: fileName, TotalBytes: size, DoneBytes: sent, State: "done"})
	e.logger.Info("文件发送完成: %s (%d 字节)", fileName, sent)
	return nil
}

func (e *Engine) OnLocalMouseMove(x, y, dx, dy int, b input.ScreenBounds) bool {
	e.pacer.NoteInput()

	e.inputMu.Lock()
	if !e.connected {
		e.inputMu.Unlock()
		return false
	}
	active := e.remoteActive
	pw := float64(e.peerW)
	ph := float64(e.peerH)
	if pw <= 0 {
		pw = 1920
	}
	if ph <= 0 {
		ph = 1080
	}

	e.mu.Lock()
	isServer := e.cfg.Mode == "server"
	edge := e.cfg.ClientEdge
	e.mu.Unlock()
	if !isServer {
		e.inputMu.Unlock()
		return false
	}

	if !active {
		if time.Since(e.lastReturn) < 220*time.Millisecond {
			e.inputMu.Unlock()
			return false
		}
		hit := (edge == "right" && x >= b.X+b.W-2 && dx > 0) ||
			(edge == "left" && x <= b.X+1 && dx < 0) ||
			(edge == "top" && y <= b.Y+1 && dy < 0) ||
			(edge == "bottom" && y >= b.Y+b.H-2 && dy > 0)
		if !hit {
			e.inputMu.Unlock()
			return false
		}
		ny := clamp01(float64(y-b.Y) / float64(b.H))
		nx := clamp01(float64(x-b.X) / float64(b.W))
		switch edge {
		case "right":
			e.remoteX, e.remoteY = 0.02, ny
		case "left":
			e.remoteX, e.remoteY = 0.98, ny
		case "top":
			e.remoteX, e.remoteY = nx, 0.98
		case "bottom":
			e.remoteX, e.remoteY = nx, 0.02
		}
		e.activeEpoch++
		ep := e.activeEpoch
		e.remoteActive = true
		rx, ry := e.remoteX, e.remoteY
		e.inputMu.Unlock()

		e.inputEng.SetRemoteActive(true)
		e.enqueueHigh(protocol.MsgEnter, protocol.EnterPayload{Epoch: ep, NormX: rx, NormY: ry})
		go e.clipWatcher.ForcePush()
		return true
	}

	e.remoteX += float64(dx) / pw
	e.remoteY += float64(dy) / ph
	ep := e.activeEpoch

	returned := (edge == "right" && e.remoteX < 0) ||
		(edge == "left" && e.remoteX > 1) ||
		(edge == "top" && e.remoteY > 1) ||
		(edge == "bottom" && e.remoteY < 0)

	if returned {
		e.remoteActive = false
		e.lastReturn = time.Now()
		e.inputMu.Unlock()
		e.inputEng.SetRemoteActive(false)
		e.enqueueHigh(protocol.MsgLeave, protocol.LeavePayload{Epoch: ep})
		return false
	}

	e.remoteX = clamp01(e.remoteX)
	e.remoteY = clamp01(e.remoteY)
	rx, ry := e.remoteX, e.remoteY
	e.inputMu.Unlock()

	e.enqueueMouseMove(protocol.MouseMovePayload{Epoch: ep, NormX: rx, NormY: ry})
	return true
}

func (e *Engine) OnLocalMouseButton(button uint8, down bool) bool {
	e.pacer.NoteInput()
	e.inputMu.Lock()
	active := e.remoteActive
	ep := e.activeEpoch
	e.inputMu.Unlock()
	if !active {
		return false
	}
	e.enqueueHigh(protocol.MsgMouseButton, protocol.MouseButtonPayload{Epoch: ep, Button: button, Down: down})
	return true
}

func (e *Engine) OnLocalMouseWheel(dx, dy int32) bool {
	e.pacer.NoteInput()
	e.inputMu.Lock()
	active := e.remoteActive
	ep := e.activeEpoch
	e.inputMu.Unlock()
	if !active {
		return false
	}
	e.enqueueHigh(protocol.MsgMouseWheel, protocol.MouseWheelPayload{Epoch: ep, DX: dx, DY: dy})
	return true
}

func (e *Engine) OnLocalKey(keyCode uint16, modifiers uint16, down bool) bool {
	e.pacer.NoteInput()
	e.inputMu.Lock()
	active := e.remoteActive
	ep := e.activeEpoch
	peerOS := e.peerOS
	e.inputMu.Unlock()
	if !active {
		return false
	}
	e.mu.Lock()
	swapCmd := e.cfg.SwapCmdCtrl && (peerOS != "" && peerOS != runtime.GOOS)
	e.mu.Unlock()
	if swapCmd && keyCode != 0x31 {
		// Swap standalone modifier keyCodes too so macOS g_inj_mod_flags stays in sync with key flags.
		switch keyCode {
		case 0x3B: // Left Control -> Left Command
			keyCode = 0x37
		case 0x3E: // Right Control -> Right Command
			keyCode = 0x36
		case 0x37: // Left Command -> Left Control
			keyCode = 0x3B
		case 0x36: // Right Command -> Right Control
			keyCode = 0x3E
		}
		hasCtrl := (modifiers & 2) != 0
		hasCmd := (modifiers & 8) != 0
		modifiers &^= (2 | 8)
		if hasCtrl {
			modifiers |= 8
		}
		if hasCmd {
			modifiers |= 2
		}
	}
	e.enqueueHigh(protocol.MsgKeyEvent, protocol.KeyEventPayload{
		Epoch:     ep,
		KeyCode:   keyCode,
		Modifiers: modifiers,
		Down:      down,
	})
	return true
}

func (e *Engine) OnLocalForceReturn() {
	e.inputMu.Lock()
	was := e.remoteActive
	ep := e.activeEpoch
	e.remoteActive = false
	e.lastReturn = time.Now()
	e.inputMu.Unlock()
	e.inputEng.SetRemoteActive(false)
	if was {
		e.enqueueHigh(protocol.MsgLeave, protocol.LeavePayload{Epoch: ep})
		e.logger.Info("已同步切回本机键鼠控制")
	}
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func underlyingTCP(c net.Conn) (*net.TCPConn, bool) {
	if tcp, ok := c.(*net.TCPConn); ok {
		return tcp, true
	}
	if tc, ok := c.(*tls.Conn); ok {
		if tcp, ok := tc.NetConn().(*net.TCPConn); ok {
			return tcp, true
		}
	}
	return nil, false
}

type bytesReader struct {
	b   []byte
	off int
}

func newBytesReader(b []byte) *bytesReader { return &bytesReader{b: b} }
func (r *bytesReader) Read(p []byte) (int, error) {
	if r.off >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.off:])
	r.off += n
	return n, nil
}
