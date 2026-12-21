package core

import (
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"deskflow-go/internal/clipboard"
	"deskflow-go/internal/config"
	"deskflow-go/internal/discovery"
	"deskflow-go/internal/filexfer"
	"deskflow-go/internal/input"
	"deskflow-go/internal/protocol"
	"deskflow-go/internal/sysqos"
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

	ctrlMu        sync.Mutex
	ctrlConn      net.Conn
	ctrlHigh      chan ctrlOutMsg
	moveMu        sync.Mutex
	pendingMov    protocol.MouseMovePayload
	hasPendingMov bool
	moveWake      chan struct{}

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
