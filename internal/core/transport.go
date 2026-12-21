package core

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"time"

	"deskflow-go/internal/config"
	"deskflow-go/internal/netqos"
	"deskflow-go/internal/protocol"
	"deskflow-go/internal/tlsauth"
)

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
