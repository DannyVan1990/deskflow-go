package core

import (
	"encoding/json"
	"net"
	"runtime"
	"sync/atomic"
	"time"

	"deskflow-go/internal/filexfer"
	"deskflow-go/internal/input"
	"deskflow-go/internal/protocol"
)

func handleGatedInput[T any](e *Engine, payload []byte, epochOf func(*T) uint64, apply func(*T)) {
	if atomic.LoadInt32(&e.clientEntered) == 0 {
		return
	}
	var p T
	if json.Unmarshal(payload, &p) != nil {
		return
	}
	if ep := epochOf(&p); ep == 0 || ep == atomic.LoadUint64(&e.clientEpoch) {
		e.pacer.NoteInput()
		apply(&p)
	}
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
			handleGatedInput(e, frame.Payload, func(p *protocol.MouseMovePayload) uint64 { return p.Epoch }, func(p *protocol.MouseMovePayload) {
				e.inputEng.InjectMouseMove(p.NormX, p.NormY)
			})
		case protocol.MsgMouseButton:
			handleGatedInput(e, frame.Payload, func(p *protocol.MouseButtonPayload) uint64 { return p.Epoch }, func(p *protocol.MouseButtonPayload) {
				e.inputEng.InjectMouseButton(p.Button, p.Down)
			})
		case protocol.MsgMouseWheel:
			handleGatedInput(e, frame.Payload, func(p *protocol.MouseWheelPayload) uint64 { return p.Epoch }, func(p *protocol.MouseWheelPayload) {
				e.inputEng.InjectMouseWheel(p.DX, p.DY)
			})
		case protocol.MsgKeyEvent:
			handleGatedInput(e, frame.Payload, func(p *protocol.KeyEventPayload) uint64 { return p.Epoch }, func(p *protocol.KeyEventPayload) {
				e.inputEng.InjectKey(p.KeyCode, p.Modifiers, p.Down)
			})
		}
	}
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
