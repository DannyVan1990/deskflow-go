package filexfer

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

const (
	PacerQuantum     = 64 * 1024
	PacerStartRate   = 12.0 * 1024 * 1024  // 12 MiB/s starting rate during active mouse/keyboard
	PacerMinRate     = 1.0 * 1024 * 1024   // 1 MiB/s floor under heavy Wi-Fi congestion
	PacerMaxRate     = 500.0 * 1024 * 1024 // 500 MiB/s ceiling
	PacerBurst       = 128.0 * 1024        // 128 KiB burst (2 chunks)
	PacerTargetQueue = 12 * time.Millisecond
	PacerPeriod      = 50 * time.Millisecond
	PacerBaseWindow  = 60 * time.Second
	ActivityHold     = 1200 * time.Millisecond
)

// Pacer protects interactive keyboard/mouse latency during LAN/Wi-Fi file transfers.
// When idle (>3s without input), file transfers run at full LAN speed; when input is
// active, it caps burst and dynamically adapts rate based on control-channel queueing delay.
type Pacer struct {
	mu            sync.Mutex
	rate          float64
	tokens        float64
	lastFill      time.Time
	lastAdjust    time.Time
	basePrev      time.Duration
	baseCur       time.Duration
	baseCurStart  time.Time
	limited       bool
	busy          bool
	lastInputNano int64 // atomic
	activeXfers   int32 // atomic
}

func NewPacer() *Pacer {
	now := time.Now()
	return &Pacer{
		rate:       PacerStartRate,
		tokens:     PacerBurst,
		lastFill:   now,
		lastAdjust: now,
	}
}

func (p *Pacer) NoteInput() {
	atomic.StoreInt64(&p.lastInputNano, time.Now().UnixNano())
}

func (p *Pacer) InputActive(now time.Time) bool {
	last := atomic.LoadInt64(&p.lastInputNano)
	return last > 0 && now.Sub(time.Unix(0, last)) < ActivityHold
}

func (p *Pacer) NeedFastProbe() bool {
	return atomic.LoadInt32(&p.activeXfers) > 0 && p.InputActive(time.Now())
}

func (p *Pacer) EnterTransfer() func() {
	atomic.AddInt32(&p.activeXfers, 1)
	return func() { atomic.AddInt32(&p.activeXfers, -1) }
}

func (p *Pacer) CurrentRate() float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rate
}

func (p *Pacer) ObserveRTT(rtt time.Duration) {
	if rtt <= 0 {
		return
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.syncActivityLocked(now)
	if now.Sub(p.lastAdjust) < PacerPeriod {
		return
	}
	p.fillLocked(now)
	p.lastAdjust = now

	if p.baseCur == 0 || now.Sub(p.baseCurStart) >= PacerBaseWindow {
		p.basePrev = p.baseCur
		p.baseCur = rtt
		p.baseCurStart = now
	} else if rtt < p.baseCur {
		p.baseCur = rtt
	}
	base := p.baseCur
	if p.basePrev > 0 && p.basePrev < base {
		base = p.basePrev
	}
	queued := rtt - base
	if p.limited && queued > PacerTargetQueue {
		over := float64(queued) / float64(PacerTargetQueue)
		if over > 4.0 {
			over = 4.0
		}
		p.rate *= (1.0 - 0.125*over)
		if p.rate < PacerMinRate {
			p.rate = PacerMinRate
		}
	} else if p.limited && p.busy {
		p.rate = p.rate*1.1 + 64*1024
		if p.rate > PacerMaxRate {
			p.rate = PacerMaxRate
		}
	}
	p.busy = false
}

func (p *Pacer) Wait(ctx context.Context, n int) error {
	for {
		now := time.Now()
		p.mu.Lock()
		p.syncActivityLocked(now)
		if !p.limited {
			p.mu.Unlock()
			return nil
		}
		p.fillLocked(now)
		if p.tokens >= float64(n) {
			p.tokens -= float64(n)
			p.busy = true
			p.mu.Unlock()
			return nil
		}
		wait := time.Duration((float64(n)-p.tokens)/p.rate*float64(time.Second)) + time.Millisecond
		if wait > 20*time.Millisecond {
			wait = 20 * time.Millisecond
		}
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (p *Pacer) syncActivityLocked(now time.Time) {
	active := p.InputActive(now)
	if active && !p.limited {
		if p.rate > PacerStartRate {
			p.rate = PacerStartRate
		}
		p.tokens = 0
		p.lastFill = now
		p.lastAdjust = now
		p.busy = false
	}
	p.limited = active
}

func (p *Pacer) fillLocked(now time.Time) {
	dt := now.Sub(p.lastFill).Seconds()
	if dt > 0 {
		p.tokens += dt * p.rate
		if p.tokens > PacerBurst {
			p.tokens = PacerBurst
		}
		p.lastFill = now
	}
}
