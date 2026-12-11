package core

import (
	"fmt"
	"sync"
	"time"
)

type LogEntry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

type Logger struct {
	mu      sync.Mutex
	entries []LogEntry
	max     int
	subs    map[chan LogEntry]struct{}
}

func NewLogger(max int) *Logger {
	if max <= 0 {
		max = 500
	}
	return &Logger{
		max:  max,
		subs: make(map[chan LogEntry]struct{}),
	}
}

func (l *Logger) Log(level, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	entry := LogEntry{
		Time:    time.Now().Format("15:04:05"),
		Level:   level,
		Message: msg,
	}
	l.mu.Lock()
	l.entries = append(l.entries, entry)
	if len(l.entries) > l.max {
		l.entries = l.entries[len(l.entries)-l.max:]
	}
	for ch := range l.subs {
		select {
		case ch <- entry:
		default:
		}
	}
	l.mu.Unlock()
}

func (l *Logger) Info(format string, args ...any)  { l.Log("INFO", format, args...) }
func (l *Logger) Warn(format string, args ...any)  { l.Log("WARN", format, args...) }
func (l *Logger) Error(format string, args ...any) { l.Log("ERROR", format, args...) }

func (l *Logger) Snapshot() []LogEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]LogEntry, len(l.entries))
	copy(out, l.entries)
	return out
}

func (l *Logger) Clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = nil
}

func (l *Logger) Subscribe() chan LogEntry {
	ch := make(chan LogEntry, 64)
	l.mu.Lock()
	l.subs[ch] = struct{}{}
	l.mu.Unlock()
	return ch
}

func (l *Logger) Unsubscribe(ch chan LogEntry) {
	l.mu.Lock()
	delete(l.subs, ch)
	l.mu.Unlock()
	close(ch)
}
