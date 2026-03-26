package kryptalogs

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// SlogHandler is a [slog.Handler] that sends encrypted log records to KryptaLogs.
// Records are buffered and flushed when the buffer reaches BatchSize or every FlushInterval.
type SlogHandler struct {
	client        *Client
	source        string
	batchSize     int
	flushInterval time.Duration
	minLevel      slog.Level
	attrs         []slog.Attr
	groups        []string

	mu     sync.Mutex
	buffer []bufferedRecord
	timer  *time.Timer
	closed bool
}

type bufferedRecord struct {
	message string
	level   string
	source  string
	time    time.Time
}

// SlogOption configures a SlogHandler.
type SlogOption func(*SlogHandler)

// WithSlogSource sets a fixed source label (overrides record source).
func WithSlogSource(source string) SlogOption {
	return func(h *SlogHandler) { h.source = source }
}

// WithSlogBatchSize sets the buffer size before auto-flush.
func WithSlogBatchSize(size int) SlogOption {
	return func(h *SlogHandler) { h.batchSize = size }
}

// WithSlogFlushInterval sets the periodic flush interval.
func WithSlogFlushInterval(d time.Duration) SlogOption {
	return func(h *SlogHandler) { h.flushInterval = d }
}

// WithSlogLevel sets the minimum log level.
func WithSlogLevel(level slog.Level) SlogOption {
	return func(h *SlogHandler) { h.minLevel = level }
}

// NewSlogHandler creates a slog.Handler that sends encrypted logs to KryptaLogs.
func NewSlogHandler(client *Client, opts ...SlogOption) *SlogHandler {
	h := &SlogHandler{
		client:        client,
		source:        client.Source,
		batchSize:     50,
		flushInterval: 5 * time.Second,
		minLevel:      slog.LevelInfo,
	}
	for _, opt := range opts {
		opt(h)
	}
	if h.flushInterval > 0 {
		h.timer = time.AfterFunc(h.flushInterval, h.timedFlush)
	}
	return h
}

var levelMap = map[slog.Level]string{
	slog.LevelDebug: "debug",
	slog.LevelInfo:  "info",
	slog.LevelWarn:  "warning",
	slog.LevelError: "error",
}

func slogLevelToString(l slog.Level) string {
	if s, ok := levelMap[l]; ok {
		return s
	}
	if l >= slog.LevelError {
		return "critical"
	}
	if l >= slog.LevelWarn {
		return "warning"
	}
	if l >= slog.LevelInfo {
		return "info"
	}
	return "debug"
}

func (h *SlogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.minLevel
}

func (h *SlogHandler) Handle(_ context.Context, r slog.Record) error {
	msg := r.Message

	// Append attrs
	if len(h.attrs) > 0 || r.NumAttrs() > 0 {
		msg = r.Message
		for _, a := range h.attrs {
			msg += " " + a.Key + "=" + a.Value.String()
		}
		r.Attrs(func(a slog.Attr) bool {
			msg += " " + a.Key + "=" + a.Value.String()
			return true
		})
	}

	rec := bufferedRecord{
		message: msg,
		level:   slogLevelToString(r.Level),
		source:  h.source,
		time:    r.Time,
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.closed {
		return nil
	}

	if h.batchSize <= 1 {
		h.mu.Unlock()
		err := h.client.Send(rec.message, rec.level, rec.source)
		h.mu.Lock()
		return err
	}

	h.buffer = append(h.buffer, rec)
	if len(h.buffer) >= h.batchSize {
		h.flushLocked()
	}
	return nil
}

func (h *SlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	newAttrs := make([]slog.Attr, len(h.attrs)+len(attrs))
	copy(newAttrs, h.attrs)
	copy(newAttrs[len(h.attrs):], attrs)
	return &SlogHandler{
		client:        h.client,
		source:        h.source,
		batchSize:     h.batchSize,
		flushInterval: h.flushInterval,
		minLevel:      h.minLevel,
		attrs:         newAttrs,
		groups:        h.groups,
		buffer:        h.buffer,
		timer:         h.timer,
	}
}

func (h *SlogHandler) WithGroup(name string) slog.Handler {
	newGroups := make([]string, len(h.groups)+1)
	copy(newGroups, h.groups)
	newGroups[len(h.groups)] = name
	return &SlogHandler{
		client:        h.client,
		source:        h.source,
		batchSize:     h.batchSize,
		flushInterval: h.flushInterval,
		minLevel:      h.minLevel,
		attrs:         h.attrs,
		groups:        newGroups,
		buffer:        h.buffer,
		timer:         h.timer,
	}
}

func (h *SlogHandler) timedFlush() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.flushLocked()
	if !h.closed && h.flushInterval > 0 {
		h.timer.Reset(h.flushInterval)
	}
}

func (h *SlogHandler) flushLocked() {
	if len(h.buffer) == 0 {
		return
	}
	records := h.buffer
	h.buffer = nil

	pubKey, err := h.client.ensurePublicKey()
	if err != nil {
		return
	}

	logs := make([]logPayload, 0, len(records))
	for _, rec := range records {
		encrypted, err := HybridEncrypt(pubKey, rec.message)
		if err != nil {
			continue
		}
		logs = append(logs, logPayload{
			Source:             rec.source,
			Level:              rec.level,
			Timestamp:          rec.time.UTC().Format(time.RFC3339Nano),
			Ciphertext:         encrypted.Ciphertext,
			IV:                 encrypted.IV,
			EphemeralPublicKey: encrypted.EphemeralPublicKey,
		})
	}

	resp, err := h.client.doRequest("POST", "/api/v1/logs/batch", map[string]any{"logs": logs})
	if err != nil {
		return
	}
	resp.Body.Close()
}

// Flush sends all buffered records immediately.
func (h *SlogHandler) Flush() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.flushLocked()
}

// Close flushes remaining records and stops the periodic flush timer.
func (h *SlogHandler) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	if h.timer != nil {
		h.timer.Stop()
	}
	h.flushLocked()
}
