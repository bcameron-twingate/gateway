// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package recordingsink

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"gateway/internal/recording"
)

// Sentinel errors.
var (
	// ErrNoDestination is returned by NewSink when no Destination is supplied.
	ErrNoDestination = errors.New("recording sink: destination is required")
	// ErrNoSpoolDir is returned by NewSink when no spool directory is supplied.
	ErrNoSpoolDir = errors.New("recording sink: spool directory is required")
	// ErrClosed is returned by Enqueue after the sink has been closed.
	ErrClosed = errors.New("recording sink: closed")
)

// Delivery-tuning defaults, applied when the corresponding Config field is zero.
const (
	defaultBatchMaxLines = 256
	defaultBatchMaxBytes = 1 << 20 // 1 MiB
	defaultRetryInitial  = time.Second
	defaultRetryMax      = 30 * time.Second
)

// Config tunes the sink's spool location and delivery behavior. Zero-valued
// fields fall back to sensible defaults.
type Config struct {
	// SpoolDir is the directory holding per-session spool files. Required.
	SpoolDir string
	// BatchMaxLines caps how many records are delivered in one destination call.
	BatchMaxLines int
	// BatchMaxBytes caps the payload bytes delivered in one destination call.
	BatchMaxBytes int
	// RetryInitial is the first backoff interval after a failed delivery.
	RetryInitial time.Duration
	// RetryMax is the ceiling the backoff doubles towards.
	RetryMax time.Duration
	// HeartbeatInterval, when > 0, logs a periodic liveness/counter line (L16).
	HeartbeatInterval time.Duration
}

func (c *Config) withDefaults() {
	if c.BatchMaxLines <= 0 {
		c.BatchMaxLines = defaultBatchMaxLines
	}

	if c.BatchMaxBytes <= 0 {
		c.BatchMaxBytes = defaultBatchMaxBytes
	}

	if c.RetryInitial <= 0 {
		c.RetryInitial = defaultRetryInitial
	}

	if c.RetryMax < c.RetryInitial {
		c.RetryMax = defaultRetryMax
	}

	if c.RetryMax < c.RetryInitial {
		c.RetryMax = c.RetryInitial
	}
}

// session is one recorded session's in-memory delivery state. The durable state
// lives in the spool; this tracks worker signaling and completion.
type session struct {
	connID        string
	spool         *spool
	signal        chan struct{}
	sealed        atomic.Bool // no more records will be appended
	sawSessionEnd atomic.Bool // a session_end record was observed
	done          chan struct{}
}

func newSession(connID string, sp *spool) *session {
	return &session{
		connID: connID,
		spool:  sp,
		signal: make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
}

// Sink is a durable, at-least-once recording egress. It is safe for concurrent
// use by multiple recorders.
type Sink struct {
	cfg     Config
	dest    Destination
	logger  *zap.Logger
	metrics *Metrics

	// done is closed by Close to stop all delivery workers. In-flight destination
	// calls are bounded by the destination's own timeout rather than cancelled.
	done     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup

	mu       sync.Mutex
	sessions map[string]*session
	closed   bool
}

// NewSink creates a sink that spools to cfg.SpoolDir and delivers to dest. It
// creates the spool directory if it does not exist. Call Recover once after
// construction to re-adopt any spool left by a previous process.
func NewSink(cfg Config, dest Destination, logger *zap.Logger, metrics *Metrics) (*Sink, error) {
	if dest == nil {
		return nil, ErrNoDestination
	}

	if cfg.SpoolDir == "" {
		return nil, ErrNoSpoolDir
	}

	if err := os.MkdirAll(cfg.SpoolDir, 0o700); err != nil {
		return nil, fmt.Errorf("create spool dir: %w", err)
	}

	cfg.withDefaults()

	s := &Sink{
		cfg:      cfg,
		dest:     dest,
		logger:   logger,
		metrics:  metrics,
		done:     make(chan struct{}),
		sessions: make(map[string]*session),
	}

	s.startHeartbeat()

	return s, nil
}

// Enqueue durably spools one envelope record for the given session and wakes its
// delivery worker. It returns once the record is fsynced to the spool; delivery
// happens asynchronously. Enqueue never blocks on the destination, so a slow or
// unreachable sink cannot stall the recorder.
func (s *Sink) Enqueue(connID string, rec recording.Record) error {
	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal recording record: %w", err)
	}

	sess, err := s.openSession(connID)
	if err != nil {
		return err
	}

	if err := sess.spool.append(line); err != nil {
		return err
	}

	s.metrics.recordSpooled()

	if rec.RecordType() == recording.TypeSessionEnd {
		sess.sawSessionEnd.Store(true)
		sess.sealed.Store(true)
	}

	s.notify(sess)

	return nil
}

// Recover re-adopts spool files left by a previous process and resumes their
// delivery. Recovered sessions are terminal (no live producer), so each is
// drained fully and removed. Call once, after NewSink, before serving traffic.
func (s *Sink) Recover() error {
	matches, err := filepath.Glob(filepath.Join(s.cfg.SpoolDir, "*"+spoolExt))
	if err != nil {
		return fmt.Errorf("scan spool dir: %w", err)
	}

	recovered := 0

	for _, path := range matches {
		connID := strings.TrimSuffix(filepath.Base(path), spoolExt)

		if s.readopt(connID, path) {
			recovered++
		}
	}

	if recovered > 0 {
		s.logger.Info("re-adopted spooled recording sessions after restart",
			zap.Int("count", recovered))
	}

	return nil
}

// Close stops all delivery, bounded by ctx. Undelivered records remain spooled
// for the next process to re-adopt via Recover. Close is idempotent.
func (s *Sink) Close(ctx context.Context) error {
	s.mu.Lock()

	if s.closed {
		s.mu.Unlock()

		return nil
	}

	s.closed = true
	s.mu.Unlock()

	s.stopOnce.Do(func() { close(s.done) })

	// Not part of s.wg: this waiter observes s.wg and must not be counted by it.
	waited := make(chan struct{})

	go func() {
		s.wg.Wait()
		close(waited)
	}()

	select {
	case <-waited:
	case <-ctx.Done():
		s.logger.Warn("recording sink shutdown timed out; spooled records preserved for next start")
	}

	s.mu.Lock()

	for _, sess := range s.sessions {
		if err := sess.spool.close(); err != nil {
			s.logger.Error("close recording spool on shutdown",
				zap.String("conn_id", sess.connID), zap.Error(err))
		}
	}

	s.mu.Unlock()

	return nil
}

// stopping reports whether Close has been called.
func (s *Sink) stopping() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// openSession returns the live session for connID, creating its spool and worker
// on first use.
func (s *Sink) openSession(connID string) (*session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil, ErrClosed
	}

	if sess, ok := s.sessions[connID]; ok {
		return sess, nil
	}

	sp, err := openSpool(s.cfg.SpoolDir, connID)
	if err != nil {
		return nil, err
	}

	sess := newSession(connID, sp)
	s.sessions[connID] = sess
	s.metrics.sessionOpened()
	s.startWorker(sess)

	return sess, nil
}

// readopt re-adopts an orphan spool for connID. It reports whether a worker was
// started (false when the sink is closed or the session is already live).
func (s *Sink) readopt(connID, path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return false
	}

	if _, ok := s.sessions[connID]; ok {
		return false
	}

	sp, err := openSpool(s.cfg.SpoolDir, connID)
	if err != nil {
		s.logger.Error("re-adopt orphan recording spool",
			zap.String("conn_id", connID), zap.Error(err))

		return false
	}

	sess := newSession(connID, sp)
	sess.sealed.Store(true)
	sess.sawSessionEnd.Store(spoolEndsWithSessionEnd(path))
	s.sessions[connID] = sess
	s.metrics.sessionOpened()
	s.startWorker(sess)

	return true
}

// notify wakes a worker without blocking if a wake is already pending.
func (s *Sink) notify(sess *session) {
	select {
	case sess.signal <- struct{}{}:
	default:
	}
}

func (s *Sink) startWorker(sess *session) {
	s.wg.Go(func() {
		s.worker(sess)
	})
}

// worker delivers a single session's spooled records in order until the session
// is fully delivered (then it removes the spool) or the sink shuts down (then it
// returns, leaving the spool durable for the next process to re-adopt).
func (s *Sink) worker(sess *session) {
	for {
		if s.stopping() {
			return
		}

		lines, end, err := sess.spool.readBatch(s.cfg.BatchMaxLines, s.cfg.BatchMaxBytes)
		if err != nil {
			s.logger.Error("read recording spool batch",
				zap.String("conn_id", sess.connID), zap.Error(err))

			if !s.sleep(s.cfg.RetryInitial) {
				return
			}

			continue
		}

		if len(lines) == 0 {
			if sess.sealed.Load() && sess.spool.drained() {
				s.finish(sess)

				return
			}

			if !s.awaitSignal(sess) {
				return
			}

			continue
		}

		if !s.deliver(sess, lines) {
			return // shutdown mid-delivery; records stay spooled
		}

		if err := sess.spool.ack(end); err != nil {
			s.logger.Error("persist recording spool cursor",
				zap.String("conn_id", sess.connID), zap.Error(err))

			if !s.sleep(s.cfg.RetryInitial) {
				return
			}

			continue
		}

		s.metrics.recordsDelivered(len(lines))
	}
}

// deliver sends one batch, retrying with exponential backoff until the
// destination acknowledges it. It returns false only when the sink is shutting
// down, in which case the batch is left spooled and unacked.
func (s *Sink) deliver(sess *session, lines [][]byte) bool {
	backoff := s.cfg.RetryInitial

	for {
		if s.stopping() {
			return false
		}

		err := s.dest.Deliver(context.Background(), sess.connID, lines)
		if err == nil {
			return true
		}

		s.metrics.deliveryFailed()
		s.logger.Warn("recording sink delivery failed; will retry",
			zap.String("conn_id", sess.connID),
			zap.Int("records", len(lines)),
			zap.Duration("backoff", backoff),
			zap.Error(err))

		if !s.sleep(backoff) {
			return false
		}

		backoff = min(backoff*2, s.cfg.RetryMax)
	}
}

// finish removes a fully-delivered session's spool and forgets it.
func (s *Sink) finish(sess *session) {
	if sess.spool.hasData() && !sess.sawSessionEnd.Load() {
		s.logger.Warn("recording session delivered without a session_end record; "+
			"it was likely truncated by an earlier crash",
			zap.String("conn_id", sess.connID))
	}

	if err := sess.spool.remove(); err != nil {
		s.logger.Error("remove completed recording spool",
			zap.String("conn_id", sess.connID), zap.Error(err))
	}

	s.mu.Lock()
	delete(s.sessions, sess.connID)
	s.mu.Unlock()

	s.metrics.sessionCompleted()
	close(sess.done)
}

// sleep waits for d unless the sink shuts down first. It reports whether the
// full interval elapsed (true) or shutdown interrupted it (false).
func (s *Sink) sleep(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-s.done:
		return false
	case <-timer.C:
		return true
	}
}

// awaitSignal blocks until a new record is enqueued for the session or the sink
// shuts down. It reports whether a signal arrived (true) or shutdown did (false).
func (s *Sink) awaitSignal(sess *session) bool {
	select {
	case <-s.done:
		return false
	case <-sess.signal:
		return true
	}
}

// startHeartbeat launches the optional periodic liveness log (L16).
func (s *Sink) startHeartbeat() {
	if s.cfg.HeartbeatInterval <= 0 {
		return
	}

	s.wg.Go(func() {
		ticker := time.NewTicker(s.cfg.HeartbeatInterval)
		defer ticker.Stop()

		for {
			select {
			case <-s.done:
				return
			case <-ticker.C:
				s.mu.Lock()
				active := len(s.sessions)
				s.mu.Unlock()

				s.logger.Info("recording sink heartbeat",
					zap.Int("active_sessions", active))
			}
		}
	})
}

// spoolEndsWithSessionEnd reports whether the last complete record in the spool
// at path is a session_end. Used at recovery to distinguish a cleanly finished
// session from one truncated by a crash.
func spoolEndsWithSessionEnd(path string) bool {
	f, err := os.Open(path) //nolint:gosec // path is built from the operator-configured spool dir and a conn id
	if err != nil {
		return false
	}

	defer func() { _ = f.Close() }()

	reader := bufio.NewReader(f)
	lastType := ""

	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 && line[len(line)-1] == '\n' {
			var rec struct {
				Type string `json:"type"`
			}

			if json.Unmarshal(line[:len(line)-1], &rec) == nil {
				lastType = rec.Type
			}
		}

		if err != nil {
			break
		}
	}

	return lastType == recording.TypeSessionEnd
}
