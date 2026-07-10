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
	// ErrInvalidConnID is returned when a session id is unsafe to use as a spool
	// filename (see validateSpoolID).
	ErrInvalidConnID = errors.New("recording sink: invalid session id")
	// ErrSpoolFull is returned by Enqueue when the spool is at its configured byte
	// ceiling and the record cannot be durably accepted.
	ErrSpoolFull = errors.New("recording sink: spool at capacity")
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
	// MaxSpoolBytes caps the total bytes held across all per-session spools. Zero
	// (the default) means unbounded. When a non-zero ceiling is reached Enqueue
	// refuses further records (loudly, with a metric) rather than filling the disk;
	// the affected sessions become incomplete but the gateway stays healthy.
	MaxSpoolBytes int64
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

	// RetryMax defaults when unset, then is clamped up to at least RetryInitial so
	// the backoff ceiling is never below its floor.
	if c.RetryMax <= 0 {
		c.RetryMax = defaultRetryMax
	}

	if c.RetryMax < c.RetryInitial {
		c.RetryMax = c.RetryInitial
	}
}

// session is one recorded session's in-memory delivery state. The durable state
// lives in the spool; this tracks worker signaling and completion.
type session struct {
	connID          string
	spool           *spool
	signal          chan struct{}
	sealed          atomic.Bool // no more records will be appended
	sawSessionEnd   atomic.Bool // a session_end record was observed
	spoolFullLogged atomic.Bool // a spool-full drop has been logged for this session
}

func newSession(connID string, sp *spool) *session {
	return &session{
		connID: connID,
		spool:  sp,
		signal: make(chan struct{}, 1),
	}
}

// Sink is a durable, at-least-once recording egress. It is safe for concurrent
// use by multiple recorders.
type Sink struct {
	cfg     Config
	dest    Destination
	logger  *zap.Logger
	metrics *Metrics

	// done is closed by Close to stop all delivery workers. ctx is cancelled at the
	// same time so an in-flight destination call is cancelled promptly rather than
	// running until its own timeout (honoring the Destination ctx contract).
	done chan struct{}
	//nolint:containedctx // sink-lifetime context; cancelled in Close to abort an in-flight delivery
	ctx      context.Context
	cancel   context.CancelFunc
	stopOnce sync.Once
	wg       sync.WaitGroup

	mu       sync.Mutex
	sessions map[string]*session
	closed   bool

	// spooledBytes tracks the total bytes currently held across all spools, for
	// the MaxSpoolBytes ceiling and the spool-bytes gauge.
	spooledBytes atomic.Int64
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

	// MkdirAll only applies the mode to directories it creates; tighten a
	// pre-existing spool dir so recording filenames/sizes are never world-listable.
	if err := os.Chmod(cfg.SpoolDir, 0o700); err != nil { //nolint:gosec // 0700 is correct for a directory; it restricts listing to the owner
		return nil, fmt.Errorf("restrict spool dir permissions: %w", err)
	}

	cfg.withDefaults()

	ctx, cancel := context.WithCancel(context.Background())

	s := &Sink{
		cfg:      cfg,
		dest:     dest,
		logger:   logger,
		metrics:  metrics,
		done:     make(chan struct{}),
		ctx:      ctx,
		cancel:   cancel,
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

	// Bound total spool growth: a persistently unreachable destination must not
	// fill the disk. On breach we refuse the record loudly (once per session) and
	// with a metric, leaving the gateway healthy at the cost of an incomplete
	// recording for the affected session.
	lineLen := int64(len(line)) + 1 // +1 for the newline append adds
	if s.cfg.MaxSpoolBytes > 0 && s.spooledBytes.Load()+lineLen > s.cfg.MaxSpoolBytes {
		s.metrics.recordDropped()

		if !sess.spoolFullLogged.Swap(true) {
			s.logger.Error("recording spool at capacity; dropping records for this session",
				zap.String("conn_id", connID),
				zap.Int64("max_spool_bytes", s.cfg.MaxSpoolBytes))
		}

		return fmt.Errorf("%w: %d bytes", ErrSpoolFull, s.cfg.MaxSpoolBytes)
	}

	if err := sess.spool.append(line); err != nil {
		return err
	}

	s.metrics.setSpoolBytes(s.spooledBytes.Add(lineLen))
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

	s.cleanupOrphanCursors()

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

	s.stopOnce.Do(func() {
		close(s.done)
		s.cancel() // cancel any in-flight destination call promptly
	})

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

// cleanupOrphanCursors removes cursor and cursor-temp files with no matching
// .spool. A crash between removing a spool's data file and its cursor, or during
// a cursor rename, can otherwise leave these behind to accumulate forever.
func (s *Sink) cleanupOrphanCursors() {
	patterns := []string{"*" + cursorExt, "*" + cursorExt + ".tmp"}

	for _, pattern := range patterns {
		matches, err := filepath.Glob(filepath.Join(s.cfg.SpoolDir, pattern))
		if err != nil {
			continue
		}

		for _, path := range matches {
			base := filepath.Base(path)
			connID := strings.TrimSuffix(strings.TrimSuffix(base, ".tmp"), cursorExt)

			if _, err := os.Stat(filepath.Join(s.cfg.SpoolDir, connID+spoolExt)); err == nil {
				continue // a live/recovered spool still owns this cursor
			}

			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				s.logger.Warn("remove orphan recording cursor file",
					zap.String("path", path), zap.Error(err))
			}
		}
	}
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
	// Scan the (potentially large) spool tail before taking the lock so recovery
	// of a big leftover spool does not block all Enqueue calls.
	endsWithSessionEnd := spoolEndsWithSessionEnd(path)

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
	sess.sawSessionEnd.Store(endsWithSessionEnd)
	s.sessions[connID] = sess
	s.metrics.setSpoolBytes(s.spooledBytes.Add(sp.size()))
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
	// ioBackoff grows on repeated local spool read/ack errors (e.g. a failing
	// disk) so a persistent error does not spin and flood the log. It resets on
	// any successful iteration.
	ioBackoff := s.cfg.RetryInitial

	for {
		if s.stopping() {
			return
		}

		lines, end, err := sess.spool.readBatch(s.cfg.BatchMaxLines, s.cfg.BatchMaxBytes)
		if err != nil {
			s.logger.Error("read recording spool batch",
				zap.String("conn_id", sess.connID),
				zap.Duration("backoff", ioBackoff), zap.Error(err))

			if !s.sleep(ioBackoff) {
				return
			}

			ioBackoff = min(ioBackoff*2, s.cfg.RetryMax)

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
				zap.String("conn_id", sess.connID),
				zap.Duration("backoff", ioBackoff), zap.Error(err))

			if !s.sleep(ioBackoff) {
				return
			}

			ioBackoff = min(ioBackoff*2, s.cfg.RetryMax)

			continue
		}

		ioBackoff = s.cfg.RetryInitial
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

		err := s.dest.Deliver(s.ctx, sess.connID, lines)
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

	size := sess.spool.size()

	// Forget the session before destroying its spool, so no concurrent
	// openSession can hand a caller a session whose spool is being removed.
	s.mu.Lock()
	delete(s.sessions, sess.connID)
	s.mu.Unlock()

	if err := sess.spool.remove(); err != nil {
		s.logger.Error("remove completed recording spool",
			zap.String("conn_id", sess.connID), zap.Error(err))
	}

	s.metrics.setSpoolBytes(s.spooledBytes.Add(-size))
	s.metrics.sessionCompleted()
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
