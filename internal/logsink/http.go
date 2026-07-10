// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package logsink

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hashicorp/go-retryablehttp"

	"gateway/internal/config"
)

// ErrEmptyTokenEnv is returned when a sink is configured with tokenEnv but the
// referenced environment variable is empty at startup (fail loud).
var ErrEmptyTokenEnv = errors.New("log sink token env var is empty")

const (
	httpRetryMax      = 4
	httpBatchSize     = 256
	httpFlushInterval = time.Second
	httpContentType   = "application/x-ndjson"

	// httpRequestTimeout bounds a single POST attempt (including its body
	// transfer) so a hung endpoint can never wedge the worker indefinitely.
	httpRequestTimeout = 10 * time.Second
	// httpRetryWaitMax caps exponential backoff between retries.
	httpRetryWaitMax = 5 * time.Second
)

// shutdownDrainTimeout bounds the flush-on-shutdown drain: Close returns after
// at most this long even if the endpoint is unresponsive, so a hung sink cannot
// hold up process shutdown. Buffered records still in flight past the deadline
// are dropped (best-effort loss, logged). It is a var only so tests can shorten
// it; production always uses the default.
var shutdownDrainTimeout = 5 * time.Second

// httpSyncer buffers log records in memory and ships them to an HTTP endpoint in
// newline-delimited batches, retrying with exponential backoff. The buffer is
// best-effort: when it is full, new records are dropped and counted (durable
// delivery is the recording sink's responsibility, never the log sink's). Write
// never blocks the logging hot path.
type httpSyncer struct {
	url     string
	token   string
	client  *retryablehttp.Client
	lines   chan []byte
	stop    chan struct{}
	done    chan struct{}
	dropped atomic.Int64
	report  func(msg string) // sink meta-errors go here (stderr by default)
}

func newHTTPSyncer(cfg config.SinkConfig) (*httpSyncer, error) {
	client := retryablehttp.NewClient()
	client.Logger = nil
	client.RetryMax = httpRetryMax
	client.RetryWaitMax = httpRetryWaitMax
	client.HTTPClient.Timeout = httpRequestTimeout

	return newHTTPSyncerWithClient(cfg, client)
}

// newHTTPSyncerWithClient lets tests inject a client tuned for fast backoff.
func newHTTPSyncerWithClient(cfg config.SinkConfig, client *retryablehttp.Client) (*httpSyncer, error) {
	token, err := resolveToken(cfg)
	if err != nil {
		return nil, err
	}

	s := &httpSyncer{
		url:    cfg.URL,
		token:  token,
		client: client,
		lines:  make(chan []byte, cfg.EffectiveMaxLines()),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
		report: func(msg string) { fmt.Fprintln(os.Stderr, "logsink http: "+msg) },
	}

	go s.run()

	return s, nil
}

// resolveToken reads the bearer token, in precedence order: TokenEnv (an env
// var name, preferred), then TokenFile, then the inline Token (dev/test only).
// Returns empty when auth is not bearer. The token itself is never logged.
func resolveToken(cfg config.SinkConfig) (string, error) {
	if cfg.Auth != config.SinkAuthBearer {
		return "", nil
	}

	if cfg.TokenEnv != "" {
		token := os.Getenv(cfg.TokenEnv)
		if token == "" {
			return "", fmt.Errorf("%w: %s", ErrEmptyTokenEnv, cfg.TokenEnv)
		}

		return token, nil
	}

	if cfg.TokenFile != "" {
		// #nosec G304 -- operator-configured token file path
		data, err := os.ReadFile(cfg.TokenFile)
		if err != nil {
			return "", fmt.Errorf("read sink token file: %w", err)
		}

		return strings.TrimSpace(string(data)), nil
	}

	return cfg.Token, nil
}

func (s *httpSyncer) Write(p []byte) (int, error) {
	line := make([]byte, len(p))
	copy(line, p)

	select {
	case s.lines <- line:
	default:
		s.dropped.Add(1)
	}

	return len(p), nil
}

func (s *httpSyncer) Sync() error {
	return nil
}

// Close signals the worker to drain and stop, then waits for it — but only up
// to shutdownDrainTimeout. If the endpoint is unresponsive the worker may still
// be blocked in an in-flight POST; rather than wedge process shutdown, Close
// returns after the grace period and lets the (soon-to-exit) process reap the
// goroutine. Records not delivered by then are lost (best-effort, logged).
func (s *httpSyncer) Close() error {
	close(s.stop)

	select {
	case <-s.done:
	case <-time.After(shutdownDrainTimeout):
		s.report("shutdown drain timed out; buffered records may be lost")
	}

	if dropped := s.dropped.Load(); dropped > 0 {
		s.report(fmt.Sprintf("dropped %d records on buffer overflow", dropped))
	}

	return nil
}

// run batches buffered records and flushes them on a full batch, a timer tick,
// or shutdown.
func (s *httpSyncer) run() {
	defer close(s.done)

	ticker := time.NewTicker(httpFlushInterval)
	defer ticker.Stop()

	batch := make([][]byte, 0, httpBatchSize)

	flush := func(ctx context.Context) {
		if len(batch) > 0 {
			s.post(ctx, batch)
			batch = batch[:0]
		}
	}

	for {
		select {
		case <-s.stop:
			ctx, cancel := context.WithTimeout(context.Background(), shutdownDrainTimeout)
			s.drain(ctx, &batch, flush)
			cancel()

			return
		case line := <-s.lines:
			batch = append(batch, line)
			if len(batch) >= httpBatchSize {
				flush(context.Background())
			}
		case <-ticker.C:
			flush(context.Background())
		}
	}
}

// drain flushes buffered records on shutdown under ctx's deadline. When the
// deadline is exceeded it stops, counting any still-buffered records as dropped
// so shutdown cannot block on an unresponsive endpoint.
func (s *httpSyncer) drain(ctx context.Context, batch *[][]byte, flush func(context.Context)) {
	for {
		if ctx.Err() != nil {
			if remaining := int64(len(*batch) + len(s.lines)); remaining > 0 {
				s.dropped.Add(remaining)
			}

			return
		}

		select {
		case line := <-s.lines:
			*batch = append(*batch, line)
			if len(*batch) >= httpBatchSize {
				flush(ctx)
			}
		default:
			flush(ctx)

			return
		}
	}
}

func (s *httpSyncer) post(ctx context.Context, batch [][]byte) {
	body := bytes.Join(batch, []byte("\n"))

	req, err := retryablehttp.NewRequest(http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		s.report("build request: " + err.Error())

		return
	}

	req = req.WithContext(ctx)

	req.Header.Set("Content-Type", httpContentType)

	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		s.report(fmt.Sprintf("post %d records: %v", len(batch), err))

		return
	}
	defer resp.Body.Close()

	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode >= http.StatusBadRequest {
		s.report(fmt.Sprintf("post %d records: status %d", len(batch), resp.StatusCode))
	}
}
