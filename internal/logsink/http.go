// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package logsink

import (
	"bytes"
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

const (
	httpRetryMax      = 4
	httpBatchSize     = 256
	httpFlushInterval = time.Second
	httpContentType   = "application/x-ndjson"
)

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

// resolveToken reads the bearer token from TokenFile (preferred) or the inline
// Token. Returns empty when auth is not bearer.
func resolveToken(cfg config.SinkConfig) (string, error) {
	if cfg.Auth != config.SinkAuthBearer {
		return "", nil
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

func (s *httpSyncer) Close() error {
	close(s.stop)
	<-s.done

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

	flush := func() {
		if len(batch) > 0 {
			s.post(batch)
			batch = batch[:0]
		}
	}

	for {
		select {
		case <-s.stop:
			s.drain(&batch, flush)

			return
		case line := <-s.lines:
			batch = append(batch, line)
			if len(batch) >= httpBatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// drain flushes every buffered record on shutdown.
func (s *httpSyncer) drain(batch *[][]byte, flush func()) {
	for {
		select {
		case line := <-s.lines:
			*batch = append(*batch, line)
			if len(*batch) >= httpBatchSize {
				flush()
			}
		default:
			flush()

			return
		}
	}
}

func (s *httpSyncer) post(batch [][]byte) {
	body := bytes.Join(batch, []byte("\n"))

	req, err := retryablehttp.NewRequest(http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		s.report("build request: " + err.Error())

		return
	}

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
