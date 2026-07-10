// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package logsink

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gateway/internal/config"
)

// fastClient is a retryablehttp client with near-zero backoff for tests.
func fastClient() *retryablehttp.Client {
	c := retryablehttp.NewClient()
	c.Logger = nil
	c.RetryMax = 5
	c.RetryWaitMin = time.Millisecond
	c.RetryWaitMax = 5 * time.Millisecond

	return c
}

func TestHTTPSyncerDeliversWithBearerAuth(t *testing.T) {
	var (
		mu     sync.Mutex
		bodies []string
		auth   string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		auth = r.Header.Get("Authorization")
		mu.Unlock()

		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.SinkConfig{Type: config.SinkTypeHTTP, URL: srv.URL, Auth: config.SinkAuthBearer, Token: "s3cret"}

	s, err := newHTTPSyncerWithClient(cfg, fastClient())
	require.NoError(t, err)

	for _, line := range []string{`{"n":1}`, `{"n":2}`, `{"n":3}`} {
		_, werr := s.Write([]byte(line + "\n"))
		require.NoError(t, werr)
	}

	require.NoError(t, s.Close()) // drains + flushes synchronously

	mu.Lock()
	defer mu.Unlock()

	require.NotEmpty(t, bodies)
	joined := strings.Join(bodies, "\n")
	assert.Contains(t, joined, `{"n":1}`)
	assert.Contains(t, joined, `{"n":2}`)
	assert.Contains(t, joined, `{"n":3}`)
	assert.Equal(t, "Bearer s3cret", auth)
}

func TestHTTPSyncerRetriesOnServerError(t *testing.T) {
	var attempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) < 3 {
			w.WriteHeader(http.StatusInternalServerError)

			return
		}

		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.SinkConfig{Type: config.SinkTypeHTTP, URL: srv.URL}

	s, err := newHTTPSyncerWithClient(cfg, fastClient())
	require.NoError(t, err)

	_, err = s.Write([]byte(`{"retry":true}` + "\n"))
	require.NoError(t, err)
	require.NoError(t, s.Close())

	assert.GreaterOrEqual(t, attempts.Load(), int32(3), "5xx responses are retried until success")
	assert.Zero(t, s.dropped.Load())
}

func TestHTTPSyncerDropsOnBufferOverflow(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}

		<-release // block the worker inside post()

		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := config.SinkConfig{
		Type:   config.SinkTypeHTTP,
		URL:    srv.URL,
		Buffer: &config.HTTPBufferConfig{MaxLines: 2},
	}

	s, err := newHTTPSyncerWithClient(cfg, fastClient())
	require.NoError(t, err)

	// First record is pulled by the worker, which then blocks in post().
	_, err = s.Write([]byte("trigger\n"))
	require.NoError(t, err)
	<-started

	// Worker is blocked; the buffer (cap 2) fills, everything after is dropped.
	_, _ = s.Write([]byte("a\n"))
	_, _ = s.Write([]byte("b\n"))

	for range 5 {
		_, _ = s.Write([]byte("drop\n"))
	}

	assert.Equal(t, int64(5), s.dropped.Load(), "records beyond buffer capacity are dropped and counted")

	close(release)
	require.NoError(t, s.Close())
}
