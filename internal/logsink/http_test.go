// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package logsink

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

func TestResolveTokenPrecedence(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte("  file-token\n"), 0o600))

	tests := []struct {
		name    string
		setEnv  bool
		envVal  string
		cfg     config.SinkConfig
		want    string
		wantErr error
	}{
		{
			name: "not bearer yields empty",
			cfg:  config.SinkConfig{Auth: "", Token: "ignored"},
			want: "",
		},
		{
			name:   "tokenEnv wins over file and inline",
			setEnv: true, envVal: "env-token",
			cfg:  config.SinkConfig{Auth: config.SinkAuthBearer, TokenEnv: "GATEWAY_TEST_TOK", TokenFile: tokenFile, Token: "inline"},
			want: "env-token",
		},
		{
			name: "tokenFile wins over inline",
			cfg:  config.SinkConfig{Auth: config.SinkAuthBearer, TokenFile: tokenFile, Token: "inline"},
			want: "file-token",
		},
		{
			name: "inline token used as last resort",
			cfg:  config.SinkConfig{Auth: config.SinkAuthBearer, Token: "inline"},
			want: "inline",
		},
		{
			name:   "tokenEnv set but env empty errors",
			setEnv: true, envVal: "",
			cfg:     config.SinkConfig{Auth: config.SinkAuthBearer, TokenEnv: "GATEWAY_TEST_TOK", Token: "inline"},
			wantErr: ErrEmptyTokenEnv,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.setEnv {
				t.Setenv("GATEWAY_TEST_TOK", tt.envVal)
			}

			got, err := resolveToken(tt.cfg)
			if tt.wantErr != nil {
				require.Error(t, err)
				assert.ErrorIs(t, err, tt.wantErr)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestHTTPSyncerCloseBoundedWhenEndpointHangs(t *testing.T) {
	// Shorten the shutdown grace period for the test.
	orig := shutdownDrainTimeout
	shutdownDrainTimeout = 200 * time.Millisecond

	block := make(chan struct{})
	got := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case got <- struct{}{}:
		default:
		}

		<-block // hang until the test releases it
		w.WriteHeader(http.StatusOK)
	}))

	// A client with no request timeout: without the bounded Close, a hung
	// endpoint would block shutdown indefinitely.
	client := retryablehttp.NewClient()
	client.Logger = nil
	client.RetryMax = 0

	cfg := config.SinkConfig{Type: config.SinkTypeHTTP, URL: srv.URL}

	s, err := newHTTPSyncerWithClient(cfg, client)
	require.NoError(t, err)

	// Teardown: release the handler, wait for the (leaked) worker to fully
	// exit before restoring the shared timeout var, then stop the server.
	defer func() {
		close(block)
		<-s.done

		shutdownDrainTimeout = orig

		srv.Close()
	}()

	_, err = s.Write([]byte("hang\n"))
	require.NoError(t, err)

	<-got // worker is now blocked inside post()

	done := make(chan error, 1)
	start := time.Now()

	go func() { done <- s.Close() }()

	select {
	case cerr := <-done:
		require.NoError(t, cerr)
		assert.Less(t, time.Since(start), 2*time.Second,
			"Close must return within the bounded drain deadline, not block on the hung endpoint")
	case <-time.After(3 * time.Second):
		t.Fatal("Close blocked past the bounded shutdown deadline")
	}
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
