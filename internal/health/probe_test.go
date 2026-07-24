// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package health

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestControlPlaneProbe_ReachableIsHealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := NewControlPlaneProbe(srv.URL, 0, zap.NewNop())
	p.client = srv.Client()

	require.NoError(t, p.Check(context.Background()))
}

func TestControlPlaneProbe_ServerErrorIsUnhealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	p := NewControlPlaneProbe(srv.URL, 0, zap.NewNop())
	p.client = srv.Client()

	require.Error(t, p.Check(context.Background()))
}

func TestControlPlaneProbe_TransportErrorIsUnhealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	url := srv.URL
	srv.Close() // now unreachable

	p := NewControlPlaneProbe(url, 0, zap.NewNop())

	require.Error(t, p.Check(context.Background()))
}

func TestControlPlaneProbe_CachesResultWithinTTL(t *testing.T) {
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := NewControlPlaneProbe(srv.URL, time.Hour, zap.NewNop())
	p.client = srv.Client()

	require.NoError(t, p.Check(context.Background()))
	require.NoError(t, p.Check(context.Background()))
	require.NoError(t, p.Check(context.Background()))

	assert.Equal(t, int32(1), hits.Load(), "result should be cached within the TTL")
}

func TestControlPlaneProbe_RefreshesAfterTTL(t *testing.T) {
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	now := time.Unix(1_000_000, 0)

	p := NewControlPlaneProbe(srv.URL, time.Minute, zap.NewNop())
	p.client = srv.Client()
	p.now = func() time.Time { return now }

	require.NoError(t, p.Check(context.Background()))

	now = now.Add(2 * time.Minute) // advance past TTL

	require.NoError(t, p.Check(context.Background()))

	assert.Equal(t, int32(2), hits.Load(), "result should refresh after the TTL expires")
}
