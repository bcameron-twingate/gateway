// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package recordingsink

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHTTPDestination_PostsNDJSONWithAuth(t *testing.T) {
	var (
		mu      sync.Mutex
		gotBody string
		gotAuth string
		gotType string
		gotConn string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)

		mu.Lock()
		gotBody = string(body)
		gotAuth = r.Header.Get("Authorization")
		gotType = r.Header.Get("Content-Type")
		gotConn = r.Header.Get("X-Twingate-Conn-Id")
		mu.Unlock()

		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dest, err := NewHTTPDestination(HTTPConfig{URL: srv.URL, BearerToken: "secret-token"})
	require.NoError(t, err)

	batch := [][]byte{[]byte(`{"seq":1}`), []byte(`{"seq":2}`)}
	require.NoError(t, dest.Deliver(context.Background(), "conn-1", batch))

	mu.Lock()
	defer mu.Unlock()

	assert.Equal(t, "{\"seq\":1}\n{\"seq\":2}\n", gotBody)
	assert.Equal(t, "Bearer secret-token", gotAuth)
	assert.Equal(t, "application/x-ndjson", gotType)
	assert.Equal(t, "conn-1", gotConn)
}

func TestHTTPDestination_Non2xxIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	dest, err := NewHTTPDestination(HTTPConfig{URL: srv.URL})
	require.NoError(t, err)

	err = dest.Deliver(context.Background(), "conn-1", [][]byte{[]byte(`{"seq":1}`)})
	require.Error(t, err)
}

func TestHTTPDestination_NoAuthHeaderWhenTokenEmpty(t *testing.T) {
	var (
		mu      sync.Mutex
		gotAuth string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()

		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	dest, err := NewHTTPDestination(HTTPConfig{URL: srv.URL})
	require.NoError(t, err)

	require.NoError(t, dest.Deliver(context.Background(), "conn-1", [][]byte{[]byte(`{}`)}))

	mu.Lock()
	defer mu.Unlock()

	assert.Empty(t, gotAuth)
}

func TestHTTPDestination_RequiresURL(t *testing.T) {
	_, err := NewHTTPDestination(HTTPConfig{})
	require.Error(t, err)
}
