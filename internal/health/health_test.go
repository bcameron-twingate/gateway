// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package health

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decodeBody(t *testing.T, rr *httptest.ResponseRecorder) response {
	t.Helper()

	var body response
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))

	return body
}

func TestHealthz_AlwaysOK(t *testing.T) {
	c := NewChecker()

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)

	c.HealthzHandler()(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, statusOK, decodeBody(t, rr).Status)
}

func TestReadyz_AllChecksPass(t *testing.T) {
	c := NewChecker(
		Check{Name: "control-plane", Func: func(_ context.Context) error { return nil }},
		Check{Name: "tls-certificate", Func: func(_ context.Context) error { return nil }},
	)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)

	c.ReadyzHandler()(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)

	body := decodeBody(t, rr)
	assert.Equal(t, statusOK, body.Status)
	assert.Equal(t, "ok", body.Checks["control-plane"])
	assert.Equal(t, "ok", body.Checks["tls-certificate"])
}

func TestReadyz_FailingCheckReturns503(t *testing.T) {
	c := NewChecker(
		Check{Name: "control-plane", Func: func(_ context.Context) error { return nil }},
		Check{Name: "tls-certificate", Func: func(_ context.Context) error { return errors.New("certificate expired") }},
	)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)

	c.ReadyzHandler()(rr, req)

	assert.Equal(t, http.StatusServiceUnavailable, rr.Code)

	body := decodeBody(t, rr)
	assert.Equal(t, statusUnavailable, body.Status)
	assert.Equal(t, "ok", body.Checks["control-plane"])
	assert.Contains(t, body.Checks["tls-certificate"], "certificate expired")
}

func TestReadyz_NoChecksIsReady(t *testing.T) {
	c := NewChecker()

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)

	c.ReadyzHandler()(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, statusOK, decodeBody(t, rr).Status)
}

func TestReadyz_ChecksReceiveRequestContext(t *testing.T) {
	type ctxKey string

	key := ctxKey("marker")

	var gotValue any

	c := NewChecker(Check{Name: "ctx", Func: func(ctx context.Context) error {
		gotValue = ctx.Value(key)

		return nil
	}})

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil).
		WithContext(context.WithValue(context.Background(), key, "present"))

	c.ReadyzHandler()(rr, req)

	assert.Equal(t, "present", gotValue)
}
