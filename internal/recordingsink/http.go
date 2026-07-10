// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package recordingsink

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// ErrNoURL is returned by NewHTTPDestination when no URL is configured.
var ErrNoURL = errors.New("recording sink: http url is required")

// errUnexpectedStatus wraps a non-2xx response from the ingest endpoint.
var errUnexpectedStatus = errors.New("recording sink: unexpected response status")

// defaultHTTPTimeout bounds a single delivery attempt. Durable retry across
// attempts is the sink's responsibility, so one attempt stays short.
const defaultHTTPTimeout = 30 * time.Second

// ndjsonContentType is the media type of a newline-delimited JSON batch body.
const ndjsonContentType = "application/x-ndjson"

// connIDHeader carries the session's connection id so the consumer can key a
// batch to a session without parsing the body.
const connIDHeader = "X-Twingate-Conn-Id"

// HTTPConfig configures the HTTP delivery destination.
type HTTPConfig struct {
	// URL is the ingest endpoint records are POSTed to. Required.
	URL string
	// BearerToken, when non-empty, is sent as an Authorization: Bearer header.
	// The caller resolves it from the environment; it is never read from config
	// files and never logged.
	BearerToken string
	// Timeout bounds a single delivery attempt. Zero selects the default.
	Timeout time.Duration
	// Client overrides the HTTP client (used in tests). Zero selects a client
	// with Timeout.
	Client *http.Client
}

// HTTPDestination delivers recording batches to an HTTP ingest endpoint as a
// newline-delimited JSON body. A 2xx response acknowledges the batch; anything
// else (including a transport error) is reported as a failure so the sink
// retries with backoff.
type HTTPDestination struct {
	url    string
	token  string
	client *http.Client
}

// NewHTTPDestination builds an HTTP destination from cfg.
func NewHTTPDestination(cfg HTTPConfig) (*HTTPDestination, error) {
	if cfg.URL == "" {
		return nil, ErrNoURL
	}

	client := cfg.Client
	if client == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = defaultHTTPTimeout
		}

		client = &http.Client{Timeout: timeout}
	}

	return &HTTPDestination{
		url:    cfg.URL,
		token:  cfg.BearerToken,
		client: client,
	}, nil
}

// Deliver POSTs the batch as an ndjson body. It returns nil only on a 2xx
// response.
func (d *HTTPDestination) Deliver(ctx context.Context, connID string, batch [][]byte) error {
	var body bytes.Buffer

	for _, line := range batch {
		body.Write(line)
		body.WriteByte('\n')
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, &body)
	if err != nil {
		return fmt.Errorf("build recording sink request: %w", err)
	}

	req.Header.Set("Content-Type", ndjsonContentType)
	req.Header.Set(connIDHeader, connID)

	if d.token != "" {
		req.Header.Set("Authorization", "Bearer "+d.token)
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("recording sink request failed: %w", err)
	}

	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("%w: %d", errUnexpectedStatus, resp.StatusCode)
	}

	return nil
}
