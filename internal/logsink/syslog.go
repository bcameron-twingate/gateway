// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package logsink

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"gateway/internal/config"
)

// syslogPriority encodes facility local0 (16) and severity info (6):
// PRI = facility*8 + severity = 134. Severity is fixed because a WriteSyncer
// only sees encoded bytes, not the zap level; consumers key off the embedded
// record instead.
const syslogPriority = 16*8 + 6

const syslogAppName = "gateway"

// syslogSyncer streams log records to a syslog collector over TCP or UDP using
// RFC 5424 message format and RFC 6587 framing (octet-counting or LF-delimited).
// A failed write triggers a single reconnect-and-retry. Safe for concurrent use.
type syslogSyncer struct {
	mu       sync.Mutex
	network  string
	address  string
	framing  string
	hostname string
	conn     net.Conn
}

func newSyslogSyncer(network, address, framing string) (*syslogSyncer, error) {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "-"
	}

	s := &syslogSyncer{
		network:  network,
		address:  address,
		framing:  framing,
		hostname: host,
	}

	if err := s.connect(); err != nil {
		return nil, err
	}

	return s, nil
}

func (s *syslogSyncer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	frame := s.frame(p)

	if err := s.writeFrame(frame); err != nil {
		// One reconnect-and-retry: SIEM collectors and load balancers drop idle
		// TCP connections, so a stale conn is the common, recoverable failure.
		s.closeConn()

		if cerr := s.connect(); cerr != nil {
			return 0, fmt.Errorf("syslog reconnect: %w", cerr)
		}

		if err := s.writeFrame(frame); err != nil {
			return 0, err
		}
	}

	return len(p), nil
}

func (s *syslogSyncer) Sync() error {
	return nil
}

func (s *syslogSyncer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.closeConn()

	return nil
}

func (s *syslogSyncer) connect() error {
	conn, err := net.DialTimeout(s.network, s.address, 5*time.Second)
	if err != nil {
		return fmt.Errorf("dial syslog %s/%s: %w", s.network, s.address, err)
	}

	s.conn = conn

	return nil
}

// frame builds the RFC 5424 record and applies the configured RFC 6587 framing.
func (s *syslogSyncer) frame(p []byte) []byte {
	msg := bytes.TrimRight(p, "\n")
	ts := time.Now().UTC().Format(time.RFC3339)

	// <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
	header := fmt.Sprintf("<%d>1 %s %s %s - - - ", syslogPriority, ts, s.hostname, syslogAppName)

	record := make([]byte, 0, len(header)+len(msg))
	record = append(record, header...)
	record = append(record, msg...)

	if s.framing == config.SyslogFramingNewline {
		return append(record, '\n')
	}

	// Octet-counting: "<byte-count> <record>".
	return fmt.Appendf(nil, "%d %s", len(record), record)
}

func (s *syslogSyncer) writeFrame(frame []byte) error {
	if s.conn == nil {
		return net.ErrClosed
	}

	if _, err := s.conn.Write(frame); err != nil {
		return fmt.Errorf("write syslog: %w", err)
	}

	return nil
}

func (s *syslogSyncer) closeConn() {
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
}
