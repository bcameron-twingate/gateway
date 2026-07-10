// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package logsink

import (
	"bufio"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gateway/internal/config"
)

func TestSyslogSyncerOctetFraming(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	defer ln.Close()

	frames := make(chan string, 1)

	go acceptOctetFrame(ln, frames)

	s, err := newSyslogSyncer(config.SyslogNetworkTCP, ln.Addr().String(), config.SyslogFramingOctet)
	require.NoError(t, err)

	defer s.Close()

	n, err := s.Write([]byte(`{"message":"hello"}` + "\n"))
	require.NoError(t, err)
	assert.Equal(t, len(`{"message":"hello"}`+"\n"), n, "Write reports bytes consumed from the caller's slice")

	record := <-frames
	assert.True(t, strings.HasPrefix(record, fmt.Sprintf("<%d>1 ", syslogPriority)), "record carries the RFC5424 PRI+version header: %q", record)
	assert.Contains(t, record, syslogAppName)
	assert.True(t, strings.HasSuffix(record, `{"message":"hello"}`), "record ends with the trimmed log line: %q", record)
}

func TestSyslogSyncerNewlineFraming(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	defer ln.Close()

	lines := make(chan string, 1)

	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()

		line, _ := bufio.NewReader(conn).ReadString('\n')
		lines <- line
	}()

	s, err := newSyslogSyncer(config.SyslogNetworkTCP, ln.Addr().String(), config.SyslogFramingNewline)
	require.NoError(t, err)

	defer s.Close()

	_, err = s.Write([]byte(`{"message":"bye"}` + "\n"))
	require.NoError(t, err)

	line := <-lines
	assert.True(t, strings.HasPrefix(line, fmt.Sprintf("<%d>1 ", syslogPriority)))
	assert.True(t, strings.HasSuffix(line, `{"message":"bye"}`+"\n"), "newline framing is LF-terminated: %q", line)
	assert.NotContains(t, strings.TrimSuffix(line, "\n"), "\n", "exactly one record per line")
}

// acceptOctetFrame reads one RFC 6587 octet-counted frame ("<len> <record>")
// and sends the decoded record.
func acceptOctetFrame(ln net.Listener, out chan<- string) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()

	reader := bufio.NewReader(conn)

	lenField, err := reader.ReadString(' ')
	if err != nil {
		return
	}

	count, err := strconv.Atoi(strings.TrimSpace(lenField))
	if err != nil {
		return
	}

	buf := make([]byte, count)
	if _, err := readFull(reader, buf); err != nil {
		return
	}

	out <- string(buf)
}

func readFull(r *bufio.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n

		if err != nil {
			return total, err
		}
	}

	return total, nil
}
