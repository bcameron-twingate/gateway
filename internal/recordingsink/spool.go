// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package recordingsink

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// Spool file extensions. Each recorded session owns one <connID>.spool holding
// its envelope records as newline-delimited JSON, plus one <connID>.cursor
// holding the byte offset up to which records have been acknowledged by the
// destination. The cursor is what makes delivery survive a crash: on restart the
// spool is reopened and delivery resumes from the persisted offset.
const (
	spoolExt  = ".spool"
	cursorExt = ".cursor"
)

// spool is a durable, ordered, single-session record buffer backed by an
// append-only file and a persisted acknowledgment cursor. It is safe for
// concurrent use: the producer (recorder flush) calls append while the delivery
// worker calls readBatch/ack.
type spool struct {
	connID     string
	dataPath   string
	cursorPath string

	mu       sync.Mutex
	writer   *os.File
	writeOff int64
	ackOff   int64
}

// openSpool opens (creating if absent) the spool for connID under dir. If a
// spool already exists on disk its size and persisted cursor are adopted, so a
// reopened spool resumes exactly where the previous process left off.
func openSpool(dir, connID string) (*spool, error) {
	dataPath := filepath.Join(dir, connID+spoolExt)
	cursorPath := filepath.Join(dir, connID+cursorExt)

	writer, err := os.OpenFile(dataPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // path is built from the operator-configured spool dir and a conn id
	if err != nil {
		return nil, fmt.Errorf("open spool data: %w", err)
	}

	info, err := writer.Stat()
	if err != nil {
		_ = writer.Close()

		return nil, fmt.Errorf("stat spool data: %w", err)
	}

	ackOff, err := readCursor(cursorPath)
	if err != nil {
		_ = writer.Close()

		return nil, err
	}

	// A cursor past end-of-file (truncated data) is clamped so delivery cannot
	// seek beyond the available records.
	if ackOff > info.Size() {
		ackOff = info.Size()
	}

	return &spool{
		connID:     connID,
		dataPath:   dataPath,
		cursorPath: cursorPath,
		writer:     writer,
		writeOff:   info.Size(),
		ackOff:     ackOff,
	}, nil
}

// append writes one record as a newline-terminated line. The line must not
// itself contain a newline (envelope records are single-line JSON).
func (s *spool) append(line []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	buf := make([]byte, 0, len(line)+1)
	buf = append(buf, line...)
	buf = append(buf, '\n')

	n, err := s.writer.Write(buf)
	if err != nil {
		return fmt.Errorf("append spool record: %w", err)
	}

	if err := s.writer.Sync(); err != nil {
		return fmt.Errorf("sync spool record: %w", err)
	}

	s.writeOff += int64(n)

	return nil
}

// readBatch returns up to maxLines records (and no more than maxBytes of line
// payload) starting at the acknowledgment cursor, along with the byte offset
// immediately after the last returned record. That offset is what ack persists.
// Trailing newlines are stripped from the returned lines.
func (s *spool) readBatch(maxLines, maxBytes int) ([][]byte, int64, error) {
	s.mu.Lock()
	start := s.ackOff
	s.mu.Unlock()

	reader, err := os.Open(s.dataPath) //nolint:gosec // path is built from the operator-configured spool dir and a conn id
	if err != nil {
		return nil, 0, fmt.Errorf("open spool for read: %w", err)
	}

	defer func() { _ = reader.Close() }()

	if _, err := reader.Seek(start, io.SeekStart); err != nil {
		return nil, 0, fmt.Errorf("seek spool: %w", err)
	}

	var (
		lines [][]byte
		off   = start
		bytes int
		scan  = bufio.NewReader(reader)
	)

	for len(lines) < maxLines {
		line, err := scan.ReadBytes('\n')
		if len(line) == 0 || line[len(line)-1] != '\n' {
			// Incomplete trailing write (no terminating newline yet): stop at the
			// last complete record. A partial line is re-read once fully flushed.
			break
		}

		payload := line[:len(line)-1]
		if len(lines) > 0 && bytes+len(payload) > maxBytes {
			break
		}

		cp := make([]byte, len(payload))
		copy(cp, payload)
		lines = append(lines, cp)
		off += int64(len(line))
		bytes += len(payload)

		if err == io.EOF {
			break
		}
	}

	return lines, off, nil
}

// ack persists the acknowledgment cursor at the given offset. On the next
// readBatch (or after a restart) delivery resumes from here.
func (s *spool) ack(offset int64) error {
	if err := writeCursor(s.cursorPath, offset); err != nil {
		return err
	}

	s.mu.Lock()
	s.ackOff = offset
	s.mu.Unlock()

	return nil
}

// drained reports whether every appended record has been acknowledged.
func (s *spool) drained() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.ackOff >= s.writeOff
}

// hasData reports whether the spool has ever held any bytes. A recovered spool
// with no data is a stale empty file rather than a truncated session.
func (s *spool) hasData() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.writeOff > 0
}

// close releases the append handle without deleting the spool. Used on shutdown
// so the durable files survive for the next process to re-adopt.
func (s *spool) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.writer == nil {
		return nil
	}

	err := s.writer.Close()
	s.writer = nil

	if err != nil {
		return fmt.Errorf("close spool: %w", err)
	}

	return nil
}

// remove closes the append handle and deletes both spool files. Called once a
// session has been fully delivered.
func (s *spool) remove() error {
	if err := s.close(); err != nil {
		return err
	}

	if err := os.Remove(s.dataPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove spool data: %w", err)
	}

	if err := os.Remove(s.cursorPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove spool cursor: %w", err)
	}

	return nil
}

// readCursor reads the persisted acknowledgment offset. A missing cursor means
// nothing has been acknowledged yet (offset 0).
func readCursor(path string) (int64, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // path is built from the operator-configured spool dir and a conn id
	if os.IsNotExist(err) {
		return 0, nil
	}

	if err != nil {
		return 0, fmt.Errorf("read spool cursor: %w", err)
	}

	off, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse spool cursor: %w", err)
	}

	return off, nil
}

// writeCursor persists offset atomically: it writes a temp file, fsyncs it, and
// renames it over the cursor so a crash mid-write can never leave a torn value.
func writeCursor(path string, offset int64) error {
	tmp := path + ".tmp"

	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // path is built from the operator-configured spool dir and a conn id
	if err != nil {
		return fmt.Errorf("open cursor temp: %w", err)
	}

	if _, err := f.WriteString(strconv.FormatInt(offset, 10)); err != nil {
		_ = f.Close()

		return fmt.Errorf("write cursor temp: %w", err)
	}

	if err := f.Sync(); err != nil {
		_ = f.Close()

		return fmt.Errorf("sync cursor temp: %w", err)
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("close cursor temp: %w", err)
	}

	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename cursor: %w", err)
	}

	return nil
}
