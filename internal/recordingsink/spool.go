// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package recordingsink

import (
	"bufio"
	"errors"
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

// maxSpoolIDLen bounds a spool identifier's length so a pathological id cannot
// blow past filesystem name limits.
const maxSpoolIDLen = 128

// errSpoolClosed is returned by append once the spool's append handle has been
// closed (after remove/close). It lets a late producer fail cleanly instead of
// dereferencing a nil file handle.
var errSpoolClosed = errors.New("recording sink: spool closed")

// validateSpoolID rejects any identifier that is unsafe to use as a spool
// filename. Only a bounded [A-Za-z0-9_-] alphabet is allowed: this excludes path
// separators and "." (so "." / ".." and traversal are impossible) and bytes that
// are illegal in an HTTP header value. Gateway-generated session ids (UUIDs, hex
// SSH session ids) satisfy it; a client-supplied value that does not is refused
// rather than written to an attacker-influenced path.
func validateSpoolID(id string) error {
	if id == "" || len(id) > maxSpoolIDLen {
		return fmt.Errorf("%w: %q", ErrInvalidConnID, id)
	}

	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '-', r == '_':
		default:
			return fmt.Errorf("%w: %q", ErrInvalidConnID, id)
		}
	}

	return nil
}

// fsyncDir fsyncs a directory so a just-created or just-renamed entry within it
// survives a crash. Without it, a file's data can be fsynced while its directory
// entry is not yet durable.
func fsyncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // dir is the operator-configured spool directory
	if err != nil {
		return fmt.Errorf("open spool dir for fsync: %w", err)
	}

	defer func() { _ = d.Close() }()

	if err := d.Sync(); err != nil {
		return fmt.Errorf("fsync spool dir: %w", err)
	}

	return nil
}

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
	if err := validateSpoolID(connID); err != nil {
		return nil, err
	}

	dataPath := filepath.Join(dir, connID+spoolExt)
	cursorPath := filepath.Join(dir, connID+cursorExt)

	_, statErr := os.Stat(dataPath)
	created := os.IsNotExist(statErr)

	writer, err := os.OpenFile(dataPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // connID is validated by validateSpoolID; dir is operator-configured
	if err != nil {
		return nil, fmt.Errorf("open spool data: %w", err)
	}

	// Make a freshly created spool file's directory entry durable, so a crash
	// right after the first append cannot lose the whole spool.
	if created {
		if err := fsyncDir(dir); err != nil {
			_ = writer.Close()

			return nil, err
		}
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

	// A cursor outside [0, size] (a truncated data file or a corrupt cursor) is
	// clamped so delivery cannot seek before the start or beyond the available
	// records.
	if ackOff < 0 {
		ackOff = 0
	}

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

	if s.writer == nil {
		return errSpoolClosed
	}

	buf := make([]byte, 0, len(line)+1)
	buf = append(buf, line...)
	buf = append(buf, '\n')

	n, err := s.writer.Write(buf)
	if err != nil {
		// A partial write leaves torn bytes past the last complete record. Roll
		// the file back to the last durable offset so it stays parseable.
		if n > 0 {
			_ = s.writer.Truncate(s.writeOff)
		}

		return fmt.Errorf("append spool record: %w", err)
	}

	if err := s.writer.Sync(); err != nil {
		// The bytes reached the page cache but are not durable; discard them so
		// writeOff and the file agree.
		_ = s.writer.Truncate(s.writeOff)

		return fmt.Errorf("sync spool record: %w", err)
	}

	s.writeOff += int64(n)

	return nil
}

// size reports the total bytes appended to the spool (its on-disk length). Used
// for spool-byte accounting.
func (s *spool) size() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.writeOff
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

	// Make the rename itself durable so a crash cannot resurrect the old cursor.
	return fsyncDir(filepath.Dir(path))
}
