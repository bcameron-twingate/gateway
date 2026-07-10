// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package logsink

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// fileSyncer is a size-rotated file WriteSyncer. When appending a record would
// push the active file past maxSize, the active file is renamed to "<path>.1"
// (shifting any existing backups up by one and dropping those beyond maxBackups)
// and a fresh active file is opened. It is safe for concurrent Write/Sync/Close.
type fileSyncer struct {
	mu         sync.Mutex
	path       string
	maxSize    int64
	maxBackups int
	file       *os.File
	size       int64
}

func newFileSyncer(path string, maxSize int64, maxBackups int) (*fileSyncer, error) {
	s := &fileSyncer{
		path:       path,
		maxSize:    maxSize,
		maxBackups: maxBackups,
	}

	if err := s.open(); err != nil {
		return nil, err
	}

	return s, nil
}

func (s *fileSyncer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Rotate before writing when the record would overflow, but never rotate an
	// empty active file (a single record larger than maxSize still lands whole).
	if s.size > 0 && s.size+int64(len(p)) > s.maxSize {
		if err := s.rotate(); err != nil {
			return 0, err
		}
	}

	n, err := s.file.Write(p)
	s.size += int64(n)

	if err != nil {
		return n, fmt.Errorf("write log file: %w", err)
	}

	return n, nil
}

func (s *fileSyncer) Sync() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.file == nil {
		return nil
	}

	if err := s.file.Sync(); err != nil {
		return fmt.Errorf("sync log file: %w", err)
	}

	return nil
}

func (s *fileSyncer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.file == nil {
		return nil
	}

	err := s.file.Close()
	s.file = nil

	if err != nil {
		return fmt.Errorf("close log file: %w", err)
	}

	return nil
}

// open opens (or creates) the active file for appending and records its size.
func (s *fileSyncer) open() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return fmt.Errorf("create log dir: %w", err)
	}

	// #nosec G302 G304 -- operator-configured log path; 0640 is appropriate for log files
	file, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}

	info, err := file.Stat()
	if err != nil {
		_ = file.Close()

		return fmt.Errorf("stat log file: %w", err)
	}

	s.file = file
	s.size = info.Size()

	return nil
}

// rotate closes the active file, shifts backups, and reopens a fresh active file.
func (s *fileSyncer) rotate() error {
	if err := s.file.Close(); err != nil {
		return fmt.Errorf("close before rotate: %w", err)
	}

	// Drop the backup that would fall off the end, then shift the rest up.
	_ = os.Remove(s.backupPath(s.maxBackups))

	for i := s.maxBackups - 1; i >= 1; i-- {
		src := s.backupPath(i)
		if _, err := os.Stat(src); err == nil {
			_ = os.Rename(src, s.backupPath(i+1))
		}
	}

	if s.maxBackups >= 1 {
		_ = os.Rename(s.path, s.backupPath(1))
	} else {
		_ = os.Remove(s.path)
	}

	return s.open()
}

func (s *fileSyncer) backupPath(i int) string {
	return fmt.Sprintf("%s.%d", s.path, i)
}
