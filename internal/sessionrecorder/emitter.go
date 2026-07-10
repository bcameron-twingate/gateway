// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package sessionrecorder

import (
	"strings"
	"time"

	"go.uber.org/zap"

	"gateway/internal/recording"
)

// Legacy emission log messages (unchanged from upstream).
const (
	legacyRecordingMessage = "session recording"
	legacyFinishedMessage  = "session finished"
)

// envelopeRecordingMessage is the zap message under which every envelope record
// is emitted; the record's own "type" field distinguishes start/chunk/end.
const envelopeRecordingMessage = "session recording"

// flushEmitter renders a recorder flush. legacyEmitter reproduces upstream's
// single-log-line format; envelopeEmitter emits the versioned envelope.
type flushEmitter interface {
	emit(header string, lines []string, isFinal bool, flushSeq int)
}

// envelopeSettings carries the parameters supplied via WithEnvelope.
type envelopeSettings struct {
	meta          recording.SessionMeta
	maxChunkBytes int
}

// WithEnvelope switches the recorder to the versioned recording envelope
// (session_start / recording_chunk / session_end) described in
// internal/recording. Without this option the recorder uses the legacy
// emission path, preserving stock upstream behavior.
func WithEnvelope(meta recording.SessionMeta, maxChunkBytes int) RecorderOption {
	return func(r *asciicastRecorder) {
		r.envelope = &envelopeSettings{meta: meta, maxChunkBytes: maxChunkBytes}
	}
}

// newEmitter selects the emission path: envelope when configured, legacy
// otherwise.
func newEmitter(logger *zap.Logger, envelope *envelopeSettings, start time.Time) flushEmitter {
	if envelope != nil {
		return &envelopeEmitter{
			logger: logger,
			enc:    recording.NewEncoder(envelope.meta, envelope.maxChunkBytes),
			start:  start,
		}
	}

	return &legacyEmitter{logger: logger}
}

// legacyEmitter reproduces upstream's emission byte-for-byte: one log line per
// flush that re-prepends the header, keyed by asciicast + asciicast_sequence_num.
type legacyEmitter struct {
	logger *zap.Logger
}

func (e *legacyEmitter) emit(header string, lines []string, isFinal bool, flushSeq int) {
	message := legacyRecordingMessage
	if isFinal {
		message = legacyFinishedMessage
	}

	e.logger.Info(message,
		zap.String("asciicast", strings.Join(append([]string{header}, lines...), "\n")),
		zap.Int("asciicast_sequence_num", flushSeq),
	)
}

// envelopeEmitter drives a recording.Encoder: session_start once, bounded
// recording_chunk records (header on seq 1 only), and a structured session_end
// on the final flush. flushSeq is unused — the encoder owns chunk sequencing.
type envelopeEmitter struct {
	logger *zap.Logger
	enc    *recording.Encoder
	start  time.Time
}

func (e *envelopeEmitter) emit(header string, lines []string, isFinal bool, _ int) {
	if rec := e.enc.Start(e.start); rec != nil {
		e.log(rec)
	}

	for _, rec := range e.enc.Chunks(header, lines, isFinal) {
		e.log(rec)
	}

	if isFinal {
		e.log(e.enc.End(time.Since(e.start).Seconds(), nil))
	}
}

func (e *envelopeEmitter) log(rec recording.Record) {
	e.logger.Info(envelopeRecordingMessage, zap.Reflect("recording", rec))
}
