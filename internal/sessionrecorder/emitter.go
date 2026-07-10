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

// RecordSink receives envelope records for durable, at-least-once delivery. It
// is satisfied by *recordingsink.Sink. When a sink is configured (via WithSink)
// the recorder routes records to it instead of the zap log path, so recordings
// do not share fate with best-effort stdout logging.
type RecordSink interface {
	Enqueue(connID string, rec recording.Record) error
}

// WithSink routes envelope records to a durable sink instead of the zap log.
// It only takes effect together with WithEnvelope (the sink delivers envelope
// records); config validation guarantees the two are enabled together.
func WithSink(sink RecordSink) RecorderOption {
	return func(r *asciicastRecorder) {
		r.sink = sink
	}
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
// otherwise. When sink is non-nil the envelope emitter routes records to it
// rather than to the log.
func newEmitter(logger *zap.Logger, envelope *envelopeSettings, sink RecordSink, start time.Time) flushEmitter {
	if envelope != nil {
		return &envelopeEmitter{
			logger: logger,
			enc:    recording.NewEncoder(envelope.meta, envelope.maxChunkBytes),
			start:  start,
			sink:   sink,
			connID: envelope.meta.ConnID,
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
// When sink is set, records are enqueued to it for durable delivery instead of
// being written to the zap log.
type envelopeEmitter struct {
	logger *zap.Logger
	enc    *recording.Encoder
	start  time.Time
	sink   RecordSink
	connID string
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
	if e.sink != nil {
		// Reliable path: the record is durably spooled and delivered at-least-once.
		// A spool write failure is logged loudly but never crashes the session.
		if err := e.sink.Enqueue(e.connID, rec); err != nil {
			e.logger.Error("failed to enqueue recording record to sink",
				zap.String("conn_id", e.connID), zap.Error(err))
		}

		return
	}

	e.logger.Info(envelopeRecordingMessage, zap.Reflect("recording", rec))
}
