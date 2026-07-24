// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

// Package lineeditor reconstructs the command lines a client types into an
// interactive SSH shell from the raw downstream→upstream input byte stream. It
// emulates the common readline editing operations a shell performs in raw mode
// (insertion, backspace, kill-line/word, cursor movement, bracketed paste) so
// that typed commands can surface as audit events (the T2 tier) and, optionally,
// be matched against deny patterns (the T3 tier).
//
// Reconstruction is best-effort and detection-only. It is deliberately honest
// about its limits: full-screen TUIs and editor-owned terminals (vim, less,
// tmux), shell history recall (up/down arrow), and tab completion all move the
// visible line in ways the gateway cannot observe from the input stream alone.
// Lines affected by such inputs are still emitted, but flagged Imperfect so a
// consumer knows the text may diverge from what the shell actually executed.
package lineeditor

import (
	"strconv"
	"strings"
)

// Control and editing byte values recognized by the editor. Values follow the
// conventional terminal encodings; DEL (0x7f) and BS (0x08) are both treated as
// backspace since terminals disagree on which the Backspace key sends.
const (
	ctrlA   = 0x01 // move cursor to start of line
	ctrlC   = 0x03 // interrupt: abandon the current line
	ctrlD   = 0x04 // forward-delete (or EOF when the line is empty)
	ctrlE   = 0x05 // move cursor to end of line
	byteBS  = 0x08 // backspace
	byteTab = 0x09 // tab: triggers completion (unobservable expansion)
	byteLF  = 0x0a // line feed
	ctrlK   = 0x0b // kill from cursor to end of line
	byteCR  = 0x0d // carriage return: submit the line
	ctrlU   = 0x15 // kill from start of line to cursor
	ctrlW   = 0x17 // kill the word before the cursor
	byteESC = 0x1b // escape: begins an escape/CSI sequence
	byteDEL = 0x7f // delete (backspace on most terminals)

	firstPrintable = 0x20 // first non-control byte
)

// Line is a reconstructed command line submitted by the client (Enter pressed).
type Line struct {
	// Text is the best-effort reconstruction of the command the client typed.
	Text string
	// Offset is the number of input-stream bytes consumed through the line's
	// terminator. It anchors the line to a position in the input stream for the
	// replay-offset field of the authz event stream (TECHNICAL_PLAN §4.5).
	Offset int64
	// Imperfect is true when the line passed through an input the editor cannot
	// faithfully model (tab completion, history recall, an unrecognized escape
	// sequence, or bracketed paste), so the reconstruction may diverge from what
	// the shell actually executed.
	Imperfect bool
}

// parseState tracks where the byte stream is within an escape sequence.
type parseState int

const (
	stateGround parseState = iota // normal input
	stateEsc                      // saw ESC, awaiting the next byte
	stateCSI                      // inside an ESC[ … sequence
	stateSS3                      // inside an ESC O … sequence (application cursor keys)
)

// Editor reconstructs typed command lines from a raw SSH input stream. It
// implements io.Writer so it can be attached as a copy tap on the
// downstream→upstream channel; Write never returns an error, so it can never
// disrupt the proxied session.
//
// An Editor is not safe for concurrent use; feed it from a single goroutine
// (the per-session input copier).
type Editor struct {
	onLine func(Line)

	buf       []byte
	cursor    int
	offset    int64
	imperfect bool

	state     parseState
	csiParams []byte
	pasting   bool
	// pendingLF, when set after a CR, swallows an immediately following LF so a
	// CRLF terminator submits a single line rather than an extra empty one.
	pendingLF bool
}

// New constructs an Editor that invokes onLine for every submitted command line.
// onLine may be nil, in which case lines are reconstructed but discarded.
func New(onLine func(Line)) *Editor {
	return &Editor{
		onLine: onLine,
		buf:    make([]byte, 0, 128),
	}
}

// Write feeds raw input bytes to the editor. It always reports the full write
// consumed with no error so that, used as a copy tap, it never interferes with
// the proxied stream.
func (e *Editor) Write(p []byte) (int, error) {
	for _, b := range p {
		e.offset++
		e.feed(b)
	}

	return len(p), nil
}

func (e *Editor) feed(b byte) {
	switch e.state {
	case stateEsc:
		e.afterEsc(b)
	case stateCSI:
		e.inCSI(b)
	case stateSS3:
		e.applyCursorKey(b)
		e.state = stateGround
	case stateGround:
		e.ground(b)
	default:
		// An invalid state should be unreachable; recover to ground so a corrupt
		// state can never wedge the reconstructor.
		e.state = stateGround
		e.ground(b)
	}
}

func (e *Editor) ground(b byte) {
	// While pasting, treat everything as literal content (terminals filter the
	// content, but we cannot), except an ESC that may begin the paste-end marker.
	if e.pasting {
		if b == byteESC {
			e.state = stateEsc

			return
		}

		e.insert(b)

		return
	}

	// Swallow the LF half of a CRLF terminator.
	if e.pendingLF {
		e.pendingLF = false

		if b == byteLF {
			return
		}
	}

	switch b {
	case byteCR:
		e.submit()
		e.pendingLF = true
	case byteLF:
		e.submit()
	case byteBS, byteDEL:
		e.backspace()
	case ctrlU:
		e.killToStart()
	case ctrlW:
		e.killWord()
	case ctrlK:
		e.killToEnd()
	case ctrlA:
		e.cursor = 0
	case ctrlE:
		e.cursor = len(e.buf)
	case ctrlC:
		e.cancel()
	case ctrlD:
		e.deleteForward()
	case byteTab:
		// Completion expands the line in ways we cannot see.
		e.imperfect = true
	case byteESC:
		e.state = stateEsc
	default:
		if b >= firstPrintable && b != byteDEL {
			e.insert(b)
		}
		// Other control bytes are consumed without effect.
	}
}

func (e *Editor) afterEsc(b byte) {
	switch b {
	case '[':
		e.state = stateCSI
		e.csiParams = e.csiParams[:0]
	case 'O':
		e.state = stateSS3
	default:
		// Alt-<key> and other unrecognized escapes: mark imperfect and resume.
		e.imperfect = true
		e.state = stateGround
	}
}

func (e *Editor) inCSI(b byte) {
	// Parameter (0x30–0x3f) and intermediate (0x20–0x2f) bytes accumulate; a
	// final byte (0x40–0x7e) terminates the sequence.
	if b >= 0x20 && b <= 0x3f {
		e.csiParams = append(e.csiParams, b)

		return
	}

	e.dispatchCSI(b, string(e.csiParams))
	e.state = stateGround
}

func (e *Editor) dispatchCSI(final byte, params string) {
	switch final {
	case 'C': // cursor right, honoring the repeat count (ESC[<n>C)
		e.moveCursor(csiCount(params))
	case 'D': // cursor left, honoring the repeat count (ESC[<n>D)
		e.moveCursor(-csiCount(params))
	case 'H', 'F':
		// A bare Home/End we can model. A parameterized form (ESC[<row>;<col>H)
		// addresses the screen rather than the line and cannot be modeled from the
		// input stream, so flag the reconstruction as imperfect instead of guessing.
		if params == "" {
			e.applyCursorKey(final)
		} else {
			e.imperfect = true
		}
	case '~':
		e.dispatchTilde(params)
	default:
		// Up/down arrows (A/B, history recall) and any unmodeled final byte may
		// change the visible line in ways we cannot observe from the input stream.
		e.imperfect = true
	}
}

// csiCount returns the repeat count encoded in a CSI parameter string, defaulting
// to 1 (the VT100 convention) when the parameter is absent or malformed. Only the
// first parameter is consulted; cursor-move sequences carry at most one.
func csiCount(params string) int {
	if params == "" {
		return 1
	}

	first, _, _ := strings.Cut(params, ";")

	n, err := strconv.Atoi(first)
	if err != nil || n < 1 {
		return 1
	}

	return n
}

// moveCursor shifts the cursor by delta (negative is left), clamped to the buffer.
func (e *Editor) moveCursor(delta int) {
	e.cursor += delta

	if e.cursor < 0 {
		e.cursor = 0
	}

	if e.cursor > len(e.buf) {
		e.cursor = len(e.buf)
	}
}

// dispatchTilde handles the ESC[<n>~ family: Home/End/Delete keys and the
// bracketed-paste markers.
func (e *Editor) dispatchTilde(params string) {
	switch params {
	case "1", "7":
		e.cursor = 0
	case "4", "8":
		e.cursor = len(e.buf)
	case "3":
		e.deleteForward()
	case "200":
		e.pasting = true
		e.imperfect = true
	case "201":
		e.pasting = false
	default:
		e.imperfect = true
	}
}

// applyCursorKey applies an arrow/home/end key given its final byte. Up/down
// (history recall) replaces the line with content the gateway cannot observe, so
// it is flagged imperfect rather than modeled.
func (e *Editor) applyCursorKey(final byte) {
	switch final {
	case 'C': // right
		if e.cursor < len(e.buf) {
			e.cursor++
		}
	case 'D': // left
		if e.cursor > 0 {
			e.cursor--
		}
	case 'H': // home
		e.cursor = 0
	case 'F': // end
		e.cursor = len(e.buf)
	default:
		// Up/down arrows (history recall) and any unmodeled key land here: the
		// visible line may now differ from what we reconstructed.
		e.imperfect = true
	}
}

func (e *Editor) insert(b byte) {
	e.buf = append(e.buf, 0)
	copy(e.buf[e.cursor+1:], e.buf[e.cursor:])
	e.buf[e.cursor] = b
	e.cursor++
}

func (e *Editor) backspace() {
	if e.cursor == 0 {
		return
	}

	e.buf = append(e.buf[:e.cursor-1], e.buf[e.cursor:]...)
	e.cursor--
}

func (e *Editor) deleteForward() {
	if e.cursor >= len(e.buf) {
		return
	}

	e.buf = append(e.buf[:e.cursor], e.buf[e.cursor+1:]...)
}

func (e *Editor) killToStart() {
	e.buf = append(e.buf[:0], e.buf[e.cursor:]...)
	e.cursor = 0
}

func (e *Editor) killToEnd() {
	e.buf = e.buf[:e.cursor]
}

func (e *Editor) killWord() {
	i := e.cursor
	for i > 0 && e.buf[i-1] == ' ' {
		i--
	}

	for i > 0 && e.buf[i-1] != ' ' {
		i--
	}

	e.buf = append(e.buf[:i], e.buf[e.cursor:]...)
	e.cursor = i
}

func (e *Editor) cancel() {
	e.buf = e.buf[:0]
	e.cursor = 0
	e.imperfect = false
}

func (e *Editor) submit() {
	if e.onLine != nil {
		e.onLine(Line{
			Text:      string(e.buf),
			Offset:    e.offset,
			Imperfect: e.imperfect,
		})
	}

	e.buf = e.buf[:0]
	e.cursor = 0
	e.imperfect = false
}
