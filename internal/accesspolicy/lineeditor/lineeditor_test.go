// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package lineeditor_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gateway/internal/accesspolicy/lineeditor"
)

// collect feeds input to a fresh editor and returns every submitted line.
func collect(input string) []lineeditor.Line {
	var lines []lineeditor.Line

	ed := lineeditor.New(func(l lineeditor.Line) {
		lines = append(lines, l)
	})
	_, _ = ed.Write([]byte(input))

	return lines
}

// texts returns just the reconstructed command text of each submitted line.
func texts(lines []lineeditor.Line) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l.Text
	}

	return out
}

func TestEditor_Reconstruction(t *testing.T) {
	const (
		bs  = "\x08"
		del = "\x7f"
		esc = "\x1b"
	)

	tests := []struct {
		name string
		in   string
		want []string
	}{
		{
			name: "plain command with newline",
			in:   "ls -la\r",
			want: []string{"ls -la"},
		},
		{
			name: "crlf terminator submits one line",
			in:   "whoami\r\n",
			want: []string{"whoami"},
		},
		{
			name: "lone linefeed terminator",
			in:   "id\n",
			want: []string{"id"},
		},
		{
			name: "multiple commands",
			in:   "pwd\rls\rexit\r",
			want: []string{"pwd", "ls", "exit"},
		},
		{
			name: "backspace deletes previous char",
			in:   "lss" + bs + " -l\r",
			want: []string{"ls -l"},
		},
		{
			name: "del key acts as backspace",
			in:   "cat x" + del + "y\r",
			want: []string{"cat y"},
		},
		{
			name: "ctrl-u kills to start of line",
			in:   "rm -rf /\x15echo safe\r",
			want: []string{"echo safe"},
		},
		{
			name: "ctrl-w kills previous word",
			in:   "git commit bad\x17push\r",
			want: []string{"git commit push"},
		},
		{
			name: "ctrl-k kills to end of line",
			in:   "echo hello world" + esc + "[D" + esc + "[D" + esc + "[D" + esc + "[D" + esc + "[D" + "\x0b" + "\r",
			want: []string{"echo hello "},
		},
		{
			name: "ctrl-c abandons the line",
			in:   "secret command\x03next\r",
			want: []string{"next"},
		},
		{
			name: "left arrow then insert mid-line",
			in:   "ls -l" + esc + "[D" + esc + "[D" + "X\r",
			want: []string{"ls X-l"},
		},
		{
			name: "home and end via ctrl-a ctrl-e",
			in:   "world\x01hello \x05!\r",
			want: []string{"hello world!"},
		},
		{
			name: "delete key removes char at cursor",
			in:   "abc" + esc + "[D" + esc + "[D" + esc + "[3~" + "\r",
			want: []string{"ac"},
		},
		{
			// ESC[<n>D must move the cursor by n, not by 1 — otherwise a crafted
			// sequence desyncs the reconstruction from the real line.
			name: "csi parameterized left honors the repeat count",
			in:   "ls -l" + esc + "[3D" + "X\r",
			want: []string{"lsX -l"},
		},
		{
			name: "csi parameterized right honors the repeat count",
			in:   "abcd" + esc + "[H" + esc + "[2C" + "X\r",
			want: []string{"abXcd"},
		},
		{
			name: "csi bare home moves to start of line",
			in:   "world" + esc + "[H" + "hello \r",
			want: []string{"hello world"},
		},
		{
			name: "empty enter yields empty line",
			in:   "\r",
			want: []string{""},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, texts(collect(tt.in)))
		})
	}
}

func TestEditor_ImperfectFlag(t *testing.T) {
	const esc = "\x1b"

	tests := []struct {
		name          string
		in            string
		wantImperfect bool
	}{
		{name: "clean line is perfect", in: "ls -la\r", wantImperfect: false},
		{name: "tab completion marks imperfect", in: "ca\tfile\r", wantImperfect: true},
		{name: "up-arrow history marks imperfect", in: esc + "[A" + "\r", wantImperfect: true},
		{name: "down-arrow history marks imperfect", in: esc + "[B" + "\r", wantImperfect: true},
		{name: "bracketed paste marks imperfect", in: esc + "[200~" + "rm -rf /" + esc + "[201~" + "\r", wantImperfect: true},
		{name: "unknown escape marks imperfect", in: "x" + esc + "Z" + "\r", wantImperfect: true},
		{name: "parameterized cursor position marks imperfect", in: "x" + esc + "[10;20H" + "\r", wantImperfect: true},
		{name: "parameterized left move stays perfect", in: "abc" + esc + "[2D" + "\r", wantImperfect: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lines := collect(tt.in)
			require.Len(t, lines, 1)
			assert.Equal(t, tt.wantImperfect, lines[0].Imperfect)
		})
	}
}

func TestEditor_ImperfectResetsBetweenLines(t *testing.T) {
	// A tab on the first line must not taint the following clean line.
	lines := collect("ca\tx\rls -la\r")
	require.Len(t, lines, 2)
	assert.True(t, lines[0].Imperfect)
	assert.False(t, lines[1].Imperfect)
}

func TestEditor_BracketedPasteContentIsLiteral(t *testing.T) {
	const esc = "\x1b"
	// A CR inside a bracketed paste is content, not a submit.
	lines := collect(esc + "[200~" + "line1\rline2" + esc + "[201~" + "\r")
	require.Len(t, lines, 1)
	assert.Equal(t, "line1\rline2", lines[0].Text)
}

func TestEditor_Offset(t *testing.T) {
	// Offset counts input bytes consumed through each terminator.
	lines := collect("ab\rcde\r")
	require.Len(t, lines, 2)
	assert.Equal(t, int64(3), lines[0].Offset) // "ab\r"
	assert.Equal(t, int64(7), lines[1].Offset) // + "cde\r"
}

func TestEditor_WriteContract(t *testing.T) {
	// Write must always report the full length consumed with no error, so it can
	// never disrupt the proxied stream when used as a copy tap.
	ed := lineeditor.New(nil)
	n, err := ed.Write([]byte("some input\r"))
	require.NoError(t, err)
	assert.Equal(t, len("some input\r"), n)
}

func TestEditor_SplitWritesAcrossBoundaries(t *testing.T) {
	// Editing sequences split across Write calls must reconstruct identically.
	var lines []lineeditor.Line

	ed := lineeditor.New(func(l lineeditor.Line) { lines = append(lines, l) })
	for _, chunk := range []string{"ec", "ho ", "hi", "\x1b", "[D", "X", "\r"} {
		_, _ = ed.Write([]byte(chunk))
	}

	require.Len(t, lines, 1)
	assert.Equal(t, "echo hXi", lines[0].Text)
}
