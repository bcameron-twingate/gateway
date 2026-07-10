// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
)

var (
	ErrInvalidLogLevel      = errors.New("invalid logging level")
	ErrInvalidLogFormat     = errors.New("invalid logging format")
	ErrInvalidSinkType      = errors.New("invalid log sink type")
	ErrInvalidSyslogNetwork = errors.New("invalid syslog network")
	ErrInvalidSyslogFraming = errors.New("invalid syslog framing")
	ErrInvalidSinkAuth      = errors.New("invalid sink auth")
	ErrInvalidSinkURL       = errors.New("invalid sink url")
	ErrInsecureSinkURL      = errors.New("insecure log sink url")
	ErrEmptyTokenEnv        = errors.New("log sink token env var is empty")
)

// Log format identifiers.
const (
	LogFormatJSON    = "json"
	LogFormatConsole = "console"
)

// Sink type identifiers.
const (
	SinkTypeFile   = "file"
	SinkTypeSyslog = "syslog"
	SinkTypeHTTP   = "http"
)

// Syslog network and framing identifiers.
const (
	SyslogNetworkTCP = "tcp"
	SyslogNetworkUDP = "udp"

	SyslogFramingOctet   = "octet"   // RFC 6587 octet-counting
	SyslogFramingNewline = "newline" // RFC 6587 non-transparent (LF-delimited)
)

// SinkAuthBearer selects HTTP bearer-token authentication.
const SinkAuthBearer = "bearer"

const (
	defaultSinkMaxSizeMB  = 100
	defaultSinkMaxBackups = 5
	defaultSyslogNetwork  = SyslogNetworkTCP
	defaultSyslogFraming  = SyslogFramingOctet
	defaultHTTPMaxLines   = 10_000
)

// LoggingConfig is the optional top-level logging section. A nil *LoggingConfig
// (section absent) reproduces stock behavior: JSON logs to stderr only, at info
// level (or debug when the --debug flag is set). When present, log records are
// additionally teed to each configured sink; stderr is always preserved.
type LoggingConfig struct {
	Level  string       `yaml:"level,omitempty"`  // debug|info|warn|error; default info
	Format string       `yaml:"format,omitempty"` // json|console; default json
	Sinks  []SinkConfig `yaml:"sinks,omitempty"`  // absent = stderr only (stock)
}

// SinkConfig describes a single log sink. The Type field selects which of the
// type-specific field groups apply; irrelevant fields are ignored.
type SinkConfig struct {
	Type string `yaml:"type"` // file|syslog|http

	// file: rotated by size.
	Path       string `yaml:"path,omitempty"`
	MaxSizeMB  int    `yaml:"maxSizeMB,omitempty"`  // rotate when the active file would exceed this; default 100
	MaxBackups int    `yaml:"maxBackups,omitempty"` // rotated files to retain; default 5

	// syslog: RFC 5424 record over TCP/UDP.
	Address string `yaml:"address,omitempty"` // host:port
	Network string `yaml:"network,omitempty"` // tcp|udp; default tcp
	Framing string `yaml:"framing,omitempty"` // octet|newline; default octet

	// http: buffered, retrying POST.
	URL       string            `yaml:"url,omitempty"`
	Auth      string            `yaml:"auth,omitempty"`      // bearer or empty
	Token     string            `yaml:"token,omitempty"`     // inline bearer token; DEV/TEST ONLY, prefer tokenEnv/tokenFile
	TokenFile string            `yaml:"tokenFile,omitempty"` // path to a file holding the bearer token
	TokenEnv  string            `yaml:"tokenEnv,omitempty"`  // name of an env var holding the bearer token (preferred)
	Buffer    *HTTPBufferConfig `yaml:"buffer,omitempty"`
}

// HTTPBufferConfig tunes the in-memory buffer fronting the HTTP sink. The buffer
// is best-effort: on sustained overflow the oldest lines are dropped (a counter
// is surfaced to stderr). Durable delivery is the recording sink's job, not the
// log sink's.
type HTTPBufferConfig struct {
	MaxLines int    `yaml:"maxLines,omitempty"` // buffered lines before drop-oldest; default 10000
	Retry    string `yaml:"retry,omitempty"`    // "exponential" (default and only strategy)
}

// Validate checks the logging section.
func (l *LoggingConfig) Validate() error {
	switch l.Level {
	case "", "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("%w: %q", ErrInvalidLogLevel, l.Level)
	}

	switch l.Format {
	case "", LogFormatJSON, LogFormatConsole:
	default:
		return fmt.Errorf("%w: %q", ErrInvalidLogFormat, l.Format)
	}

	for i := range l.Sinks {
		if err := l.Sinks[i].Validate(); err != nil {
			return fmt.Errorf("sinks[%d] (type: %q): %w", i, l.Sinks[i].Type, err)
		}
	}

	return nil
}

// Validate checks a single sink's required fields for its type.
func (s *SinkConfig) Validate() error {
	switch s.Type {
	case SinkTypeFile:
		return s.validateFile()
	case SinkTypeSyslog:
		return s.validateSyslog()
	case SinkTypeHTTP:
		return s.validateHTTP()
	default:
		return fmt.Errorf("%w: %q", ErrInvalidSinkType, s.Type)
	}
}

// EffectiveMaxSizeBytes returns the file rotation threshold in bytes.
func (s *SinkConfig) EffectiveMaxSizeBytes() int64 {
	mb := s.MaxSizeMB
	if mb <= 0 {
		mb = defaultSinkMaxSizeMB
	}

	return int64(mb) * 1024 * 1024
}

// EffectiveMaxBackups returns the number of rotated files to retain.
func (s *SinkConfig) EffectiveMaxBackups() int {
	if s.MaxBackups <= 0 {
		return defaultSinkMaxBackups
	}

	return s.MaxBackups
}

// EffectiveNetwork returns the syslog transport, defaulting to tcp.
func (s *SinkConfig) EffectiveNetwork() string {
	if s.Network == "" {
		return defaultSyslogNetwork
	}

	return s.Network
}

// EffectiveFraming returns the syslog framing, defaulting to octet-counting.
func (s *SinkConfig) EffectiveFraming() string {
	if s.Framing == "" {
		return defaultSyslogFraming
	}

	return s.Framing
}

// EffectiveMaxLines returns the HTTP buffer depth, defaulting when unset.
func (s *SinkConfig) EffectiveMaxLines() int {
	if s.Buffer == nil || s.Buffer.MaxLines <= 0 {
		return defaultHTTPMaxLines
	}

	return s.Buffer.MaxLines
}

func (s *SinkConfig) validateFile() error {
	if s.Path == "" {
		return fmt.Errorf("%w: path", ErrRequired)
	}

	return nil
}

func (s *SinkConfig) validateSyslog() error {
	if s.Address == "" {
		return fmt.Errorf("%w: address", ErrRequired)
	}

	switch s.Network {
	case "", SyslogNetworkTCP, SyslogNetworkUDP:
	default:
		return fmt.Errorf("%w: %q", ErrInvalidSyslogNetwork, s.Network)
	}

	switch s.Framing {
	case "", SyslogFramingOctet, SyslogFramingNewline:
	default:
		return fmt.Errorf("%w: %q", ErrInvalidSyslogFraming, s.Framing)
	}

	return nil
}

func (s *SinkConfig) validateHTTP() error {
	if s.URL == "" {
		return fmt.Errorf("%w: url", ErrRequired)
	}

	u, err := url.Parse(s.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("%w: %q", ErrInvalidSinkURL, s.URL)
	}

	// Cleartext http is only permitted to a loopback host; anything else would
	// ship logs (potentially secrets-adjacent) over the wire unencrypted.
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("%w: cleartext http requires a loopback host: %q", ErrInsecureSinkURL, s.URL)
	}

	switch s.Auth {
	case "":
	case SinkAuthBearer:
		if s.Token == "" && s.TokenFile == "" && s.TokenEnv == "" {
			return fmt.Errorf("%w: token, tokenFile, or tokenEnv required for bearer auth", ErrRequired)
		}

		// A referenced env var must be populated at startup (fail loud).
		if s.TokenEnv != "" && os.Getenv(s.TokenEnv) == "" {
			return fmt.Errorf("%w: %q", ErrEmptyTokenEnv, s.TokenEnv)
		}
	default:
		return fmt.Errorf("%w: %q", ErrInvalidSinkAuth, s.Auth)
	}

	return nil
}

// isLoopbackHost reports whether host is the literal "localhost" or a loopback
// IP literal. Mirrors the recording sink's loopback check.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}

	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}
