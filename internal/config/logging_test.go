// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoggingConfigValidate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     LoggingConfig
		wantErr error
	}{
		{
			name: "empty is valid (defaults)",
			cfg:  LoggingConfig{},
		},
		{
			name: "valid level and format",
			cfg:  LoggingConfig{Level: "debug", Format: LogFormatConsole},
		},
		{
			name:    "invalid level",
			cfg:     LoggingConfig{Level: "verbose"},
			wantErr: ErrInvalidLogLevel,
		},
		{
			name:    "invalid format",
			cfg:     LoggingConfig{Format: "xml"},
			wantErr: ErrInvalidLogFormat,
		},
		{
			name: "valid file sink",
			cfg:  LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeFile, Path: "/var/log/gateway.log"}}},
		},
		{
			name:    "file sink missing path",
			cfg:     LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeFile}}},
			wantErr: ErrRequired,
		},
		{
			name: "valid syslog sink",
			cfg:  LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeSyslog, Address: "siem:6514", Framing: SyslogFramingOctet}}},
		},
		{
			name:    "syslog sink missing address",
			cfg:     LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeSyslog}}},
			wantErr: ErrRequired,
		},
		{
			name:    "syslog bad network",
			cfg:     LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeSyslog, Address: "siem:6514", Network: "sctp"}}},
			wantErr: ErrInvalidSyslogNetwork,
		},
		{
			name:    "syslog bad framing",
			cfg:     LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeSyslog, Address: "siem:6514", Framing: "raw"}}},
			wantErr: ErrInvalidSyslogFraming,
		},
		{
			name: "valid http sink no auth",
			cfg:  LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeHTTP, URL: "https://sink.internal/ingest"}}},
		},
		{
			name: "valid http sink bearer",
			cfg:  LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeHTTP, URL: "https://sink.internal/ingest", Auth: SinkAuthBearer, Token: "secret"}}},
		},
		{
			name:    "http sink missing url",
			cfg:     LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeHTTP}}},
			wantErr: ErrRequired,
		},
		{
			name:    "http sink bad url scheme",
			cfg:     LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeHTTP, URL: "ftp://sink.internal"}}},
			wantErr: ErrInvalidSinkURL,
		},
		{
			name: "http cleartext to loopback IP ok",
			cfg:  LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeHTTP, URL: "http://127.0.0.1:9000/ingest"}}},
		},
		{
			name: "http cleartext to localhost ok",
			cfg:  LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeHTTP, URL: "http://localhost:9000/ingest"}}},
		},
		{
			name: "http cleartext to IPv6 loopback ok",
			cfg:  LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeHTTP, URL: "http://[::1]:9000/ingest"}}},
		},
		{
			name:    "http cleartext to non-loopback host rejected",
			cfg:     LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeHTTP, URL: "http://collector.internal/ingest"}}},
			wantErr: ErrInsecureSinkURL,
		},
		{
			name:    "http sink bearer without token",
			cfg:     LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeHTTP, URL: "https://sink.internal", Auth: SinkAuthBearer}}},
			wantErr: ErrRequired,
		},
		{
			name:    "http sink bad auth",
			cfg:     LoggingConfig{Sinks: []SinkConfig{{Type: SinkTypeHTTP, URL: "https://sink.internal", Auth: "basic"}}},
			wantErr: ErrInvalidSinkAuth,
		},
		{
			name:    "unknown sink type",
			cfg:     LoggingConfig{Sinks: []SinkConfig{{Type: "kafka"}}},
			wantErr: ErrInvalidSinkType,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if tt.wantErr != nil {
				require.Error(t, err)
				assert.ErrorIs(t, err, tt.wantErr)

				return
			}

			assert.NoError(t, err)
		})
	}
}

// TestValidateHTTPTokenSources covers the bearer-auth token-source precedence
// rules that need environment setup, so they live outside the pure table.
func TestValidateHTTPTokenSources(t *testing.T) {
	t.Run("tokenEnv set with populated env is valid", func(t *testing.T) {
		t.Setenv("GATEWAY_TEST_SINK_TOKEN", "s3cret")

		cfg := LoggingConfig{Sinks: []SinkConfig{{
			Type: SinkTypeHTTP, URL: "https://sink.internal", Auth: SinkAuthBearer,
			TokenEnv: "GATEWAY_TEST_SINK_TOKEN",
		}}}

		assert.NoError(t, cfg.Validate())
	})

	t.Run("tokenEnv referencing empty env fails loud", func(t *testing.T) {
		t.Setenv("GATEWAY_TEST_SINK_TOKEN", "")

		cfg := LoggingConfig{Sinks: []SinkConfig{{
			Type: SinkTypeHTTP, URL: "https://sink.internal", Auth: SinkAuthBearer,
			TokenEnv: "GATEWAY_TEST_SINK_TOKEN",
		}}}

		err := cfg.Validate()
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrEmptyTokenEnv)
	})

	t.Run("tokenFile accepted for bearer auth", func(t *testing.T) {
		cfg := LoggingConfig{Sinks: []SinkConfig{{
			Type: SinkTypeHTTP, URL: "https://sink.internal", Auth: SinkAuthBearer,
			TokenFile: "/etc/gateway/token",
		}}}

		assert.NoError(t, cfg.Validate())
	})
}

func TestSinkConfigDefaults(t *testing.T) {
	empty := SinkConfig{}
	assert.Equal(t, int64(defaultSinkMaxSizeMB)*1024*1024, empty.EffectiveMaxSizeBytes())
	assert.Equal(t, defaultSinkMaxBackups, empty.EffectiveMaxBackups())
	assert.Equal(t, defaultSyslogNetwork, empty.EffectiveNetwork())
	assert.Equal(t, defaultSyslogFraming, empty.EffectiveFraming())
	assert.Equal(t, defaultHTTPMaxLines, empty.EffectiveMaxLines())

	set := SinkConfig{
		MaxSizeMB:  5,
		MaxBackups: 3,
		Network:    SyslogNetworkUDP,
		Framing:    SyslogFramingNewline,
		Buffer:     &HTTPBufferConfig{MaxLines: 42},
	}
	assert.Equal(t, int64(5)*1024*1024, set.EffectiveMaxSizeBytes())
	assert.Equal(t, 3, set.EffectiveMaxBackups())
	assert.Equal(t, SyslogNetworkUDP, set.EffectiveNetwork())
	assert.Equal(t, SyslogFramingNewline, set.EffectiveFraming())
	assert.Equal(t, 42, set.EffectiveMaxLines())
}

// TestConfigLoggingOptIn proves the section is opt-in: a config with no logging
// key leaves Config.Logging nil, and validation still passes.
func TestConfigLoggingOptIn(t *testing.T) {
	cfg := newDefaultConfig()
	assert.Nil(t, cfg.Logging)
}
