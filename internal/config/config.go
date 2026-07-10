// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package config

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"go.uber.org/zap"
	"go.yaml.in/yaml/v4"
	"golang.org/x/crypto/ssh"
)

var (
	ErrRequired          = errors.New("required field is missing")
	ErrInvalidPort       = errors.New("invalid port number")
	ErrDuplicateUpstream = errors.New("duplicate upstream name")
	ErrInvalidSSHKeyType = errors.New("invalid SSH key type")
	ErrNegativeTTL       = errors.New("TTL must be non-negative")
	ErrInvalidChunkSize  = errors.New("invalid recording chunk size")
	ErrInvalidSink       = errors.New("invalid recording sink config")
)

const (
	// minRecordingChunkBytes is a floor that still comfortably holds a single
	// asciicast event; smaller caps would fragment every line into its own chunk.
	minRecordingChunkBytes = 512
	// maxRecordingChunkBytes keeps the emitted log line safely under journald's
	// 48 KB LineMax once the envelope wrapper is added around the payload.
	maxRecordingChunkBytes = 32 * 1024
)

const (
	defaultTwingateHost               = "twingate.com"
	defaultPort                       = 8443
	defaultMetricsPort                = 9090
	defaultAuditLogFlushInterval      = time.Minute * 10
	defaultAuditLogFlushSizeThreshold = 1_000_000 // 1MB in bytes
)

type Config struct {
	Twingate    TwingateConfig    `yaml:"twingate"`
	Port        int               `yaml:"port"`
	MetricsPort int               `yaml:"metricsPort"`
	AuditLog    AuditLogConfig    `yaml:"auditLog"`
	TLS         TLSConfig         `yaml:"tls"`
	Kubernetes  *KubernetesConfig `yaml:"kubernetes,omitempty"`
	SSH         *SSHConfig        `yaml:"ssh,omitempty"`
	WebApp      *WebAppConfig     `yaml:"webApp,omitempty"`
	Recording   *RecordingConfig  `yaml:"recording,omitempty"`
}

// RecordingConfig is the opt-in session-recording envelope configuration. A nil
// section reproduces stock upstream behavior byte-for-byte: recordings are
// emitted via the legacy single-log-line path. When Envelope is true the
// recorder emits the versioned envelope (session_start / recording_chunk /
// session_end) with bounded chunks instead.
type RecordingConfig struct {
	// Envelope enables the versioned recording envelope. Default false (legacy).
	Envelope bool `yaml:"envelope"`
	// MaxChunkBytes bounds a recording chunk's event payload. Zero selects the
	// default (16 KB), which sits well under journald's 48 KB LineMax so every
	// chunk survives as a single valid log line.
	MaxChunkBytes int `yaml:"maxChunkBytes,omitempty"`
	// Sink, when set, routes envelope records to a durable at-least-once egress
	// instead of the best-effort stdout log path. Nil (the default) keeps
	// recordings on the log path. The sink requires Envelope to be true.
	Sink *RecordingSinkConfig `yaml:"sink,omitempty"`
}

// RecordingSinkConfig configures the reliable recording egress. Recordings
// spooled through the sink do not share fate with stdout logging.
type RecordingSinkConfig struct {
	// SpoolDir is the directory that holds the durable per-session spool files.
	// Required.
	SpoolDir string `yaml:"spoolDir"`
	// Type selects the destination. Only "http" is supported; empty defaults to
	// "http".
	Type string `yaml:"type,omitempty"`
	// HTTP configures the HTTP destination (required for type "http").
	HTTP *RecordingHTTPSinkConfig `yaml:"http,omitempty"`
	// Buffer bounds how much is delivered per destination call.
	Buffer RecordingSinkBufferConfig `yaml:"buffer,omitempty"`
	// Retry tunes the exponential backoff between failed delivery attempts.
	Retry RecordingSinkRetryConfig `yaml:"retry,omitempty"`
	// HeartbeatInterval, when > 0, emits a periodic sink liveness log.
	HeartbeatInterval time.Duration `yaml:"heartbeatInterval,omitempty"`
	// MaxSpoolBytes caps the total bytes held across all per-session spools. Zero
	// (the default) means unbounded. When the ceiling is reached the sink refuses
	// further records (loudly, with a metric) rather than risking disk exhaustion
	// during a prolonged destination outage; affected recordings become incomplete
	// but the gateway stays healthy.
	MaxSpoolBytes int64 `yaml:"maxSpoolBytes,omitempty"`
}

// RecordingHTTPSinkConfig configures the HTTP recording destination.
type RecordingHTTPSinkConfig struct {
	// URL is the ingest endpoint. Required.
	URL string `yaml:"url"`
	// Auth selects the authentication mode: "" (none) or "bearer".
	Auth string `yaml:"auth,omitempty"`
	// BearerTokenEnv names the environment variable holding the bearer token.
	// The token is never read from or written to config files, and never logged.
	// Required (and must be set in the environment) when Auth is "bearer".
	BearerTokenEnv string `yaml:"bearerTokenEnv,omitempty"`
	// Timeout bounds a single delivery attempt. Zero selects the default.
	Timeout time.Duration `yaml:"timeout,omitempty"`
}

// RecordingSinkBufferConfig bounds a delivery batch.
type RecordingSinkBufferConfig struct {
	// MaxLines caps records per destination call. Zero selects the default.
	MaxLines int `yaml:"maxLines,omitempty"`
	// MaxBytes caps payload bytes per destination call. Zero selects the default.
	MaxBytes int `yaml:"maxBytes,omitempty"`
}

// RecordingSinkRetryConfig tunes delivery backoff.
type RecordingSinkRetryConfig struct {
	// InitialInterval is the first backoff after a failed delivery. Zero selects
	// the default.
	InitialInterval time.Duration `yaml:"initialInterval,omitempty"`
	// MaxInterval is the ceiling the backoff doubles towards. Zero selects the
	// default.
	MaxInterval time.Duration `yaml:"maxInterval,omitempty"`
}

type WebAppConfig struct {
	Headers map[string]string `yaml:"headers,omitempty"`
}

type TwingateConfig struct {
	Network string `yaml:"network"`
	Host    string `yaml:"host"`
}

type AuditLogConfig struct {
	FlushInterval      time.Duration `yaml:"flushInterval"`
	FlushSizeThreshold int           `yaml:"flushSizeThreshold"` // bytes
}

type TLSConfig struct {
	CertificateFile string `yaml:"certificateFile"`
	PrivateKeyFile  string `yaml:"privateKeyFile"`
}

type KubernetesConfig struct {
	Upstreams []KubernetesUpstream `yaml:"upstreams"`
}

type KubernetesUpstream struct {
	Name            string `yaml:"name"`
	BearerToken     string `yaml:"bearerToken,omitempty"`
	BearerTokenFile string `yaml:"bearerTokenFile,omitempty"`
	CAFile          string `yaml:"caFile,omitempty"`
}

type SSHConfig struct {
	Gateway SSHGatewayConfig `yaml:"gateway"`
	CA      SSHCAConfig      `yaml:"ca"`
}

type SSHGatewayConfig struct {
	Username        string               `yaml:"username"` // username for upstream connections
	Key             SSHKeyConfig         `yaml:"key"`
	HostCertificate SSHCertificateConfig `yaml:"hostCertificate"`
	UserCertificate SSHCertificateConfig `yaml:"userCertificate"`
}

type SSHKeyConfig struct {
	Type string `yaml:"type"` // ed25519, ecdsa, rsa or SSH key type identifiers e.g. ssh-rsa, ssh-ed25519, ecdsa-sha2-nistp256, ecdsa-sha2-nistp384, ecdsa-sha2-nistp521. Defaults to ed25519
	Bits int    `yaml:"bits"` // ECDSA: 256/384/521, RSA: 2048/3072/4096. Defaults to 256 for ECDSA, 2048 for RSA.
}

type SSHCertificateConfig struct {
	TTL time.Duration `yaml:"ttl"`
}

// SSHCAConfig represents the CA configuration. Only one of Manual or Vault should be set.
// If neither is set, auto-generated CA is used.
type SSHCAConfig struct {
	Manual *SSHCAManualConfig `yaml:"manual,omitempty"`
	Vault  *SSHCAVaultConfig  `yaml:"vault,omitempty"`
}

// SSHCAManualConfig configures an embedded CA loaded from key files.
type SSHCAManualConfig struct {
	PrivateKeyFile string `yaml:"privateKeyFile"` // Path to the unencrypted CA private key (OpenSSH or PEM encoded)
}

// SSHCAVaultConfig configures CAs backed by Vault's SSH secrets engine.
type SSHCAVaultConfig struct {
	Address      string               `yaml:"address"`                // Vault server address, e.g. https://vault.example.com:8200
	CABundleFile string               `yaml:"caBundleFile,omitempty"` // Path to a PEM CA bundle for verifying Vault's TLS certificate; omit to use the system trust store
	Auth         SSHCAVaultAuthConfig `yaml:"auth"`

	Namespace string `yaml:"namespace,omitempty"` // Optional Vault namespace

	// Default SSH secrets engine mount point and role (used for all CAs unless
	// overridden below).
	Mount string `yaml:"mount,omitempty"` // Defaults to "ssh"
	Role  string `yaml:"role,omitempty"`

	// Optional overrides for advanced setups with separate CAs
	GatewayHostCA  *SSHCAVaultCertConfig  `yaml:"gatewayHostCA,omitempty"`  // CA for signing Gateway's host certificates (presented to clients)
	GatewayUserCA  *SSHCAVaultCertConfig  `yaml:"gatewayUserCA,omitempty"`  // CA for signing Gateway's user certificates (presented to upstreams)
	UpstreamHostCA *SSHCAVaultMountConfig `yaml:"upstreamHostCA,omitempty"` // CA for verifying upstreams' host certificates (no role needed)
}

// SSHCAVaultCertConfig allows overriding the default mount/role for certificate signing.
type SSHCAVaultCertConfig struct {
	Mount string `yaml:"mount,omitempty"`
	Role  string `yaml:"role,omitempty"`
}

// SSHCAVaultMountConfig allows overriding the mount for CA public key retrieval (no role needed).
type SSHCAVaultMountConfig struct {
	Mount string `yaml:"mount,omitempty"`
}

// SSHCAVaultAuthConfig configures how the Gateway authenticates to Vault.
// At most one method may be set. If none is set, the token is read from the
// VAULT_TOKEN environment variable.
type SSHCAVaultAuthConfig struct {
	Token   string                   `yaml:"token,omitempty"` // Static Vault token. Inline tokens are for dev/testing only; in production deliver the token via the VAULT_TOKEN environment variable sourced from a secret store
	AppRole *SSHCAVaultAppRoleConfig `yaml:"appRole,omitempty"`
	GCP     *SSHCAVaultGCPConfig     `yaml:"gcp,omitempty"`
	AWS     *SSHCAVaultAWSConfig     `yaml:"aws,omitempty"`
}

// SSHCAVaultAppRoleConfig configures Vault AppRole authentication.
// Exactly one of SecretID or SecretIDFile must be set.
type SSHCAVaultAppRoleConfig struct {
	Mount        string `yaml:"mount,omitempty"` // AppRole auth mount path. Defaults to "approle"
	RoleID       string `yaml:"roleID"`
	SecretID     string `yaml:"secretID"`     // Inline SecretID, for dev/testing only
	SecretIDFile string `yaml:"secretIDFile"` // Path to a file containing the SecretID; preferred in production
}

// SSHCAVaultGCPConfig configures Vault GCP authentication.
type SSHCAVaultGCPConfig struct {
	Mount string `yaml:"mount,omitempty"` // GCP auth mount path. Defaults to "gcp"
	Role  string `yaml:"role"`            // Vault GCP auth role to login as
	Type  string `yaml:"type"`            // "gce" or "iam"

	// Fields for type "iam".
	ServiceAccountEmail string `yaml:"serviceAccountEmail,omitempty"` // Required
}

// SSHCAVaultAWSConfig configures Vault AWS authentication.
type SSHCAVaultAWSConfig struct {
	Mount             string `yaml:"mount,omitempty"` // AWS auth mount path. Defaults to "aws"
	Role              string `yaml:"role"`            // Vault AWS auth role to login as
	Type              string `yaml:"type"`            // "iam" or "ec2"
	Region            string `yaml:"region,omitempty"`
	IAMServerIDHeader string `yaml:"iamServerIDHeader,omitempty"` // Value for the X-Vault-AWS-IAM-Server-ID header

	// Fields for type "ec2".
	SignatureType string `yaml:"signatureType,omitempty"` // "rsa2048" (default), "identity", or "pkcs7"
	Nonce         string `yaml:"nonce,omitempty"`
}

func newDefaultConfig() *Config {
	return &Config{
		Port:        defaultPort,
		MetricsPort: defaultMetricsPort,
		Twingate: TwingateConfig{
			Host: defaultTwingateHost,
		},
		AuditLog: AuditLogConfig{
			FlushInterval:      defaultAuditLogFlushInterval,
			FlushSizeThreshold: defaultAuditLogFlushSizeThreshold,
		},
	}
}

func Load(path string) (*Config, error) {
	// #nosec G304 -- file path is from trusted operator configuration
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	cfg := newDefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	return cfg, nil
}

func stripNetworkPrefix(hostname, network string) string {
	return strings.TrimPrefix(hostname, network+".")
}

func resolveTwingateHostname(targetURL, defaultHost string, retryMax int, logger *zap.Logger) string {
	logger = logger.With(zap.String("url", targetURL), zap.String("defaultHost", defaultHost))

	client := retryablehttp.NewClient()
	client.HTTPClient.Timeout = 1 * time.Second
	client.HTTPClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	client.RetryMax = retryMax
	client.Logger = nil

	resp, err := client.Head(targetURL)
	if err != nil {
		logger.Warn("Failed to resolve Twingate hostname", zap.Error(err))

		return defaultHost
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusPermanentRedirect {
		logger.Warn("No redirect received", zap.Int("statusCode", resp.StatusCode))

		return defaultHost
	}

	location, err := resp.Location()
	if err != nil {
		logger.Warn("Failed to parse redirect location", zap.Error(err))

		return defaultHost
	}

	resolved := location.Hostname()
	logger.Info("Resolved Twingate hostname", zap.String("hostname", resolved))

	return resolved
}

func (c *Config) ResolveTwingateHost(logger *zap.Logger) {
	targetURL := fmt.Sprintf("https://%s.%s/api/v1/jwk/ec", c.Twingate.Network, c.Twingate.Host)
	resolvedHostname := resolveTwingateHostname(targetURL, c.Twingate.Host, 2, logger)

	c.Twingate.Host = stripNetworkPrefix(resolvedHostname, c.Twingate.Network)
}

func (c *Config) Validate() error {
	if c.Twingate.Network == "" {
		return fmt.Errorf("%w: twingate.network", ErrRequired)
	}

	if err := validatePort(c.Port, "port"); err != nil {
		return err
	}

	if err := validatePort(c.MetricsPort, "metricsPort"); err != nil {
		return err
	}

	if err := c.TLS.Validate(); err != nil {
		return fmt.Errorf("tls config: %w", err)
	}

	if c.Kubernetes != nil {
		if err := c.Kubernetes.Validate(); err != nil {
			return fmt.Errorf("kubernetes config: %w", err)
		}
	}

	if c.SSH != nil {
		if err := c.SSH.Validate(); err != nil {
			return fmt.Errorf("ssh config: %w", err)
		}
	}

	if c.Recording != nil {
		if err := c.Recording.Validate(); err != nil {
			return fmt.Errorf("recording config: %w", err)
		}
	}

	// Check that at least one protocol is configured
	if c.Kubernetes == nil && c.SSH == nil && c.WebApp == nil {
		return fmt.Errorf("%w: at least one protocol (Kubernetes, SSH, or WebApp) must be configured", ErrRequired)
	}

	return nil
}

func (t *TLSConfig) Validate() error {
	if t.CertificateFile == "" {
		return fmt.Errorf("%w: certificateFile", ErrRequired)
	}

	if t.PrivateKeyFile == "" {
		return fmt.Errorf("%w: privateKeyFile", ErrRequired)
	}

	return nil
}

func (r *RecordingConfig) Validate() error {
	// Zero means "use the default"; only a non-zero override is range-checked.
	if r.MaxChunkBytes != 0 &&
		(r.MaxChunkBytes < minRecordingChunkBytes || r.MaxChunkBytes > maxRecordingChunkBytes) {
		return fmt.Errorf("%w: maxChunkBytes must be between %d and %d", ErrInvalidChunkSize, minRecordingChunkBytes, maxRecordingChunkBytes)
	}

	if r.Sink != nil {
		// The sink delivers envelope records, so it only makes sense with the
		// envelope enabled. Fail loud rather than silently doing nothing.
		if !r.Envelope {
			return fmt.Errorf("%w: sink requires envelope: true", ErrInvalidSink)
		}

		if err := r.Sink.Validate(); err != nil {
			return err
		}
	}

	return nil
}

// Validate checks the recording sink configuration, failing loud at startup on
// any predictable misconfiguration (including an unset bearer-token env var).
func (s *RecordingSinkConfig) Validate() error {
	if s.SpoolDir == "" {
		return fmt.Errorf("%w: spoolDir is required", ErrInvalidSink)
	}

	// Empty type defaults to "http"; anything else is unsupported.
	if s.Type != "" && s.Type != "http" {
		return fmt.Errorf("%w: unsupported sink type %q (only \"http\" is supported)", ErrInvalidSink, s.Type)
	}

	if s.HTTP == nil {
		return fmt.Errorf("%w: http block is required", ErrInvalidSink)
	}

	if err := s.HTTP.Validate(); err != nil {
		return err
	}

	if s.Buffer.MaxLines < 0 {
		return fmt.Errorf("%w: buffer.maxLines must not be negative", ErrInvalidSink)
	}

	if s.Buffer.MaxBytes < 0 {
		return fmt.Errorf("%w: buffer.maxBytes must not be negative", ErrInvalidSink)
	}

	if s.Retry.InitialInterval < 0 {
		return fmt.Errorf("%w: retry.initialInterval must not be negative", ErrInvalidSink)
	}

	if s.Retry.MaxInterval < 0 {
		return fmt.Errorf("%w: retry.maxInterval must not be negative", ErrInvalidSink)
	}

	if s.HeartbeatInterval < 0 {
		return fmt.Errorf("%w: heartbeatInterval must not be negative", ErrInvalidSink)
	}

	if s.MaxSpoolBytes < 0 {
		return fmt.Errorf("%w: maxSpoolBytes must not be negative", ErrInvalidSink)
	}

	return nil
}

// Validate checks the HTTP recording sink destination.
func (h *RecordingHTTPSinkConfig) Validate() error {
	if h.URL == "" {
		return fmt.Errorf("%w: http.url is required", ErrInvalidSink)
	}

	// Parse the URL at startup (fail loud) and require TLS: recordings and the
	// bearer token must never travel in cleartext. Plain http is allowed only to a
	// loopback host for local development.
	parsed, err := url.Parse(h.URL)
	if err != nil {
		return fmt.Errorf("%w: http.url is not a valid URL: %w", ErrInvalidSink, err)
	}

	switch parsed.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(parsed.Hostname()) {
			return fmt.Errorf("%w: http.url must use https (plain http is allowed only for a loopback host)", ErrInvalidSink)
		}
	default:
		return fmt.Errorf("%w: http.url must use https (got scheme %q)", ErrInvalidSink, parsed.Scheme)
	}

	switch h.Auth {
	case "", "bearer":
	default:
		return fmt.Errorf("%w: unsupported http.auth %q (use \"\" or \"bearer\")", ErrInvalidSink, h.Auth)
	}

	if h.Auth == "bearer" {
		if h.BearerTokenEnv == "" {
			return fmt.Errorf("%w: http.bearerTokenEnv is required for bearer auth", ErrInvalidSink)
		}

		if os.Getenv(h.BearerTokenEnv) == "" {
			return fmt.Errorf("%w: bearer token env var %q is not set", ErrInvalidSink, h.BearerTokenEnv)
		}
	}

	return nil
}

// isLoopbackHost reports whether host is localhost or a loopback IP literal.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}

	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}

	return false
}

func (k *KubernetesConfig) Validate() error {
	upstreamNames := make(map[string]struct{})

	for i, upstream := range k.Upstreams {
		if err := upstream.Validate(); err != nil {
			return fmt.Errorf("upstreams[%d] (name: %q): %w", i, upstream.Name, err)
		}

		if _, exists := upstreamNames[upstream.Name]; exists {
			return fmt.Errorf("%w: %q", ErrDuplicateUpstream, upstream.Name)
		}

		upstreamNames[upstream.Name] = struct{}{}
	}

	return nil
}

func (k *KubernetesUpstream) Validate() error {
	if k.Name == "" {
		return fmt.Errorf("%w: name", ErrRequired)
	}

	if k.BearerToken == "" && k.BearerTokenFile == "" {
		return fmt.Errorf("%w: either bearerToken or bearerTokenFile is required", ErrRequired)
	}

	return nil
}

func (s *SSHConfig) Validate() error {
	if err := s.Gateway.Validate(); err != nil {
		return fmt.Errorf("gateway: %w", err)
	}

	if err := s.CA.Validate(); err != nil {
		return fmt.Errorf("ca: %w", err)
	}

	return nil
}

func (g *SSHGatewayConfig) Validate() error {
	if g.Username == "" {
		return fmt.Errorf("%w: username", ErrRequired)
	}

	if err := g.Key.Validate(); err != nil {
		return fmt.Errorf("key: %w", err)
	}

	if err := g.HostCertificate.Validate(); err != nil {
		return fmt.Errorf("hostCertificate: %w", err)
	}

	if err := g.UserCertificate.Validate(); err != nil {
		return fmt.Errorf("userCertificate: %w", err)
	}

	return nil
}

func (k *SSHKeyConfig) Validate() error {
	validTypes := map[string]bool{
		"ed25519":           true,
		"ecdsa":             true,
		"rsa":               true,
		ssh.KeyAlgoED25519:  true,
		ssh.KeyAlgoECDSA256: true,
		ssh.KeyAlgoECDSA384: true,
		ssh.KeyAlgoECDSA521: true,
		ssh.KeyAlgoRSA:      true,
	}

	if k.Type != "" && !validTypes[k.Type] {
		return ErrInvalidSSHKeyType
	}

	return nil
}

func (c *SSHCertificateConfig) Validate() error {
	if c.TTL < 0 {
		return ErrNegativeTTL
	}

	return nil
}

var ErrConflictingCAConfig = errors.New("only one of 'manual' or 'vault' can be specified for CA config")

func (c *SSHCAConfig) Validate() error {
	if c.Manual != nil && c.Vault != nil {
		return ErrConflictingCAConfig
	}

	if c.Manual != nil {
		if err := c.Manual.Validate(); err != nil {
			return fmt.Errorf("manual: %w", err)
		}
	}

	if c.Vault != nil {
		if err := c.Vault.Validate(); err != nil {
			return fmt.Errorf("vault: %w", err)
		}
	}

	return nil
}

func (m *SSHCAManualConfig) Validate() error {
	if m.PrivateKeyFile == "" {
		return fmt.Errorf("%w: privateKeyFile", ErrRequired)
	}

	return nil
}

func (v *SSHCAVaultConfig) Validate() error {
	if v.Address == "" {
		return fmt.Errorf("%w: server", ErrRequired)
	}

	if err := v.Auth.Validate(); err != nil {
		return fmt.Errorf("auth: %w", err)
	}

	// Validate that we can resolve Gateway host and user cert mounts/roles
	if v.GetGatewayHostCAMount() == "" {
		return fmt.Errorf("%w: mount is required (either at top level or in gatewayHostCA)", ErrRequired)
	}

	if v.GetGatewayUserCAMount() == "" {
		return fmt.Errorf("%w: mount is required (either at top level or in gatewayUserCA)", ErrRequired)
	}

	if v.GetGatewayHostCARole() == "" {
		return fmt.Errorf("%w: role is required (either at top level or in gatewayHostCA)", ErrRequired)
	}

	if v.GetGatewayUserCARole() == "" {
		return fmt.Errorf("%w: role is required (either at top level or in gatewayUserCA)", ErrRequired)
	}

	return nil
}

var (
	ErrConflictingAuthConfig     = errors.New("only one of 'token', 'appRole', 'gcp', or 'aws' can be specified for Vault auth")
	ErrConflictingSecretIDConfig = errors.New("only one of 'secretID' or 'secretIDFile' can be specified")
	ErrInvalidGCPType            = errors.New("gcp type must be 'gce' or 'iam'")
	ErrInvalidAWSType            = errors.New("aws type must be 'iam' or 'ec2'")
	ErrInvalidAWSSignatureType   = errors.New("aws signatureType must be 'identity', 'pkcs7', or 'rsa2048'")
)

func (a *SSHCAVaultAuthConfig) Validate() error {
	configuredMethods := a.countConfiguredMethods()
	if configuredMethods > 1 {
		return ErrConflictingAuthConfig
	}

	if a.AppRole != nil {
		if err := a.AppRole.Validate(); err != nil {
			return fmt.Errorf("appRole: %w", err)
		}
	}

	if a.GCP != nil {
		if err := a.GCP.Validate(); err != nil {
			return fmt.Errorf("gcp: %w", err)
		}
	}

	if a.AWS != nil {
		if err := a.AWS.Validate(); err != nil {
			return fmt.Errorf("aws: %w", err)
		}
	}

	return nil
}

func (a *SSHCAVaultAuthConfig) countConfiguredMethods() int {
	count := 0

	if a.Token != "" {
		count++
	}

	if a.AppRole != nil {
		count++
	}

	if a.GCP != nil {
		count++
	}

	if a.AWS != nil {
		count++
	}

	return count
}

const defaultAppRoleMount = "approle"

// GetMount returns the appRole mount path, defaulting to "approle" if not specified.
func (a *SSHCAVaultAppRoleConfig) GetMount() string {
	if a.Mount != "" {
		return a.Mount
	}

	return defaultAppRoleMount
}

func (a *SSHCAVaultAppRoleConfig) Validate() error {
	if a.RoleID == "" {
		return fmt.Errorf("%w: roleID", ErrRequired)
	}

	if a.SecretID != "" && a.SecretIDFile != "" {
		return ErrConflictingSecretIDConfig
	}

	if a.SecretID == "" && a.SecretIDFile == "" {
		return fmt.Errorf("%w: either secretID or secretIDFile is required", ErrRequired)
	}

	return nil
}

const defaultGCPMount = "gcp"

// GetMount returns the GCP auth mount path, defaulting to "gcp" if not specified.
func (g *SSHCAVaultGCPConfig) GetMount() string {
	if g.Mount != "" {
		return g.Mount
	}

	return defaultGCPMount
}

func (g *SSHCAVaultGCPConfig) Validate() error {
	if g.Role == "" {
		return fmt.Errorf("%w: role", ErrRequired)
	}

	if g.Type == "" {
		return fmt.Errorf("%w: type", ErrRequired)
	}

	gcpType := strings.ToLower(g.Type)

	switch gcpType {
	case "gce":
		return nil
	case "iam":
		if g.ServiceAccountEmail == "" {
			return fmt.Errorf("%w: serviceAccountEmail is required for iam type", ErrRequired)
		}

		return nil
	default:
		return ErrInvalidGCPType
	}
}

const (
	defaultAWSMount         = "aws"
	defaultAWSSignatureType = "rsa2048"
)

// GetMount returns the AWS auth mount path, defaulting to "aws" if not specified.
func (a *SSHCAVaultAWSConfig) GetMount() string {
	if a.Mount != "" {
		return a.Mount
	}

	return defaultAWSMount
}

// GetSignatureType returns the EC2 auth signature type, defaulting to "rsa2048"
// (SHA-256) when unset rather than the Vault SDK's pkcs7 (SHA-1) default.
func (a *SSHCAVaultAWSConfig) GetSignatureType() string {
	if a.SignatureType != "" {
		return a.SignatureType
	}

	return defaultAWSSignatureType
}

func (a *SSHCAVaultAWSConfig) Validate() error {
	if a.Role == "" {
		return fmt.Errorf("%w: role", ErrRequired)
	}

	if a.Type == "" {
		return fmt.Errorf("%w: type", ErrRequired)
	}

	awsType := strings.ToLower(a.Type)
	switch awsType {
	case "iam":
		return nil
	case "ec2":
		return a.validateEC2Type()
	default:
		return ErrInvalidAWSType
	}
}

func (a *SSHCAVaultAWSConfig) validateEC2Type() error {
	if a.SignatureType == "" {
		return nil
	}

	switch strings.ToLower(a.SignatureType) {
	case "identity", "pkcs7", "rsa2048":
		return nil
	default:
		return ErrInvalidAWSSignatureType
	}
}

const defaultVaultSSHMount = "ssh"

// GetGatewayHostCAMount returns the effective mount for Gateway host certificate signing.
func (v *SSHCAVaultConfig) GetGatewayHostCAMount() string {
	if v.GatewayHostCA != nil && v.GatewayHostCA.Mount != "" {
		return v.GatewayHostCA.Mount
	}

	if v.Mount != "" {
		return v.Mount
	}

	return defaultVaultSSHMount
}

// GetGatewayHostCARole returns the effective role for Gateway host certificate signing.
func (v *SSHCAVaultConfig) GetGatewayHostCARole() string {
	if v.GatewayHostCA != nil && v.GatewayHostCA.Role != "" {
		return v.GatewayHostCA.Role
	}

	return v.Role
}

// GetGatewayUserCAMount returns the effective mount for Gateway user certificate signing.
func (v *SSHCAVaultConfig) GetGatewayUserCAMount() string {
	if v.GatewayUserCA != nil && v.GatewayUserCA.Mount != "" {
		return v.GatewayUserCA.Mount
	}

	if v.Mount != "" {
		return v.Mount
	}

	return defaultVaultSSHMount
}

// GetGatewayUserCARole returns the effective role for Gateway user certificate signing.
func (v *SSHCAVaultConfig) GetGatewayUserCARole() string {
	if v.GatewayUserCA != nil && v.GatewayUserCA.Role != "" {
		return v.GatewayUserCA.Role
	}

	return v.Role
}

// GetUpstreamHostCAMount returns the effective mount for upstream host certificate verification.
func (v *SSHCAVaultConfig) GetUpstreamHostCAMount() string {
	if v.UpstreamHostCA != nil && v.UpstreamHostCA.Mount != "" {
		return v.UpstreamHostCA.Mount
	}

	if v.Mount != "" {
		return v.Mount
	}

	return defaultVaultSSHMount
}

func validatePort(port int, fieldName string) error {
	// Allow port 0 for dynamic port assignment in testing.
	if port < 0 || port > 65535 {
		return fmt.Errorf("%w: %s must be between 0 and 65535", ErrInvalidPort, fieldName)
	}

	return nil
}
