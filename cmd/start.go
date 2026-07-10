// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package cmd

import (
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"

	"gateway/internal/config"
	"gateway/internal/proxy"
)

var startCmd = &cobra.Command{
	Use:   "start",
	Short: "Start Twingate Gateway",
	RunE: func(_cmd *cobra.Command, _args []string) error {
		return start()
	},
}

func start() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	// Build the logger from cfg.Logging so any configured sinks are wired before
	// the proxy starts. A nil cfg.Logging reproduces stock stderr-only behavior.
	logger, closeLogger, err := proxy.NewLogger(proxy.DefaultLoggerName, viper.GetBool("debug"), cfg.Logging)
	if err != nil {
		return err
	}

	defer func() { _ = closeLogger() }()

	p, err := newProxyWithConfig(logger, cfg)
	if err != nil {
		return err
	}

	return p.Start()
}

func loadConfig() (*config.Config, error) {
	cfg, err := config.Load(viper.GetString("config"))
	if err != nil {
		return nil, fmt.Errorf("failed to load config %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("failed to validate config %w", err)
	}

	return cfg, nil
}

// newProxy loads config from viper and builds the proxy. Retained as the test
// entrypoint; start() uses loadConfig + newProxyWithConfig to avoid a second
// config read once the logger has already consumed cfg.Logging.
func newProxy(logger *zap.Logger) (*proxy.Proxy, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, err
	}

	return newProxyWithConfig(logger, cfg)
}

func newProxyWithConfig(logger *zap.Logger, cfg *config.Config) (*proxy.Proxy, error) {
	logger.Debug("Gateway start called", zap.Any("config", viper.AllSettings()))

	cfg.ResolveTwingateHost(logger)

	registry := prometheus.NewRegistry()

	p, err := proxy.NewProxy(cfg, registry, logger)
	if err != nil {
		return nil, fmt.Errorf("failed to create proxy %w", err)
	}

	return p, nil
}

func init() { //nolint:gochecknoinits
	viper.SetEnvPrefix("TWINGATE")
	viper.AutomaticEnv()

	flags := startCmd.Flags()
	flags.String("config", "", "Path to the configuration file")

	flags.BoolP("debug", "d", false, "Run in debug mode")

	if err := viper.BindPFlags(flags); err != nil {
		panic(fmt.Sprintf("failed to bind flags: %v", err))
	}

	rootCmd.AddCommand(startCmd)
}
