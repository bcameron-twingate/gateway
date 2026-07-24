// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"gateway/internal/config"
)

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Inspect and validate Gateway configuration",
}

var configValidateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate a configuration file (and optional conf.d drop-ins) before starting",
	Long: "Load the configuration file, merge any conf.d drop-in fragments, and run the " +
		"full set of validation rules. Exits non-zero with an actionable message if the " +
		"resulting configuration would prevent the Gateway from starting.",
	RunE: func(cmd *cobra.Command, _ []string) error {
		configPath, err := cmd.Flags().GetString("config")
		if err != nil {
			return err
		}

		dropinDir, err := cmd.Flags().GetString("conf-dir")
		if err != nil {
			return err
		}

		if err := validateConfig(configPath, dropinDir); err != nil {
			return err
		}

		cmd.Println("Configuration is valid.")

		return nil
	},
}

// validateConfig loads the config at configPath, merges drop-ins from dropinDir
// when set, and runs full validation. It returns an actionable error when the
// configuration cannot be loaded or is invalid.
func validateConfig(configPath, dropinDir string) error {
	if configPath == "" {
		return fmt.Errorf("%w: --config is required", config.ErrRequired)
	}

	// Strict decode (reject unknown keys) so the validate result is a faithful
	// capability signal: a binary that does not understand a config section must
	// FAIL validation of it, not silently drop it. gwops's capability probe
	// depends on this to distinguish fork features from stock (see
	// config.LoadWithDropinsStrict / config.LoadStrict). The start path stays
	// lenient.
	cfg, err := config.LoadWithDropinsStrict(configPath, dropinDir)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	return nil
}

func init() { //nolint:gochecknoinits
	flags := configValidateCmd.Flags()
	flags.String("config", "", "Path to the configuration file")
	flags.String("conf-dir", "", "Path to a conf.d drop-in directory to merge over the base config")

	configCmd.AddCommand(configValidateCmd)
	rootCmd.AddCommand(configCmd)
}
