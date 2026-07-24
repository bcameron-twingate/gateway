// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"
)

// goosWindows is the runtime.GOOS value for Windows, where POSIX permission
// bits are not meaningful.
const goosWindows = "windows"

// ErrInsecureDropinPerms is returned when the drop-in directory or one of its
// fragments is group- or world-writable. A writable drop-in path would let a
// less-privileged role override security-relevant scalars (for example
// strictUserMatch) or append an exfiltration sink, escalating its config
// authority over the gateway, so it is treated as a hard, loud failure at load
// time rather than silently honored.
var ErrInsecureDropinPerms = errors.New("drop-in path is group- or world-writable")

// LoadWithDropins loads the base config file and, when dropinDir is non-empty,
// deep-merges every YAML fragment found in that directory over the base.
//
// Fragments are applied in lexical filename order. Merge semantics: nested
// mappings recurse, sequences append (base first, then fragment), and scalars
// (or type mismatches) are replaced by the fragment. This lets an operator add
// a resource as a small drop-in fragment instead of rewriting the whole file.
//
// When dropinDir is empty this is exactly equivalent to Load, so a gateway
// launched without a configured drop-in directory behaves identically to stock.
func LoadWithDropins(basePath, dropinDir string) (*Config, error) {
	return loadMergedConfig(basePath, dropinDir, false)
}

// LoadWithDropinsStrict is LoadWithDropins with unknown-key rejection
// (KnownFields) applied to the final decode into *Config. This is the loader the
// `config validate` subcommand uses: gwops's capability probe tells a binary
// that understands a config section apart from one that would silently drop it
// by asking the binary to validate a snippet, and that signal is only meaningful
// under strict decoding (see LoadStrict). The start path stays lenient via
// LoadWithDropins so forward-compatible configs are not a startup hazard.
func LoadWithDropinsStrict(basePath, dropinDir string) (*Config, error) {
	return loadMergedConfig(basePath, dropinDir, true)
}

func loadMergedConfig(basePath, dropinDir string, strict bool) (*Config, error) {
	if dropinDir == "" {
		if strict {
			return LoadStrict(basePath)
		}

		return Load(basePath)
	}

	// #nosec G304 -- file path is from trusted operator configuration
	baseData, err := os.ReadFile(basePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	merged := map[string]any{}
	if err := yaml.Unmarshal(baseData, &merged); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	dirInfo, err := os.Stat(dropinDir)
	if err != nil {
		return nil, fmt.Errorf("failed to stat drop-in directory %s: %w", dropinDir, err)
	}

	if err := checkDropinPerms(dropinDir, dirInfo); err != nil {
		return nil, err
	}

	fragments, err := dropinFiles(dropinDir)
	if err != nil {
		return nil, err
	}

	for _, path := range fragments {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("failed to stat drop-in %s: %w", path, err)
		}

		if err := checkDropinPerms(path, info); err != nil {
			return nil, err
		}

		// #nosec G304 -- drop-in directory is from trusted operator configuration
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read drop-in %s: %w", path, err)
		}

		fragment := map[string]any{}
		if err := yaml.Unmarshal(data, &fragment); err != nil {
			return nil, fmt.Errorf("failed to parse drop-in %s: %w", path, err)
		}

		deepMerge(merged, fragment)
	}

	mergedData, err := yaml.Marshal(merged)
	if err != nil {
		return nil, fmt.Errorf("failed to re-encode merged config: %w", err)
	}

	cfg := newDefaultConfig()

	dec := yaml.NewDecoder(bytes.NewReader(mergedData))
	if strict {
		dec.KnownFields(true)
	}

	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("failed to parse merged config: %w", err)
	}

	return cfg, nil
}

// checkDropinPerms refuses a drop-in path whose POSIX mode is group- or
// world-writable (mode bits & 0o022). The gateway's own config file is
// expected to be owner-writable only (for example 0o600/0o640, dir 0o700/0o750);
// a looser drop-in path is a privilege-escalation vector and is rejected. The
// check is skipped on Windows, where POSIX permission bits are not meaningful;
// production gateways run on Linux, where these bits are enforced.
func checkDropinPerms(path string, info os.FileInfo) error {
	if runtime.GOOS == goosWindows {
		return nil
	}

	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("%w: %s (mode %#o)", ErrInsecureDropinPerms, path, perm)
	}

	return nil
}

// dropinFiles returns the sorted list of *.yaml/*.yml files in dir.
func dropinFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("failed to read drop-in directory %s: %w", dir, err)
	}

	var files []string

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext == ".yaml" || ext == ".yml" {
			files = append(files, filepath.Join(dir, entry.Name()))
		}
	}

	slices.Sort(files)

	return files, nil
}

// deepMerge merges src into dst in place. Nested maps recurse, slices append,
// and everything else (scalars, type mismatches) is overwritten by src.
func deepMerge(dst, src map[string]any) {
	for key, srcVal := range src {
		dstVal, exists := dst[key]
		if !exists {
			dst[key] = srcVal

			continue
		}

		dstMap, dstIsMap := dstVal.(map[string]any)
		srcMap, srcIsMap := srcVal.(map[string]any)

		if dstIsMap && srcIsMap {
			deepMerge(dstMap, srcMap)

			continue
		}

		dstSlice, dstIsSlice := dstVal.([]any)
		srcSlice, srcIsSlice := srcVal.([]any)

		if dstIsSlice && srcIsSlice {
			dst[key] = append(dstSlice, srcSlice...)

			continue
		}

		dst[key] = srcVal
	}
}
