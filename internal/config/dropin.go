// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"
)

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
	if dropinDir == "" {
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

	fragments, err := dropinFiles(dropinDir)
	if err != nil {
		return nil, err
	}

	for _, path := range fragments {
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
	if err := yaml.Unmarshal(mergedData, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse merged config: %w", err)
	}

	return cfg, nil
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
