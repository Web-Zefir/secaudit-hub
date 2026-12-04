package sca

import (
	"encoding/json"
	"fmt"
	"strings"
)

type Dependency struct {
	Name    string
	Version string
}

type lockfileRaw struct {
	Packages map[string]struct {
		Version string `json:"version"`
		Link    bool   `json:"link"`
	} `json:"packages"`
	Dependencies map[string]struct {
		Version string `json:"version"`
	} `json:"dependencies"`
}

func ParsePackageLock(content string) ([]Dependency, error) {
	var raw lockfileRaw
	if err := json.Unmarshal([]byte(content), &raw); err != nil {
		return nil, fmt.Errorf("invalid package-lock.json: %w", err)
	}

	seen := make(map[string]struct{})
	var deps []Dependency

	add := func(name, version string) {
		name = strings.TrimSpace(name)
		version = strings.TrimSpace(version)
		if name == "" || version == "" {
			return
		}
		if strings.HasPrefix(version, "file:") || strings.HasPrefix(version, "git") || strings.HasPrefix(version, "link:") {
			return
		}
		key := name + "@" + version
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		deps = append(deps, Dependency{Name: name, Version: version})
	}

	if len(raw.Packages) > 0 {
		for pkgPath, info := range raw.Packages {
			if pkgPath == "" || info.Link {
				continue
			}
			idx := strings.LastIndex(pkgPath, "node_modules/")
			if idx == -1 {
				continue
			}
			pkgName := pkgPath[idx+len("node_modules/"):]
			add(pkgName, info.Version)
		}
		return deps, nil
	}

	for name, info := range raw.Dependencies {
		add(name, info.Version)
	}

	return deps, nil
}
