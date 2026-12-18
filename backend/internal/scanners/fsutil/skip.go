package fsutil

import (
	"path/filepath"
	"strings"
)

// SkipDir reports directories that scanners should not descend into.
func SkipDir(name string) bool {
	switch name {
	case ".git", "node_modules", "vendor", "dist", "build", ".next", "coverage", "tmp", ".cache":
		return true
	default:
		return false
	}
}

// Rel returns path relative to root using forward slashes.
func Rel(root, path string) string {
	root = filepath.Clean(root)
	path = filepath.Clean(path)
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return strings.ReplaceAll(path, "\\", "/")
	}
	return strings.ReplaceAll(rel, "\\", "/")
}
