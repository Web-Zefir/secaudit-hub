package iac

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"secaudit/internal/scanners/fsutil"
)

type Finding struct {
	RuleID            string
	Category          string
	Severity          string
	Title             string
	Description       string
	FilePath          string
	LineNumber        int
	CodeSnippet       string
	VulnerableLine    string
	RemediationAdvice string
	FixedCodeSnippet  string
}

type SourceFile struct {
	Path    string
	Content string
}

func IsIaCName(name string) bool {
	base := filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	lower := strings.ToLower(base)
	if isDockerfileName(lower) || isComposeName(lower) {
		return true
	}
	return strings.HasSuffix(lower, ".sh") || strings.HasSuffix(lower, ".bash")
}

func isDockerfileName(lower string) bool {
	return lower == "dockerfile" ||
		strings.HasPrefix(lower, "dockerfile.") ||
		strings.HasSuffix(lower, ".dockerfile")
}

func isComposeName(lower string) bool {
	switch lower {
	case "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml":
		return true
	}
	if strings.HasPrefix(lower, "docker-compose.") && (strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")) {
		return true
	}
	if strings.HasPrefix(lower, "compose.") && (strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")) {
		return true
	}
	return false
}

func ScanFile(path, content string) []Finding {
	base := filepath.Base(strings.ReplaceAll(path, "\\", "/"))
	lower := strings.ToLower(base)
	switch {
	case isDockerfileName(lower):
		return scanDockerfile(path, content)
	case isComposeName(lower):
		return scanCompose(path, content)
	case strings.HasSuffix(lower, ".sh"), strings.HasSuffix(lower, ".bash"):
		return scanShell(path, content)
	default:
		return nil
	}
}

func ScanFiles(files []SourceFile) []Finding {
	out := make([]Finding, 0)
	for _, file := range files {
		out = append(out, ScanFile(file.Path, file.Content)...)
	}
	return out
}

func FindFiles(root string) ([]SourceFile, error) {
	var files []SourceFile
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if fsutil.SkipDir(name) {
				return fs.SkipDir
			}
			return nil
		}
		if !IsIaCName(name) {
			return nil
		}
		if len(files) >= 120 {
			return fmt.Errorf("слишком много IaC-файлов (Dockerfile/compose/.sh)")
		}
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if len(body) > 2_000_000 {
			return nil
		}
		files = append(files, SourceFile{Path: fsutil.Rel(root, path), Content: string(body)})
		return nil
	})
	return files, err
}

func linesOf(content string) []string {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	content = strings.ReplaceAll(content, "\r", "\n")
	return strings.Split(content, "\n")
}

func snippetAround(lines []string, idx int) string {
	start := idx - 1
	if start < 0 {
		start = 0
	}
	end := idx + 2
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start:end], "\n")
}

func finding(path string, line int, rule, severity, title, desc, advice, fix, vulnerable string, lines []string) Finding {
	idx := line - 1
	if idx < 0 {
		idx = 0
	}
	snippet := vulnerable
	if len(lines) > 0 {
		snippet = snippetAround(lines, idx)
	}
	return Finding{
		RuleID:            rule,
		Category:          "IaC / Конфиги",
		Severity:          severity,
		Title:             title,
		Description:       desc,
		FilePath:          path,
		LineNumber:        line,
		CodeSnippet:       snippet,
		VulnerableLine:    strings.TrimSpace(vulnerable),
		RemediationAdvice: advice,
		FixedCodeSnippet:  fix,
	}
}
