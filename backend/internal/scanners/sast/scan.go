package sast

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

const (
	LangAll    = "ALL"
	LangJS     = "JS"
	LangGo     = "GO"
	LangPython = "PYTHON"
)

func NormalizeLang(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "ALL", "ВСЕ":
		return LangAll
	case "JS", "JS/TS", "JSTS", "TYPESCRIPT", "JAVASCRIPT", "TS":
		return LangJS
	case "GO", "GOLANG":
		return LangGo
	case "PYTHON", "PY":
		return LangPython
	default:
		return LangAll
	}
}

func IsSourceName(name string) bool {
	return langOf(name) != ""
}

func langOf(name string) string {
	base := filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	lower := strings.ToLower(base)
	switch {
	case strings.HasSuffix(lower, ".js"), strings.HasSuffix(lower, ".jsx"),
		strings.HasSuffix(lower, ".mjs"), strings.HasSuffix(lower, ".cjs"),
		strings.HasSuffix(lower, ".ts"), strings.HasSuffix(lower, ".tsx"),
		strings.HasSuffix(lower, ".mts"), strings.HasSuffix(lower, ".cts"):
		return LangJS
	case strings.HasSuffix(lower, ".go"):
		return LangGo
	case strings.HasSuffix(lower, ".py"):
		return LangPython
	default:
		return ""
	}
}

func matchesLang(fileLang, filter string) bool {
	if filter == LangAll {
		return fileLang != ""
	}
	return fileLang == filter
}

func ScanFile(path, content, langFilter string) []Finding {
	fileLang := langOf(path)
	if fileLang == "" || !matchesLang(fileLang, NormalizeLang(langFilter)) {
		return nil
	}
	lines := linesOf(content)
	out := scanSecrets(path, lines)
	switch fileLang {
	case LangJS:
		out = append(out, scanJS(path, lines)...)
	case LangGo:
		out = append(out, scanGo(path, lines)...)
	case LangPython:
		out = append(out, scanPython(path, lines)...)
	}
	return out
}

func ScanFiles(files []SourceFile, langFilter string) []Finding {
	lang := NormalizeLang(langFilter)
	out := make([]Finding, 0)
	for _, file := range files {
		out = append(out, ScanFile(file.Path, file.Content, lang)...)
	}
	return out
}

func FindFiles(root, langFilter string) ([]SourceFile, error) {
	lang := NormalizeLang(langFilter)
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
		fileLang := langOf(name)
		if !matchesLang(fileLang, lang) {
			return nil
		}
		lowerName := strings.ToLower(name)
		if strings.HasSuffix(lowerName, "_test.go") || strings.HasSuffix(lowerName, "_rules.go") {
			return nil
		}
		if len(files) >= 500 {
			return fmt.Errorf("слишком много исходных файлов для SAST")
		}
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if len(body) > 1_500_000 {
			return nil
		}
		rel := fsutil.Rel(root, path)
		files = append(files, SourceFile{Path: rel, Content: string(body)})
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

func finding(path string, line int, rule, severity, category, title, desc, advice, fix, vulnerable string, lines []string) Finding {
	idx := line - 1
	if idx < 0 {
		idx = 0
	}
	snippet := maskSecrets(vulnerable)
	if len(lines) > 0 {
		snippet = maskSecrets(snippetAround(lines, idx))
	}
	return Finding{
		RuleID:            rule,
		Category:          category,
		Severity:          severity,
		Title:             title,
		Description:       desc,
		FilePath:          path,
		LineNumber:        line,
		CodeSnippet:       snippet,
		VulnerableLine:    maskSecrets(strings.TrimSpace(vulnerable)),
		RemediationAdvice: advice,
		FixedCodeSnippet:  fix,
	}
}
