package sca

import (
	"context"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"secaudit/internal/scanners/fsutil"
)

func ValidateGitURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("empty git url")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid git url")
	}
	if parsed.Scheme != "https" {
		return fmt.Errorf("only public https git urls are allowed")
	}
	if parsed.User != nil {
		return fmt.Errorf("git urls with credentials are not allowed")
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" || host == "localhost" || host == "localhost.localdomain" {
		return fmt.Errorf("local git hosts are not allowed")
	}
	if strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".localhost") {
		return fmt.Errorf("private git hosts are not allowed")
	}
	path := strings.Trim(parsed.Path, "/")
	if path == "" || strings.Contains(path, "..") {
		return fmt.Errorf("invalid git repository path")
	}

	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip) {
			return fmt.Errorf("private git hosts are not allowed")
		}
		return nil
	}

	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("git host could not be resolved")
	}
	for _, ip := range ips {
		if isBlockedIP(ip) {
			return fmt.Errorf("private git hosts are not allowed")
		}
	}
	return nil
}

func isBlockedIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 169 && ip4[1] == 254 {
			return true
		}
		if ip4[0] == 0 {
			return true
		}
	}
	return false
}

func Clone(ctx context.Context, repoURL string) (string, func(), error) {
	if err := ValidateGitURL(repoURL); err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp("", "secaudit-sca-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }

	cloneCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	cmd := exec.CommandContext(cloneCtx, "git", "clone", "--depth", "1", "--single-branch", "--", repoURL, dir)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=echo", "GCM_INTERACTIVE=never")
	out, err := cmd.CombinedOutput()
	if err != nil {
		cleanup()
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return "", nil, fmt.Errorf("git clone failed: %s", msg)
	}
	return dir, cleanup, nil
}

func FindPackageLockFiles(root string) ([]string, error) {
	var files []string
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
		if name == "package-lock.json" {
			files = append(files, path)
		}
		if len(files) > 40 {
			return fmt.Errorf("too many package-lock.json files")
		}
		return nil
	})
	return files, err
}
