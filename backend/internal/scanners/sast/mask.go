package sast

import "regexp"

var (
	reQuotedSecret = regexp.MustCompile(`(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\s*[:=]\s*)(["'])([^"']{4,})(["'])`)
	reBearer       = regexp.MustCompile(`(?i)(bearer\s+)([a-z0-9\-_.=]{12,})`)
	reLongToken    = regexp.MustCompile(`(?i)((?:eyJ|sk-|ghp_|gho_|xox[baprs]-)[a-z0-9\-_.]{8,})`)
)

func maskSecrets(s string) string {
	s = reQuotedSecret.ReplaceAllString(s, `${1}${2}***${4}`)
	s = reBearer.ReplaceAllString(s, `${1}***`)
	s = reLongToken.ReplaceAllStringFunc(s, func(m string) string {
		if len(m) <= 8 {
			return "***"
		}
		return m[:4] + "***"
	})
	return s
}
