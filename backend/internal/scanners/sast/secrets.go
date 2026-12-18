package sast

import (
	"regexp"
	"strings"
)

var (
	rePrivateKey = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)
	reAssignSecret = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\b\s*[:=]\s*['"][^'"]{6,}['"]`)
	reJWTLiteral = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
)

func scanSecrets(path string, lines []string) []Finding {
	out := make([]Finding, 0)
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "*") {
			continue
		}
		n := i + 1
		if rePrivateKey.MatchString(line) {
			out = append(out, finding(path, n, "SAST-SEC-PRIVKEY", "CRITICAL", "Секреты",
				"Обнаружен приватный ключ в исходниках",
				"Приватные ключи в репозитории компрометируют инфраструктуру и должны считаться скомпрометированными.",
				"Удалите ключ из кода, переместите в секрет-хранилище и выполните ротацию.",
				"# load key from env / secret manager",
				line, lines))
		}
		if reAssignSecret.MatchString(line) {
			out = append(out, finding(path, n, "SAST-SEC-HARDCODE", "HIGH", "Секреты",
				"Захардкоженный секрет или пароль",
				"Секреты в коде попадают в git и артефакты сборки.",
				"Читайте секреты из переменных окружения или секрет-хранилища.",
				`password := os.Getenv("DB_PASSWORD")`,
				line, lines))
		}
		if reJWTLiteral.MatchString(line) {
			out = append(out, finding(path, n, "SAST-SEC-JWT", "HIGH", "Секреты",
				"JWT-токен в исходном коде",
				"Литерал JWT в коде почти наверняка является скомпрометированным токеном.",
				"Не храните токены в репозитории; выдавайте их во время выполнения и ротируйте.",
				`token := os.Getenv("SERVICE_TOKEN")`,
				line, lines))
		}
	}
	return out
}
