package iac

import (
	"regexp"
	"strings"
)

var (
	reComposePrivileged = regexp.MustCompile(`(?i)^\s*privileged\s*:\s*true\b`)
	reComposeHostNet    = regexp.MustCompile(`(?i)^\s*network_mode\s*:\s*["']?host["']?\s*$`)
	reComposeRootVol   = regexp.MustCompile(`(?i)^\s*-\s*[\"']?/(?:[\"']?\s*:|[\"']?:)`)
	reComposeSecretEnv = regexp.MustCompile(`(?i)^\s*(?:-\s*)?([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)[A-Z0-9_]*)\s*[:=]\s*\S+`)
)

func scanCompose(path, content string) []Finding {
	lines := linesOf(content)
	out := make([]Finding, 0)

	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n := i + 1

		if reComposePrivileged.MatchString(line) {
			out = append(out, finding(
				path, n, "IAC-COMPOSE-PRIVILEGED", "CRITICAL",
				"privileged: true в Compose",
				"privileged снимает изоляцию контейнера и даёт почти полный доступ к хосту.",
				"Уберите privileged: true. При необходимости выдайте точечные capabilities.",
				"privileged: false",
				line, lines,
			))
		}

		if reComposeHostNet.MatchString(line) {
			out = append(out, finding(
				path, n, "IAC-COMPOSE-HOST-NET", "HIGH",
				"network_mode: host",
				"Режим host делит сетевой стек с хостом и обходит сетевую изоляцию контейнера.",
				"Используйте bridge/user-defined сеть и публикуйте только нужные порты через ports.",
				"networks:\n  app:\n    driver: bridge",
				line, lines,
			))
		}

		lower := strings.ToLower(line)
		if strings.Contains(lower, "/var/run/docker.sock") {
			out = append(out, finding(
				path, n, "IAC-COMPOSE-DOCKER-SOCK", "CRITICAL",
				"Проброс docker.sock в контейнер",
				"Доступ к docker.sock фактически равен root на хосте Docker.",
				"Не монтируйте docker.sock. Если нужен Docker API — вынесите в отдельный привилегированный сервис с жёстким контролем доступа.",
				"# уберите volume с /var/run/docker.sock",
				line, lines,
			))
		} else if reComposeRootVol.MatchString(line) || strings.Contains(lower, "- /:") || strings.Contains(lower, "- '/:") || strings.Contains(lower, `- "/:`) {
			out = append(out, finding(
				path, n, "IAC-COMPOSE-ROOT-VOLUME", "CRITICAL",
				"Монтирование корня ФС хоста (/)",
				"Проброс / в контейнер позволяет читать и менять файлы хоста.",
				"Монтируйте только конкретный каталог приложения с минимальными правами (ro, если достаточно).",
				"- ./data:/app/data:ro",
				line, lines,
			))
		}

		if reComposeSecretEnv.MatchString(line) && !strings.Contains(line, "${") && !strings.HasSuffix(strings.TrimSpace(line), ":") {
			// skip keys without values (map keys like PASSWORD:)
			if strings.Contains(line, "=") || (strings.Contains(line, ":") && len(strings.SplitN(line, ":", 2)) == 2 && strings.TrimSpace(strings.SplitN(line, ":", 2)[1]) != "") {
				val := ""
				if idx := strings.Index(line, "="); idx >= 0 {
					val = strings.TrimSpace(line[idx+1:])
				} else if idx := strings.Index(line, ":"); idx >= 0 {
					val = strings.TrimSpace(line[idx+1:])
				}
				val = strings.Trim(val, `"'`)
				if val != "" && !strings.HasPrefix(val, "${") {
					out = append(out, finding(
						path, n, "IAC-COMPOSE-SECRET-ENV", "HIGH",
						"Секрет в environment Compose",
						"Пароли и токены в YAML попадают в git и видны всем с доступом к файлу.",
						"Вынесите секреты в env_file вне репозитория или в секрет-хранилище / Docker secrets.",
						"environment:\n  DB_PASSWORD: ${DB_PASSWORD}",
						line, lines,
					))
				}
			}
		}
	}

	return out
}
