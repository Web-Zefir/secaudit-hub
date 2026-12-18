package iac

import (
	"regexp"
	"strings"
)

var (
	reShellCurlPipe      = regexp.MustCompile(`(?i)(curl|wget)\b[^|\n]*\|\s*(ba)?sh\b`)
	reShellChmod777      = regexp.MustCompile(`(?i)\bchmod\s+(?:-R\s+)?777\b`)
	reShellEval          = regexp.MustCompile(`(?i)\beval\s+["']?\$`)
	reShellRmRoot        = regexp.MustCompile(`(?i)\brm\s+(-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*)\s+/(?:\s|$)`)
	reShellCurlInsecure  = regexp.MustCompile(`(?i)\bcurl\b[^\n]*\s(-k|--insecure)\b`)
	reShellWorldWritable = regexp.MustCompile(`(?i)\bchmod\s+(?:-R\s+)?a\+w\b`)
	reShellSetE          = regexp.MustCompile(`(?i)\bset\s+(?:-[a-z]*e[a-z]*\b|--errexit\b)`)
	reShellSecretAssign  = regexp.MustCompile(`(?i)^\s*(?:export\s+)?([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)[A-Z0-9_]*)\s*=\s*['\"]?[^'\"\s]+`)
)

func scanShell(path, content string) []Finding {
	lines := linesOf(content)
	out := make([]Finding, 0)
	hasStrictMode := false

	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n := i + 1

		if reShellSetE.MatchString(line) {
			hasStrictMode = true
		}

		if reShellCurlPipe.MatchString(line) {
			out = append(out, finding(
				path, n, "IAC-SH-CURL-PIPE", "HIGH",
				"Загрузка и исполнение через pipe в shell",
				"Конструкция curl|sh / wget|bash выполняет удалённый код без проверки целостности.",
				"Скачайте скрипт, проверьте checksum/подпись, затем запускайте локальную копию.",
				"curl -fsSL -o install.sh https://example.com/install.sh\nsha256sum -c checksums.txt\nsh install.sh",
				line, lines,
			))
		}

		if reShellChmod777.MatchString(line) || reShellWorldWritable.MatchString(line) {
			out = append(out, finding(
				path, n, "IAC-SH-CHMOD777", "HIGH",
				"Слишком открытые права (chmod 777 / a+w)",
				"Мировые права на запись позволяют любому пользователю менять файл и подставлять код.",
				"Используйте минимально необходимые права (755, 640) и корректного владельца.",
				"chmod 755 ./bin/tool",
				line, lines,
			))
		}

		if reShellEval.MatchString(line) {
			out = append(out, finding(
				path, n, "IAC-SH-EVAL", "MEDIUM",
				"eval с подстановкой переменных",
				"eval расширяет и исполняет произвольную строку — риск инъекции команд при загрязнении переменных.",
				"Избегайте eval; вызывайте команды напрямую или через массивы аргументов.",
				`cmd=(docker compose up -d)
"${cmd[@]}"`,
				line, lines,
			))
		}

		if reShellRmRoot.MatchString(line) {
			out = append(out, finding(
				path, n, "IAC-SH-RM-ROOT", "CRITICAL",
				"Опасное удаление от корня ФС",
				"rm -rf / (и сходные формы) уничтожают данные хоста/контейнера.",
				"Удаляйте только конкретный каталог приложения; никогда не передавайте / как цель.",
				"rm -rf /var/app/tmp/*",
				line, lines,
			))
		}

		if reShellCurlInsecure.MatchString(line) {
			out = append(out, finding(
				path, n, "IAC-SH-CURL-INSECURE", "MEDIUM",
				"curl с отключённой проверкой TLS (-k/--insecure)",
				"Отключение проверки сертификата открывает путь к MITM и подмене загружаемых артефактов.",
				"Уберите -k/--insecure; при необходимости добавьте корпоративный CA в trust store.",
				"curl -fsSL https://example.com/file.tgz -o file.tgz",
				line, lines,
			))
		}

		if reShellSecretAssign.MatchString(line) {
			out = append(out, finding(
				path, n, "IAC-SH-SECRET", "HIGH",
				"Секрет захардкожен в скрипте",
				"Пароли и токены в .sh попадают в git и историю процессов.",
				"Читайте секреты из окружения или секрет-хранилища: DB_PASSWORD=\"${DB_PASSWORD}\".",
				`DB_PASSWORD="${DB_PASSWORD:?set DB_PASSWORD}"`,
				line, lines,
			))
		}
	}

	if !hasStrictMode && len(lines) > 1 {
		out = append(out, finding(
			path, 1, "IAC-SH-NO-STRICT", "LOW",
			"Нет set -e / set -euo pipefail",
			"Без строгого режима ошибки команд могут остаться незамеченными и продолжить выполнение опасных шагов.",
			"В начале скрипта (после shebang) добавьте: set -euo pipefail",
			"#!/usr/bin/env bash\nset -euo pipefail",
			lines[0], lines,
		))
	}

	return out
}
