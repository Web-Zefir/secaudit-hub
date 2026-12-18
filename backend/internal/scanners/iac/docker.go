package iac

import (
	"regexp"
	"strings"
)

var (
	reFromLatest   = regexp.MustCompile(`(?i)^\s*FROM\s+(\S+)`)
	reUser         = regexp.MustCompile(`(?i)^\s*USER\s+(\S+)`)
	rePrivileged   = regexp.MustCompile(`(?i)--privileged\b`)
	reCurlPipe     = regexp.MustCompile(`(?i)(curl|wget)\b[^|\n]*\|\s*(ba)?sh\b`)
	reChmod777     = regexp.MustCompile(`(?i)\bchmod\s+(?:-R\s+)?777\b`)
	reAddRemote    = regexp.MustCompile(`(?i)^\s*ADD\s+(https?://\S+)`)
	reSecretEnv = regexp.MustCompile(`(?i)^\s*(?:ENV|ARG)\s+([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY)[A-Z0-9_]*)\s*=`)
	reSudo      = regexp.MustCompile(`(?i)\bsudo\b`)
)

func scanDockerfile(path, content string) []Finding {
	lines := linesOf(content)
	out := make([]Finding, 0)
	hasUser := false
	hasNonRootUser := false

	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n := i + 1

		if m := reFromLatest.FindStringSubmatch(line); len(m) == 2 {
			img := m[1]
			base := img
			if at := strings.Index(img, "@"); at >= 0 {
				base = img[:at]
			}
			if strings.HasSuffix(strings.ToLower(base), ":latest") || !strings.Contains(base, ":") {
				out = append(out, finding(
					path, n, "IAC-DOCKER-LATEST", "HIGH",
					"Образ без закреплённой версии (:latest)",
					"Тег latest или отсутствие тега делает сборку невоспроизводимой и может подтянуть уязвимый образ без предупреждения.",
					"Укажите конкретный тег или digest образа, например node:20.11.1-alpine или image@sha256:…",
					"FROM node:20.11.1-alpine",
					line, lines,
				))
			}
		}

		if m := reUser.FindStringSubmatch(line); len(m) == 2 {
			hasUser = true
			user := strings.Trim(m[1], `"'`)
			if user == "0" || strings.EqualFold(user, "root") {
				out = append(out, finding(
					path, n, "IAC-DOCKER-ROOT", "HIGH",
					"Контейнер запускается от root",
					"USER root повышает ущерб при компрометации процесса в контейнере.",
					"Создайте непривилегированного пользователя и укажите USER nonroot (или числовой UID ≠ 0).",
					"USER nonroot",
					line, lines,
				))
			} else {
				hasNonRootUser = true
			}
		}

		if rePrivileged.MatchString(line) {
			out = append(out, finding(
				path, n, "IAC-DOCKER-PRIVILEGED", "CRITICAL",
				"Использование --privileged",
				"Флаг --privileged снимает изоляцию контейнера и почти эквивалентен правам хоста.",
				"Уберите --privileged. Назначьте только необходимые capabilities через --cap-add.",
				"# без --privileged; при необходимости: --cap-add=NET_BIND_SERVICE",
				line, lines,
			))
		}

		if reCurlPipe.MatchString(line) {
			out = append(out, finding(
				path, n, "IAC-DOCKER-CURL-SH", "HIGH",
				"Установка через curl|sh / wget|sh",
				"Конвейер загрузки в shell выполняет удалённый код без проверки целостности.",
				"Скачайте артефакт, проверьте checksum/подпись, затем установите из локального файла.",
				"RUN curl -fsSL -o /tmp/tool.tgz https://example.com/tool.tgz \\\n && echo '<sha256>  /tmp/tool.tgz' | sha256sum -c - \\\n && tar -xzf /tmp/tool.tgz -C /usr/local",
				line, lines,
			))
		}

		if reChmod777.MatchString(line) {
			out = append(out, finding(
				path, n, "IAC-DOCKER-CHMOD777", "HIGH",
				"chmod 777 в Dockerfile",
				"Права 777 дают запись всем пользователям и расширяют поверхность атаки.",
				"Назначьте минимальные права (например 755 или 640) и нужного владельца через chown.",
				"RUN chmod 755 /app/bin/server",
				line, lines,
			))
		}

		if m := reAddRemote.FindStringSubmatch(line); len(m) == 2 {
			out = append(out, finding(
				path, n, "IAC-DOCKER-ADD-REMOTE", "MEDIUM",
				"ADD с удалённым URL",
				"ADD по HTTP(S) менее предсказуем, чем COPY: возможны сюрпризы с распаковкой и источником.",
				"Скачайте файл отдельно с проверкой checksum и используйте COPY локального артефакта.",
				"COPY tool.tgz /tmp/tool.tgz",
				line, lines,
			))
		}

		if m := reSecretEnv.FindStringSubmatch(line); len(m) == 2 {
			out = append(out, finding(
				path, n, "IAC-DOCKER-SECRET-ENV", "HIGH",
				"Секрет в ENV/ARG образа",
				"Значения ENV/ARG попадают в слои образа и историю сборки — секреты легко извлечь.",
				"Передавайте секреты через BuildKit secret mounts или runtime env из секрет-хранилища, не через Dockerfile.",
				"# RUN --mount=type=secret,id=npmrc …",
				line, lines,
			))
		}

		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(line)), "RUN") && reSudo.MatchString(line) {
			out = append(out, finding(
				path, n, "IAC-DOCKER-SUDO", "MEDIUM",
				"sudo внутри Dockerfile",
				"sudo в образе обычно лишний и расширяет поверхность атаки; сборка уже идёт от root.",
				"Уберите sudo из RUN и выполняйте команды напрямую; для runtime используйте USER nonroot.",
				"RUN apt-get update && apt-get install -y curl",
				line, lines,
			))
		}
	}

	if !hasUser && !hasNonRootUser {
		out = append(out, finding(
			path, len(lines), "IAC-DOCKER-NO-USER", "MEDIUM",
			"Не указан USER — по умолчанию root",
			"Без директивы USER процесс в контейнере обычно работает от root.",
			"Добавьте непривилегированного пользователя и директиву USER перед ENTRYPOINT/CMD.",
			"RUN useradd -r -u 10001 appuser\nUSER appuser",
			"# USER не задан", lines,
		))
	}

	return out
}
