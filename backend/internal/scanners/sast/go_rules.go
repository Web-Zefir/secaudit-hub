package sast

import (
	"regexp"
	"strings"
)

var (
	reSkipVerify = regexp.MustCompile(`(?i)InsecureSkipVerify\s*:\s*true`)
	reSQLSprintf = regexp.MustCompile(`(?i)fmt\.Sprintf\s*\([^)]*\b(SELECT|INSERT|UPDATE|DELETE)\b`)
	reExecCmd    = regexp.MustCompile(`(?i)exec\.Command\s*\([^)]*\+`)
	reListenPlain = regexp.MustCompile(`(?i)http\.ListenAndServe\s*\(`)
)

func scanGo(path string, lines []string) []Finding {
	out := make([]Finding, 0)
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		n := i + 1
		if reSkipVerify.MatchString(line) {
			out = append(out, finding(path, n, "SAST-GO-TLS", "HIGH", "Go",
				"InsecureSkipVerify: true",
				"Отключённая проверка TLS делает соединение уязвимым к MITM.",
				"Уберите InsecureSkipVerify или ограничьте его тестовым окружением.",
				`TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}`,
				line, lines))
		}
		if reSQLSprintf.MatchString(line) {
			out = append(out, finding(path, n, "SAST-GO-SQL", "HIGH", "Go",
				"SQL через fmt.Sprintf",
				"Конкатенация SQL со строками приводит к SQL-инъекции.",
				"Используйте параметризованные запросы (?, $1) через database/sql или ORM.",
				`db.QueryContext(ctx, "SELECT id FROM users WHERE email = $1", email)`,
				line, lines))
		}
		if reExecCmd.MatchString(line) {
			out = append(out, finding(path, n, "SAST-GO-EXEC", "HIGH", "Go",
				"exec.Command с конкатенацией",
				"Сборка команды через + с пользовательским вводом рискует command injection.",
				"Передавайте аргументы отдельным списком без shell; валидируйте вход.",
				`exec.CommandContext(ctx, "git", "status", "--", path)`,
				line, lines))
		}
		if reListenPlain.MatchString(line) {
			out = append(out, finding(path, n, "SAST-GO-TIMEOUT", "LOW", "Go",
				"http.ListenAndServe без таймаутов",
				"Сервер без Read/WriteTimeout уязвим к медленным клиентам (slowloris).",
				"Создайте http.Server с явными таймаутами.",
				`&http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second}`,
				line, lines))
		}
	}
	return out
}
