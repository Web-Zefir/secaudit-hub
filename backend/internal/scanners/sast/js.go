package sast

import (
	"regexp"
	"strings"
)

var (
	reEval       = regexp.MustCompile(`(?i)\beval\s*\(`)
	reNewFunc    = regexp.MustCompile(`(?i)\bnew\s+Function\s*\(`)
	reDangerHTML = regexp.MustCompile(`(?i)dangerouslySetInnerHTML`)
	reInnerHTML  = regexp.MustCompile(`(?i)\.innerHTML\s*=`)
	reLocalStore = regexp.MustCompile(`(?i)(localStorage|sessionStorage)\.(setItem|set)\s*\([^)]*(password|token|secret|api[_-]?key)`)
	reRejectAuth = regexp.MustCompile(`(?i)rejectUnauthorized\s*:\s*false`)
)

func scanJS(path string, lines []string) []Finding {
	out := make([]Finding, 0)
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		n := i + 1
		if reEval.MatchString(line) {
			out = append(out, finding(path, n, "SAST-JS-EVAL", "HIGH", "JS/TS",
				"Использование eval()",
				"eval исполняет произвольную строку и открывает XSS/RCE при загрязнении входа.",
				"Избегайте eval; парсите данные через JSON.parse или безопасные API.",
				`const data = JSON.parse(input);`,
				line, lines))
		}
		if reNewFunc.MatchString(line) {
			out = append(out, finding(path, n, "SAST-JS-FUNCTION", "HIGH", "JS/TS",
				"new Function() с динамическим кодом",
				"new Function эквивалентен eval и опасен для недоверенного ввода.",
				"Не создавайте функции из строк; используйте обычные функции и валидацию.",
				`function handle(data) { /* явная логика */ }`,
				line, lines))
		}
		if reDangerHTML.MatchString(line) {
			out = append(out, finding(path, n, "SAST-JS-DANGHTML", "HIGH", "JS/TS",
				"dangerouslySetInnerHTML",
				"Вставка HTML без санитизации приводит к XSS.",
				"Рендерите текст через React children или санитизируйте HTML проверенной библиотекой.",
				`<div>{safeText}</div>`,
				line, lines))
		}
		if reInnerHTML.MatchString(line) {
			out = append(out, finding(path, n, "SAST-JS-INNERHTML", "HIGH", "JS/TS",
				"Присвоение innerHTML",
				"innerHTML с недоверенными данными — классический XSS.",
				"Используйте textContent или DOM API без HTML-разметки.",
				`el.textContent = userInput;`,
				line, lines))
		}
		if reLocalStore.MatchString(line) {
			out = append(out, finding(path, n, "SAST-JS-STORAGE", "MEDIUM", "JS/TS",
				"Секрет в localStorage/sessionStorage",
				"Токены в Web Storage доступны любому XSS-скрипту на странице.",
				"Храните сессию в HttpOnly cookie; не кладите пароли/токены в Storage.",
				`// session via HttpOnly cookie`,
				line, lines))
		}
		if reRejectAuth.MatchString(line) {
			out = append(out, finding(path, n, "SAST-JS-TLS", "HIGH", "JS/TS",
				"rejectUnauthorized: false",
				"Отключение проверки TLS-сертификата открывает MITM.",
				"Включите проверку сертификатов; добавьте корпоративный CA при необходимости.",
				`rejectUnauthorized: true`,
				line, lines))
		}
	}
	return out
}
