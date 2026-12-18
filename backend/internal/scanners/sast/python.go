package sast

import (
	"regexp"
	"strings"
)

var (
	rePyEval     = regexp.MustCompile(`(?i)\beval\s*\(`)
	rePyExec     = regexp.MustCompile(`(?i)\bexec\s*\(`)
	rePickle     = regexp.MustCompile(`(?i)\bpickle\.loads\s*\(`)
	reShellTrue  = regexp.MustCompile(`(?i)subprocess\.(?:run|Popen|call|check_output)\s*\([^)]*shell\s*=\s*True`)
	reVerifyFalse = regexp.MustCompile(`(?i)\bverify\s*=\s*False\b`)
)

func scanPython(path string, lines []string) []Finding {
	out := make([]Finding, 0)
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n := i + 1
		if rePyEval.MatchString(line) {
			out = append(out, finding(path, n, "SAST-PY-EVAL", "HIGH", "Python",
				"Использование eval()",
				"eval исполняет произвольный код Python.",
				"Не используйте eval на внешнем вводе; применяйте ast.literal_eval для литералов.",
				`data = ast.literal_eval(text)`,
				line, lines))
		}
		if rePyExec.MatchString(line) {
			out = append(out, finding(path, n, "SAST-PY-EXEC", "HIGH", "Python",
				"Использование exec()",
				"exec выполняет произвольный код и опасен для недоверенных данных.",
				"Замените exec явной логикой или безопасным DSL.",
				`# явная обработка без exec`,
				line, lines))
		}
		if rePickle.MatchString(line) {
			out = append(out, finding(path, n, "SAST-PY-PICKLE", "CRITICAL", "Python",
				"pickle.loads на недоверенных данных",
				"pickle может исполнять код при десериализации.",
				"Используйте JSON/msgpack; никогда не unpickle данные извне.",
				`data = json.loads(raw)`,
				line, lines))
		}
		if reShellTrue.MatchString(line) {
			out = append(out, finding(path, n, "SAST-PY-SHELL", "HIGH", "Python",
				"subprocess с shell=True",
				"shell=True открывает command injection при подстановке строк.",
				"Вызывайте subprocess со списком аргументов и shell=False.",
				`subprocess.run(["ls", "-la", path], check=True)`,
				line, lines))
		}
		if reVerifyFalse.MatchString(line) {
			out = append(out, finding(path, n, "SAST-PY-TLS", "HIGH", "Python",
				"verify=False в HTTP-запросе",
				"Отключение проверки TLS делает запрос уязвимым к MITM.",
				"Уберите verify=False; при необходимости укажите путь к CA.",
				`requests.get(url, timeout=30)`,
				line, lines))
		}
	}
	return out
}
