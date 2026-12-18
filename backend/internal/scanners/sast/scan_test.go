package sast

import "testing"

func TestJSAndSecrets(t *testing.T) {
	src := "const password = \"supersecret\";\neval(userInput);\nel.innerHTML = html;\nlocalStorage.setItem(\"token\", jwt);\ndangerouslySetInnerHTML={{ __html: x }}\n"
	f := ScanFile("app.tsx", src, LangJS)
	if len(f) < 5 {
		t.Fatalf("want findings, got %d %#v", len(f), f)
	}
	for _, item := range f {
		if item.LineNumber <= 0 {
			t.Fatalf("line: %+v", item)
		}
		if stringsContainsRawSecret(item.VulnerableLine, "supersecret") {
			t.Fatalf("secret not masked: %s", item.VulnerableLine)
		}
	}
}

func stringsContainsRawSecret(line, secret string) bool {
	return len(secret) > 0 && (len(line) > 0 && (line == secret || (len(line) >= len(secret) && contains(line, secret))))
}

func contains(a, b string) bool {
	return len(b) == 0 || (len(a) >= len(b) && (a == b || len(a) > 0 && indexOf(a, b) >= 0))
}

func indexOf(a, b string) int {
	for i := 0; i+len(b) <= len(a); i++ {
		if a[i:i+len(b)] == b {
			return i
		}
	}
	return -1
}

func TestGoPython(t *testing.T) {
	goSrc := "tls.Config{InsecureSkipVerify: true}\nq := fmt.Sprintf(\"SELECT * FROM t WHERE id=%s\", id)\nhttp.ListenAndServe(\":8080\", nil)\n"
	if n := len(ScanFile("main.go", goSrc, LangGo)); n < 3 {
		t.Fatalf("go findings %d", n)
	}
	py := "eval(code)\npickle.loads(blob)\nsubprocess.run(cmd, shell=True)\nrequests.get(url, verify=False)\n"
	if n := len(ScanFile("app.py", py, LangPython)); n < 4 {
		t.Fatalf("py findings %d", n)
	}
}
