package sca

import "testing"

func TestScoreCVSSv3Critical(t *testing.T) {
	score, ok := scoreCVSSv3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	if !ok || score != 9.8 {
		t.Fatalf("got %v ok=%v", score, ok)
	}
}

func TestParseCVSSNumeric(t *testing.T) {
	got := parseCVSSScore("7.2")
	if got == nil || *got != 7.2 {
		t.Fatalf("got %#v", got)
	}
}

func TestValidateGitURLRejectsLocal(t *testing.T) {
	for _, raw := range []string{
		"http://github.com/a/b",
		"https://user:token@github.com/a/b",
		"https://127.0.0.1/a/b",
		"https://localhost/a/b.git",
		"file:///tmp/repo",
	} {
		if err := ValidateGitURL(raw); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}
