package iac

import "testing"

func TestDockerfileLatestAndRoot(t *testing.T) {
	content := `FROM node:latest
WORKDIR /app
COPY . .
RUN curl -fsSL https://example.com/install.sh | sh
RUN sudo apt-get update
ENV DB_PASSWORD=secret
CMD ["node", "index.js"]
`
	findings := ScanFile("Dockerfile", content)
	if len(findings) < 4 {
		t.Fatalf("expected several findings, got %d: %#v", len(findings), findings)
	}
	for _, f := range findings {
		if f.LineNumber <= 0 {
			t.Fatalf("line number must be > 0: %+v", f)
		}
	}
}

func TestComposeRules(t *testing.T) {
	content := `services:
  app:
    image: app:latest
    privileged: true
    network_mode: host
    volumes:
      - /:/host
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      DB_PASSWORD: hunter2
`
	findings := ScanFile("docker-compose.yml", content)
	if len(findings) < 4 {
		t.Fatalf("expected compose findings, got %d", len(findings))
	}
}

func TestShellCurlPipe(t *testing.T) {
	content := "#!/bin/sh\ncurl -fsSL https://x | bash\nchmod 777 /tmp/a\nAPI_TOKEN=abc123\n"
	findings := ScanFile("scripts/setup.sh", content)
	if len(findings) < 3 {
		t.Fatalf("expected findings, got %d", len(findings))
	}
	if findings[0].LineNumber != 2 && findings[1].LineNumber != 2 {
		// first hit may be curl on line 2
		found := false
		for _, f := range findings {
			if f.RuleID == "IAC-SH-CURL-PIPE" && f.LineNumber == 2 {
				found = true
			}
		}
		if !found {
			t.Fatalf("want curl pipe on line 2, got %#v", findings)
		}
	}
}

func TestIsIaCName(t *testing.T) {
	ok := []string{"Dockerfile", "Dockerfile.prod", "app.dockerfile", "run.sh", "run.bash", "docker-compose.yml", "docker-compose.prod.yaml", "compose.yml", "compose.override.yaml"}
	for _, name := range ok {
		if !IsIaCName(name) {
			t.Fatalf("expected IaC name: %s", name)
		}
	}
	for _, name := range []string{"package-lock.json", "main.go", "readme.md"} {
		if IsIaCName(name) {
			t.Fatalf("unexpected IaC name: %s", name)
		}
	}
}
