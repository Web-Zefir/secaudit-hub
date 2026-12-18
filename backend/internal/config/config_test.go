package config

import "testing"

func TestResolveHTTPAddrPort(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("HTTP_ADDR", "")
	t.Setenv("PORT", "3456")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("JWT_SECRET", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HTTPAddr != ":3456" {
		t.Fatalf("got %q", cfg.HTTPAddr)
	}
}

func TestProductionRequiresSecrets(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("DATABASE_URL", "postgres://u:p@localhost/db")
	t.Setenv("JWT_SECRET", "dev-only-secaudit-secret-change-me")
	if _, err := Load(); err == nil {
		t.Fatal("expected error for local DATABASE_URL / weak JWT")
	}
	t.Setenv("DATABASE_URL", "postgres://u:p@ep-xxx.neon.tech/neondb?sslmode=require")
	t.Setenv("JWT_SECRET", "prod-secret-value-32chars-min!!")
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
}
