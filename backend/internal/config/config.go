package config

import (
	"fmt"
	"os"
	"strings"
)

type Config struct {
	HTTPAddr     string
	DatabaseURL  string
	JWTSecret    string
	Environment  string
	CookieSecure bool
	CookieName   string
	StaticDir    string
}

func Load() (Config, error) {
	env := getenv("APP_ENV", "development")
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dbURL == "" {
		dbURL = "postgres://postgres:postgres@localhost:5432/secaudit?sslmode=disable"
	}

	jwtSecret := getenv("JWT_SECRET", "dev-only-secaudit-secret-change-me")
	cfg := Config{
		HTTPAddr:     resolveHTTPAddr(),
		DatabaseURL:  dbURL,
		JWTSecret:    jwtSecret,
		Environment:  env,
		CookieSecure: env == "production",
		CookieName:   getenv("COOKIE_NAME", "secaudit_session"),
		StaticDir:    getenv("STATIC_DIR", ""),
	}

	if env == "production" {
		if cfg.DatabaseURL == "" || strings.Contains(cfg.DatabaseURL, "localhost") {
			return Config{}, fmt.Errorf("DATABASE_URL must be set to a non-local Postgres URL in production")
		}
		if cfg.JWTSecret == "" || cfg.JWTSecret == "dev-only-secaudit-secret-change-me" {
			return Config{}, fmt.Errorf("JWT_SECRET must be set to a strong secret in production")
		}
	}
	return cfg, nil
}

func resolveHTTPAddr() string {
	if addr := strings.TrimSpace(os.Getenv("HTTP_ADDR")); addr != "" {
		return addr
	}
	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		return ":8080"
	}
	if strings.Contains(port, ":") {
		return port
	}
	return ":" + port
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
