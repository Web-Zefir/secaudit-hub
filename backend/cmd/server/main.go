package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"secaudit/internal/config"
	"secaudit/internal/database"
	"secaudit/internal/handlers"
	"secaudit/internal/repository"
	"secaudit/internal/service"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	db, err := database.Open(cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	if err := database.Migrate(db); err != nil {
		log.Fatalf("migrate: %v", err)
	}

	users := repository.NewUserRepo(db)
	projects := repository.NewProjectRepo(db)
	scans := repository.NewScanRepo(db)
	findings := repository.NewFindingRepo(db)

	api := handlers.NewRouter(handlers.Deps{
		Config:    cfg,
		DB:        db,
		Auth:      service.NewAuthService(users),
		Projects:  service.NewProjectService(projects),
		Scans:     service.NewScanService(projects, scans, findings),
		Dashboard: service.NewDashboardService(projects, findings),
	})

	handler := http.Handler(api)
	if static := strings.TrimSpace(cfg.StaticDir); static != "" {
		handler = withSPA(api, static)
	}

	server := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	go func() {
		log.Printf("secaudit api listening on %s", cfg.HTTPAddr)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Printf("shutdown: %v", err)
	}
}

// withSPA serves the Vite build for non-API routes and falls back to index.html.
func withSPA(api http.Handler, staticDir string) http.Handler {
	root := filepath.Clean(staticDir)
	fileServer := http.FileServer(http.Dir(root))
	index := filepath.Join(root, "index.html")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
			api.ServeHTTP(w, r)
			return
		}
		rel := strings.TrimPrefix(filepath.Clean(r.URL.Path), string(filepath.Separator))
		target := filepath.Join(root, rel)
		if !strings.HasPrefix(target, root+string(filepath.Separator)) && target != root {
			http.ServeFile(w, r, index)
			return
		}
		if info, err := os.Stat(target); err == nil && !info.IsDir() {
			fileServer.ServeHTTP(w, r)
			return
		}
		http.ServeFile(w, r, index)
	})
}
