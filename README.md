# SECa (SecAudit Hub)

Локальная и облачная платформа AppSec: SCA (OSV / npm lockfiles), IaC, SAST и полный аудит. JWT в HttpOnly cookie, проекты, история сканов и PDF/Markdown/JSON-отчёты.

## Стек

- Frontend: React, Vite, TypeScript, TanStack Router/Query, Axios, Radix UI, SCSS Modules
- Backend: Go, chi, GORM, PostgreSQL (pgx), JWT HttpOnly cookie, bcrypt
- Deploy: Docker (API + SPA), Neon Postgres, Render

## Локальный запуск

```bash
docker compose -f docker-compose.dev.yml up -d
cd backend && go run ./cmd/server
cd frontend && npm install && npm run dev
```

Или через Makefile: `make up`, затем `make dev`.

- UI: http://localhost:5173
- API: http://localhost:8080/api/health
- Postgres: `localhost:5432`, БД `secaudit`, user/password `postgres`

Vite проксирует `/api` на Go, cookie остаётся на одном origin. `APP_ENV=production` включает `Secure` у cookie.

## Docker (production-like)

```bash
docker build -t seca .
docker run --rm -p 8080:8080 \
  -e APP_ENV=production \
  -e PORT=8080 \
  -e DATABASE_URL='postgres://...' \
  -e JWT_SECRET='long-random-secret' \
  seca
```

Контейнер слушает `0.0.0.0:$PORT`, отдаёт `/api/*` и статику `frontend/dist` (SPA fallback на `index.html`). Для SCA git-clone в образе установлен `git`.

## Render + Neon + GitHub

1. Neon: создайте БД и скопируйте `DATABASE_URL` (`sslmode=require`).
2. Render Web Service: Dockerfile из корня репозитория.
3. Env на Render: `APP_ENV=production`, `DATABASE_URL`, `JWT_SECRET`, `PORT` (Render задаёт сам).
4. GitHub Secret: `RENDER_DEPLOY_HOOK_URL` — Deploy Hook сервиса.
5. CI/CD (`.github/workflows/ci-cd.yml`) на ветке `master`: verify → deploy hook.

См. также `.env.example`.

## Проверки

```bash
cd backend && go test ./... && go vet ./... && go build ./...
cd frontend && npm ci && npm run build && npx tsc --noEmit
```
