# SecAudit Hub

Локальная платформа AppSec. Работают HttpOnly-аутентификация, проекты и модуль SAST: вставленный код и shallow-clone публичного Git.

## Стек

- Frontend: React, Vite, TypeScript, TanStack Router, TanStack Query, Axios, Radix UI, SCSS Modules
- Backend: Go, chi, GORM, PostgreSQL через драйвер pgx, JWT в HttpOnly cookie, bcrypt
- SAST: правила CWE/OWASP по своему коду или публичному Git-репозиторию

## Запуск

```bash
docker compose -f docker-compose.dev.yml up -d
cd backend && go run ./cmd/server
cd frontend && npm install && npm run dev
```

Или через Makefile: `make up`, затем `make dev`.

- Интерфейс: http://localhost:5173
- API: http://localhost:8080/api/health
- Postgres: `localhost:5432`, база `secaudit`, пользователь и пароль `postgres`

Регистрация и вход идут через `/api/auth/register` и `/api/auth/login`. JWT не попадает в `localStorage` или `sessionStorage`: сервер кладёт его в cookie `secaudit_session` (`HttpOnly`, `SameSite=Strict`). Vite проксирует `/api` на Go, поэтому cookie остаётся на одном origin.

`APP_ENV=production` включает `Secure` у cookie. Для локальной разработки флаг выключен.

Перед первым коммитом из корня репозитория один раз выполните `npx husky`, чтобы Git начал вызывать `.husky/pre-commit`.

## Проверки

```bash
cd backend && go test ./... && go build ./...
cd frontend && npm run build
```
