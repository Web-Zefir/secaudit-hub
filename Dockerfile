# --- frontend ---
FROM node:20-alpine AS frontend
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# --- backend ---
FROM golang:1.27-alpine AS backend
WORKDIR /src/backend
RUN apk add --no-cache git ca-certificates
COPY backend/go.mod backend/go.sum ./
RUN go mod download
COPY backend/ ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/secaudit ./cmd/server

# --- runtime ---
FROM alpine:3.21
RUN apk add --no-cache ca-certificates git \
  && adduser -D -H -u 10001 app
WORKDIR /app
COPY --from=backend /out/secaudit /app/secaudit
COPY --from=frontend /src/frontend/dist /app/frontend/dist
ENV APP_ENV=production \
    PORT=8080 \
    STATIC_DIR=/app/frontend/dist
USER app
EXPOSE 8080
CMD ["/app/secaudit"]
