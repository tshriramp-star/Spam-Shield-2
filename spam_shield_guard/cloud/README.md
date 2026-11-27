# Cloud Architecture - Separate Deployment

## Local start

This cloud app is separate from the local loopback service:

```bash
export SPAM_SHIELD_ENV=test
export SPAM_SHIELD_SESSION_SECRET='replace-with-at-least-32-random-characters'
export SPAM_SHIELD_DATABASE_URL='sqlite:///./cloud/cloud.sqlite3'
export SPAM_SHIELD_CORS_ORIGINS='http://127.0.0.1:3000'
.venv/bin/python -m uvicorn cloud.app:app --host 127.0.0.1 --port 8001
```

## PostgreSQL migration

```bash
export SPAM_SHIELD_DATABASE_URL='postgresql+psycopg://USER:PASSWORD@HOST:5432/spam_shield'
PYTHONPATH=. .venv/bin/python -m alembic -c cloud/alembic.ini upgrade head
```

## Docker

Docker execution was not available in the workspace. Docker remains prepared in `Dockerfile` and `docker-compose.yml`; run and validate externally:

```bash
cp .env.cloud.example .env.cloud
docker compose --env-file .env.cloud up --build -d
docker compose ps
curl --fail http://127.0.0.1:8000/api/cloud/health
```

# Cloud Architecture - Separate Deployment

The cloud deployment is intentionally separate from the local loopback application.

## Proposed services

- Public FastAPI service behind HTTPS and a managed reverse proxy.
- PostgreSQL for users, settings, allowlists, events, and audit records.
- Public dashboard using separate user login sessions and CSRF protection.
- Manifest V3 extension using short-lived cloud credentials, not the local bearer token.

## Authentication

- Passwords use Argon2id or a similarly strong password KDF.
- Browser sessions use secure, HttpOnly, SameSite cookies.
- Extension credentials use per-user OAuth/device authorization or issued API keys, never the local token.
- Authorization checks tenant ownership on every settings, event, allowlist, and report query.

## Required environment variables

- `SPAM_SHIELD_DATABASE_URL`
- `SPAM_SHIELD_SESSION_SECRET`
- `SPAM_SHIELD_CORS_ORIGINS`
- `SPAM_SHIELD_ENV=production`
- `SPAM_SHIELD_ALLOWED_HOSTS`

## PostgreSQL compatibility

Keep the Store interface as the database boundary. Add a PostgreSQL implementation using SQLAlchemy or asyncpg, migrations through Alembic, and UTC timestamps. Store no global API token; all credentials belong to a user or organization record.

## Operations

- Validate configuration at startup and refuse insecure defaults.
- Use HTTPS exclusively and restrict CORS to exact dashboard origins.
- Add per-user and per-IP rate limits.
- Encrypt secrets in the deployment platform's secret manager.
- Separate database backup, restore, audit, and migration permissions.

This document defines preparation only. No cloud credentials or infrastructure are provisioned by this repository.
