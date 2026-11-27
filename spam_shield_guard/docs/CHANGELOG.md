# Changelog

## Master platform update

- Added search/filter/delete/clear security event APIs and SQLite migration fields.
- Added tracker detected/blocked/allowed event categories and top-domain aggregation.
- Added ad detected/blocked event categories and Standard/Strict/Custom protection mode persistence.
- Added popup detected/allowed/blocked event recording with per-site allowlist support.
- Upgraded Dashboard V3 with module counters, filters, confirmations, account controls, and scan history export.
- Added separate SQLAlchemy/Argon2/HttpOnly-session cloud authentication with user isolation.
- Added cloud password change, account deletion, allowlist, and scan history APIs.
- Added Docker, Docker Compose, PostgreSQL environment template, and Alembic migration scaffold.
- Added master test, browser, security audit, and verification documentation.
