# Defensive Security Audit

Date: 2026-11-27

## Passed controls

- Local API tokens are persistent, restricted to mode 600, and compared with constant-time comparison.
- Local API binds to 127.0.0.1 only.
- `.env` and `.env.*` are ignored and the Google key is backend-only.
- Scanner rejects malformed, private, loopback, link-local, internal, and credential-bearing URLs.
- Scan and event URL data is scoped to origin/host.
- Cloud passwords use Argon2id through Argon2-cffi.
- Cloud sessions use opaque random tokens stored only as SHA-256 hashes.
- Cloud cookies are HttpOnly, SameSite=Lax, Secure in production mode, and paired with a CSRF token for browser mutations.
- Cloud records are queried with user ownership constraints.
- SQLAlchemy parameters prevent direct SQL string interpolation.
- Local and cloud secrets are not included in source archives.

## Findings

- Google live provider result was 403; the dashboard reports ERROR rather than connected.
- Chrome DNR detailed match telemetry may be incomplete outside unpacked/debug mode.
- Cloud account deletion is implemented but audit logging and account recovery are not provisioned.
- The cloud app is prepared but no HTTPS reverse proxy or external secret manager is provisioned by this repository.
- Browser CORS, CSP, and extension real-browser flows require independent browser validation.
- Session cookie logout revocation is implemented; distributed session revocation and refresh rotation require production infrastructure.

## Residual risk

- Local heuristics and third-party reputation results are risk indicators, not guarantees.
- DNR and popup behavior remain constrained by Chrome implementation and user activation rules.
- PostgreSQL deployment, secret rotation, backups, monitoring, and HTTPS need hosting-specific validation.
