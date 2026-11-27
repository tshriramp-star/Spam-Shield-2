# Verification Record

Date: 2026-11-27

## Executed successfully

- 29 Python unittest cases passed after advanced scanner and tracker V2 integration.
- 6 Node extension tests passed.
- Python byte-compilation passed.
- Extension manifest and rule JSON parsed successfully.
- Linux shell script syntax passed.
- Live `/api/health` returned service and database healthy.
- Live `/api/auth/check` returned 200 with the stored bearer token and 401 with an invalid token.
- Live allowlist POST returned 201 and DELETE returned 200.
- SQLite backup script created a restorable SQLite backup.

## Safe Browsing live verification

- `.env` was loaded by the backend and the file mode is `0600`.
- Mocked malicious, no-match, timeout, invalid JSON, invalid key, rate-limit, cache, and hybrid verdict tests passed.
- A real Google provider health lookup was executed. It returned HTTP 403 and correctly displayed `ERROR` / `UNKNOWN`; it was not claimed as connected.
- A consented `https://example.org` lookup returned `UNKNOWN` because the provider lookup failed, not `NO_KNOWN_THREAT_FOUND`.
- `http://127.0.0.1:8000/test` returned HTTP 422 and was not sent to Google.

## Advanced scanner V2 live verification

- Live health endpoint returned OK and SQLite reachable.
- Live suspicious URL analysis returned `SUSPICIOUS`, `75`, and `HIGH` with external lookup not requested.
- Authenticated scan-history listing returned a persistent SQLite entry.
- Live tracker summary returned real stored events; normal Chrome installs may provide incomplete DNR debug telemetry.

## Not verified in this workspace

- Chrome MV3 popup behavior in a real browser profile.
- Chrome user-activation behavior across Chrome versions.
- systemd `--user` installation against the user's actual login manager.
- Real-world ad/tracker DNR matches beyond bundled rule syntax and local tests.
- Cloud deployment or PostgreSQL implementation.
