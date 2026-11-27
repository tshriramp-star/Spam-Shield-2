# Spam Shield Guard 2.0

Local-first Chrome MV3 protections with a loopback FastAPI service, SQLite event store, dashboard, and optional Windows user-session tray app.

## What It Does

- Intercepts `window.open()` calls without a current user activation in an extension MAIN-world content script. User-activated calls are passed through. Chrome's own popup blocker remains separate.
- Uses Chrome Declarative Net Request (DNR) to block a compact bundled set of third-party ad/analytics domains in selected request types. Users can add a reviewed HTTPS hosts-file feed; the extension requests permission for that feed host and refreshes daily. Feed size is capped at 250 hostnames.
- Warns on user-clicked links matching local suspicious path/hostname patterns. It does not intercept every redirect, and heuristic lookalikes can be missed or falsely flagged.
- Scans HTTP(S) URLs with transparent local rules. A low score is not a safety verdict. There is no live reputation provider, no remote URL submission, and no claim that unflagged sites are safe.
- Stores event category, reason, action, score, timestamp, and origin only. Query strings and paths are discarded. Events and allowlist are local SQLite data.
- Does not silently change Chrome notification permissions. Use the dashboard/extension link to review Chrome's own notification settings.

## Requirements

- Windows 11 for the tray/startup integration (Python 3.11+).
- Current Google Chrome with Manifest V3 and Developer mode for unpacked testing.
- Python dependencies from `requirements.txt`.

## Windows Setup

1. Extract the project folder to a user-writable location.
2. Open PowerShell in the extracted folder. If local policy prevents running the installer, run `Set-ExecutionPolicy -Scope Process Bypass`, then `./installer/install_windows.ps1`.
3. Sign out and back in, or start the tray app with `.venv\Scripts\python.exe desktop\tray.py`.
4. The local API binds only to `127.0.0.1:8765`. Its generated bearer token is stored in `data\.api-token`; do not share it. The service creates `data\shield.sqlite3` on first run.
5. To remove startup: `.venv\Scripts\python.exe desktop\startup.py --remove`.

The Task Scheduler entry runs in the current user's session. It is not a privileged Windows service, and depends on that user's profile, Python environment, and network stack.

## Chrome Setup

1. In Chrome, open `chrome://extensions` and enable **Developer mode**.
2. Select **Load unpacked** and choose the project's `extension` directory.
3. Open the extension's **Settings & allowlist** page. Paste the token from `data\.api-token` and save it.
4. Open the local dashboard at `http://127.0.0.1:8765/`. In **Settings**, paste the same token to enable event and allowlist access. The status/scan/statistics endpoints are local and do not require a bearer token; event history, allowlist changes, and protection controls do.
5. Optionally add an HTTPS hosts-file URL in extension settings. Review the feed publisher first. Only the feed host permission is requested, and refresh occurs daily.

## Run Locally (Development)

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8765
```

The API token is created on first import/start and written to `data/.api-token`. Override with `SPAM_SHIELD_API_TOKEN` and optionally `SPAM_SHIELD_DATA_DIR` / `SPAM_SHIELD_DB` for managed local deployments. Do not bind the API to a public or LAN interface.

## Tests

```powershell
python -m unittest discover -s backend/tests -v
node --test extension/tests/*.test.cjs
python -m json.tool extension/manifest.json
python -m json.tool extension/rules/blocklist.json
```

For Chrome popup testing, run the service or any harmless local server from the project root, then visit `http://127.0.0.1:8000/testing/popup-test.html` (for example `python -m http.server 8000`). With the unpacked extension enabled, check the automatic timer attempt, repeated dynamic attempts, and user-click button. The extension cannot inject into `file://` pages unless the user separately enables that Chrome setting. Chrome's browser-level popup blocker and extension MAIN-world interception are distinct; confirm behavior in the installed Chrome build before relying on it. The test page only opens `about:blank`.

## API

- `GET /api/status`, `GET /api/statistics`
- `GET /api/events?limit=100` (bearer token)
- `POST /api/events` (bearer token)
- `POST /api/scan/url`
- `GET /api/whitelist`, `POST /api/whitelist`, `DELETE /api/whitelist/{id}` (bearer token)
- `POST /api/control` (bearer token)

Requests are accepted only from loopback clients, are rate limited, and mutations validate their input. A random local API token is generated unless explicitly configured. This is a local personal-use service, not a multi-user authentication boundary against other processes running as the same Windows account.

## Troubleshooting

- **Dashboard says service offline:** confirm the tray icon is present or start `desktop/tray.py`; check that port 8765 is not occupied. This application does not currently support changing its port.
- **Unauthorized API:** copy the complete token from `data/.api-token` into both extension settings and dashboard settings. Keep the token private.
- **Extension does not block a request:** inspect extension errors at `chrome://extensions`; DNR rules apply to third-party requests and only configured domains/resource types. A website allowlist exception can override a block rule.
- **Popup behavior differs:** Chrome popup policy depends on user activation, page context, Chrome version, and native settings. MAIN-world monkey-patching cannot prevent all popup mechanisms, browser UI, redirects, or navigation APIs. Use the included harmless page and verify on the target Chrome version.
- **No blocked-request counts:** Chrome restricts detailed DNR match feedback to debug/unpacked contexts. Production blocked counters can be incomplete; a zero is not proof that no requests were blocked.
- **Feed will not load:** use HTTPS, grant the narrowly scoped host permission in the prompt, check CORS/network access, and verify that the source uses one hostname per line or standard `0.0.0.0 hostname` format.
- **Notifications:** review site entries in Chrome settings. The app deliberately does not modify browser permissions.

## Security Boundaries

This project does not use a commercial or public threat feed, cannot reliably classify every phishing domain, and does not provide AV-grade or enterprise endpoint security. The URL score is transparent rule-based triage. DNR and popup behavior are constrained by Chrome APIs. Use browser updates, Chrome's native protections, and independent verification for sensitive links.

## Advanced URL Scanner V2

The scanner normalizes public HTTP(S) URLs, checks hostname structure, Punycode/homograph indicators, IP addresses, length, encoding anomalies, query parameters, ports, subdomains, brand lookalikes, and shorteners. It never follows redirects or downloads the destination.

Risk categories are `LOW` (0–19), `MODERATE` (20–49), `HIGH` (50–79), and `CRITICAL` (80–100). They are transparent heuristic indicators, not probabilities. A Google threat match raises the result to `MALICIOUS` with at least an 80 score. Strong local indicators remain effective against clean Google responses.

Submitted scan history is stored in SQLite only when enabled. Dashboard and API routes support search, verdict filtering, individual deletion, full clearing, and JSON export. Disabling history stops new records; it does not erase existing records.

## Tracker Protection V2

The extension uses static and dynamic Manifest V3 DNR rules. Static rule 1 covers ad domains and static rule 2 covers known analytics/social/tracker domains. Allowlist rules have higher priority. DNR debug matches are real reports: `tracker_detected`, `tracker_blocked`, or `tracker_allowed` events are sent to the backend. Normal install dashboards may show incomplete counts because Chrome limits detailed match feedback.

## Google Safe Browsing

Set `GOOGLE_SAFE_BROWSING_API_KEY` in `/home/tanish/spam_shield_guard/.env`. The file is ignored by Git and should remain mode `0600`. The backend loads it with `python-dotenv`; the key is never sent to dashboard JavaScript or the Chrome extension.

The scanner combines transparent local heuristics with Google Safe Browsing only when a dashboard or API caller explicitly sets `external_consent=true`. Local checks do not require external consent. Private, loopback, link-local, and internal addresses are rejected before provider lookup.

Possible verdicts:

- `MALICIOUS`: Google reported a supported threat match.
- `SUSPICIOUS`: local heuristics matched, even if Google did not.
- `NO_KNOWN_THREAT_FOUND`: Google returned no match and no local heuristic matched.
- `UNKNOWN`: provider unavailable, consent not granted, missing configuration, or an API failure.

No verdict is a guarantee that a site is safe. Submitted URLs are sent to Google only for explicit external scans or explicit provider testing.

Troubleshooting provider status:

- `DISCONNECTED`: missing key or provider has not completed a successful lookup.
- `CONNECTED`: a real provider lookup succeeded.
- `ERROR`: provider authentication, authorization, rate limit, timeout, network, or service failure.
- Verify the key is enabled for Google Safe Browsing API, not restricted to an incompatible API or origin, and that the project billing/configuration requirements are satisfied.

Restart the backend after `.env` changes:

```bash
systemctl --user restart spam-shield.service
# or, after identifying the project-owned PID
ps -eo pid,cmd | grep '[u]vicorn backend.main:app'
kill PID
.venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8765
```

## Complete Platform Modules

- Advanced URL scanner with explainable risk categories and optional Google Safe Browsing reputation.
- Persistent local scan history with search, filter, delete, clear, and export.
- Manifest V3 tracker and ad DNR protection with Standard, Strict, and Custom modes.
- Popup detected/allowed/blocked event categories and allowlist support.
- Dashboard V3 activity filters, protection counters, account controls, and local record management.
- Separate cloud authentication with Argon2 passwords, HttpOnly/CSRF sessions, PostgreSQL models, Docker, and Alembic migrations.

The local mode remains loopback-only and SQLite-backed. The cloud mode is separate and must not reuse the local bearer token.

See [docs/MASTER_TEST_REPORT.md](docs/MASTER_TEST_REPORT.md), [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md), and [docs/BROWSER_TEST.md](docs/BROWSER_TEST.md).

## Ubuntu Linux Install

```bash
chmod +x installer/install_ubuntu.sh scripts/backup.sh scripts/restore.sh
./installer/install_ubuntu.sh
systemctl --user status spam-shield.service
curl --fail http://127.0.0.1:8765/api/health
```

The service listens only on `127.0.0.1:8765`, stores SQLite in `data/`, and keeps the local bearer token in `data/.api-token` with mode `0600`.

Backup and restore:

```bash
scripts/backup.sh
scripts/restore.sh /absolute/path/to/shield-backup.sqlite3
```

Cloud preparation is isolated under `cloud/`. It does not reuse the local bearer token and does not provision infrastructure.

## Changelog 2.0.0 Repair

- Added persistent, atomic, permission-restricted local API token handling.
- Added `/api/health`, `/api/auth/check`, and authenticated token rotation.
- Added verified dashboard and extension connection states.
- Added SQLite backup support and reliable connection closure.
- Added duplicate-event suppression for identical events within a short window.
- Added Ubuntu systemd user installation and backup/restore scripts.
- Documented separate PostgreSQL/cloud authentication architecture.