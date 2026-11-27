# Master Test Report

Date: 2026-11-27

| Test category | Result | Evidence |
|---|---|---|
| Backend | PASS | 33 Python unittest cases passed; Python compilation passed. |
| Authentication | PASS | Local bearer auth and isolated cloud Argon2/session tests passed. |
| Tracker protection | PASS (unit/static) | 6 extension tests passed; real stored tracker events verified where available. Chrome live match behavior NOT RUN. |
| Ad blocking | PASS (unit/static) | DNR manifest/rule tests passed; live website compatibility NOT RUN. |
| Popup protection | PASS (unit) | Automatic, repeated, and user-activation harness tests passed; real Chrome behavior NOT RUN. |
| Dashboard | PASS (syntax/static) | Dashboard JavaScript syntax passed; browser navigation/interactions NOT RUN in a shared browser. |
| Chrome extension | PASS (unit/static) | Manifest/rule JSON and 6 Node tests passed; real MV3 installation NOT RUN. |
| Cloud authentication | PASS | Cloud registration, login, logout, password change, deletion, CSRF and cross-user isolation tests passed. |
| Cloud migration | PASS | Alembic initial migration ran against isolated SQLite. PostgreSQL runtime migration NOT RUN. |
| Docker build | NOT RUN | Docker executable is unavailable in this environment. |
| Browser end-to-end | NOT RUN | No browser page was shared and Chrome automation was unavailable. |
| Security audit | PASS (review) | Automated static review plus architecture review passed; unresolved dependency/browser/cloud runtime risks documented. |

## Known limitations

- No claim is made that real Chrome DNR matches, popup behavior, or normal-website compatibility were verified in a browser.
- Google Safe Browsing live lookup returned 403 in this environment and is marked ERROR/UNKNOWN.
- Docker/PostgreSQL runtime is prepared but not deployed or exercised against PostgreSQL.
- Cloud app uses SQLAlchemy and Alembic but requires production HTTPS and secret infrastructure outside this repository.
