# Known Limitations

- The URL engine is transparent local triage, not malware reputation or a safety guarantee.
- The popup implementation cannot intercept every browser or navigation mechanism.
- Chrome popup behavior depends on user activation and browser policy.
- The bundled ad/tracker list is intentionally small and is not comprehensive.
- SQLite is the local implementation; PostgreSQL remains a separate cloud preparation.
- Cloud registration, login, password hashing, tenant authorization, migrations, and deployment are not implemented and do not reuse the local token.
- On Linux, desktop tray integration is not implemented; systemd is the supported background lifecycle mechanism.
- The local API is deliberately inaccessible outside loopback.
