# Browser End-to-End Test Instructions

## Prerequisites

1. Start the local API with the project virtual environment.
2. Load the `extension/` directory in Chrome using Developer mode.
3. Paste the local token from `data/.api-token` into extension Settings and dashboard Settings.
4. Use only `http://127.0.0.1:8000/testing/popup-test.html` or another harmless local test page.

## Popup protection

- Confirm a script-generated popup is blocked and `popup_blocked` appears in real event history.
- Confirm a user-clicked popup opens and `popup_allowed` appears.
- Confirm repeated attempts produce `popup_detected` plus appropriate allowed or blocked events.
- Test an allowed host in extension settings.

## Tracker and ad blocking

- Open Chrome DevTools and confirm known test domains are matched only when third-party.
- Confirm allowlist precedence for a test host.
- Confirm the dashboard shows real DNR debug events when available.
- Do not infer actual block counts from unit tests or static rule presence.

## Dashboard

- Verify service, authentication, scanner, and reputation states.
- Search/filter/delete/clear event history.
- Search/filter/delete/clear scan history.
- Toggle protection and protection mode.
- Export an actual report and inspect the JSON.

## Record result

Use PASS only when the browser behavior was observed. Record NOT RUN where Chrome or the shared browser page is unavailable.
