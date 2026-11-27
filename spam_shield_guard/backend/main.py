from __future__ import annotations

import hmac
import os
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator
from dotenv import load_dotenv

from backend.database.store import Store
from backend.security.engine import analyze_url, scan_hybrid, validate_scan_url
from backend.security.safe_browsing import SafeBrowsingProvider


ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env", override=False)
DATA_DIR = Path(os.environ.get("SPAM_SHIELD_DATA_DIR", str(ROOT / "data")))
DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
try:
    DATA_DIR.chmod(0o700)
except OSError:
    pass
DB_PATH = os.environ.get("SPAM_SHIELD_DB", str(DATA_DIR / "shield.sqlite3"))
TOKEN_PATH = DATA_DIR / ".api-token"


def _persist_token(token: str) -> None:
    temporary = TOKEN_PATH.with_suffix(".tmp")
    temporary.write_text(token + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, TOKEN_PATH)
    os.chmod(TOKEN_PATH, 0o600)


def load_token() -> str:
    configured = os.environ.get("SPAM_SHIELD_API_TOKEN")
    if configured:
        token = configured.strip()
        if len(token) < 32:
            raise RuntimeError("SPAM_SHIELD_API_TOKEN must contain at least 32 characters")
        _persist_token(token)
        return token
    try:
        token = TOKEN_PATH.read_text(encoding="utf-8").strip()
        if len(token) >= 32 and not any(char.isspace() for char in token):
            os.chmod(TOKEN_PATH, 0o600)
            return token
    except (FileNotFoundError, OSError, UnicodeDecodeError):
        pass
    token = secrets.token_urlsafe(48)
    _persist_token(token)
    return token


API_TOKEN = load_token()
store = Store(DB_PATH)
safe_browsing = SafeBrowsingProvider(os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip())
app = FastAPI(title="Spam Shield Guard", version="2.0.0", docs_url=None, redoc_url=None)
request_times: dict[str, deque[float]] = defaultdict(deque)
ALLOWED_CATEGORIES = {"popup_blocked", "popup_detected", "popup_allowed", "ad_detected", "ad_blocked", "tracker_detected", "tracker_blocked", "tracker_allowed", "suspicious_url", "redirect_warning", "scan"}


@app.middleware("http")
async def local_rate_limit(request: Request, call_next):
    client = request.client.host if request.client else ""
    if client not in {"127.0.0.1", "::1", "testclient"}:
        return Response("Local connections only", status_code=403)
    now = time.monotonic()
    bucket = request_times[client]
    while bucket and now - bucket[0] > 60:
        bucket.popleft()
    if len(bucket) >= 120:
        return Response("Rate limit exceeded", status_code=429)
    bucket.append(now)
    return await call_next(request)


def require_token(authorization: str | None = Header(default=None)):
    supplied = authorization.removeprefix("Bearer ") if authorization else ""
    if not hmac.compare_digest(supplied.encode(), API_TOKEN.encode()):
        raise HTTPException(status_code=401, detail="A valid local API token is required.")


class ScanInput(BaseModel):
    url: str = Field(min_length=8, max_length=2048)
    external_consent: bool = False


class EventInput(BaseModel):
    category: str
    url: str | None = Field(default=None, max_length=2048)
    risk_score: int = Field(default=0, ge=0, le=100)
    reason: str = Field(min_length=1, max_length=500)
    action: str = Field(default="", max_length=200)
    source: str = Field(default="extension", max_length=40)
    rule_id: int | None = Field(default=None, ge=1)
    severity: str = Field(default="info", max_length=20)
    site_origin: str | None = Field(default=None, max_length=2048)

    @field_validator("severity")
    @classmethod
    def valid_severity(cls, value: str):
        normalized = value.lower()
        if normalized not in {"info", "low", "medium", "high", "critical"}:
            raise ValueError("Unsupported severity")
        return normalized

    @field_validator("category")
    @classmethod
    def valid_category(cls, value: str):
        if value not in ALLOWED_CATEGORIES:
            raise ValueError("Unsupported event category")
        return value


class WhitelistInput(BaseModel):
    host: str = Field(min_length=3, max_length=253)

    @field_validator("host")
    @classmethod
    def valid_host(cls, value: str):
        normalized = value.strip().rstrip(".").encode("idna").decode("ascii").lower()
        if "://" in normalized or "/" in normalized or "@" in normalized or "." not in normalized:
            raise ValueError("Enter a hostname only, such as example.org")
        labels = normalized.split(".")
        if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
               or not all(char.isalnum() or char == "-" for char in label) for label in labels):
            raise ValueError("Invalid hostname")
        return normalized


class ControlInput(BaseModel):
    enabled: bool


class ScanHistoryControlInput(BaseModel):
    enabled: bool


class ProtectionModeInput(BaseModel):
    mode: str


@app.get("/api/status")
def status():
    return {"service": "running", "protection_enabled": store.protection_enabled(),
            "database": "sqlite", "reputation_source": "local transparent heuristics only",
            "safe_verdict_available": False}


@app.get("/api/health")
def health():
    store.health_check()
    return {"status": "ok", "database": "reachable", "service": "running"}


@app.get("/api/auth/check", dependencies=[Depends(require_token)])
def auth_check():
    return {"authenticated": True, "auth_mode": "local_bearer_token"}


@app.post("/api/auth/rotate", dependencies=[Depends(require_token)])
def rotate_token():
    global API_TOKEN
    replacement = secrets.token_urlsafe(48)
    _persist_token(replacement)
    API_TOKEN = replacement
    return {"rotated": True, "message": "Update clients with the new token from data/.api-token."}


@app.get("/api/statistics")
def statistics():
    return store.statistics()


@app.get("/api/tracker/statistics")
def tracker_statistics():
    return store.tracker_statistics()


@app.get("/api/events", dependencies=[Depends(require_token)])
def events(limit: int = 100, category: str = "", severity: str = "", q: str = "", date_from: str = "", date_to: str = ""):
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 500")
    return {"events": store.events_filtered(limit, category, severity, q, date_from, date_to)}


@app.delete("/api/events/{row_id}", dependencies=[Depends(require_token)])
def delete_event(row_id: int):
    if row_id <= 0 or not store.delete_event(row_id):
        raise HTTPException(status_code=404, detail="Security event not found")
    return {"deleted": True}


@app.delete("/api/events", dependencies=[Depends(require_token)])
def clear_events():
    return {"deleted_count": store.clear_events()}


@app.post("/api/events", dependencies=[Depends(require_token)], status_code=201)
def post_event(event: EventInput):
    host = None
    origin = None
    if event.url:
        try:
            parsed = urlsplit(event.url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
                raise ValueError
            host = parsed.hostname.encode("idna").decode("ascii").lower()
            origin = f"{parsed.scheme}://{host}" + (f":{parsed.port}" if parsed.port else "")
        except (ValueError, UnicodeError):
            raise HTTPException(status_code=422, detail="Event URL must be a valid HTTP(S) URL.") from None
    event_id = store.insert_event(event.category, origin, host, event.risk_score,
                                  event.reason, event.action, event.source,
                                  event.rule_id, event.severity, event.site_origin)
    return {"id": event_id, "stored_url_scope": "origin_only"}


@app.post("/api/scan/url")
def scan_url(payload: ScanInput):
    try:
        parsed = urlsplit(payload.url)
        validated = validate_scan_url(payload.url)
        host = validated["host"]
        scheme = validated["scheme"]
    except (ValueError, UnicodeError):
        raise HTTPException(status_code=422, detail="Enter a valid public HTTP(S) URL without embedded credentials or private addresses.") from None
    result = scan_hybrid(payload.url, safe_browsing, store.is_whitelisted(host), external_consent=payload.external_consent)
    if result["category"] != "whitelisted":
        store.insert_event(result["category"], f"{scheme}://{host}", host,
                           result["risk_score"], "; ".join(result["reasons"]), result["recommended_action"], "scanner")
    if store.scan_history_enabled():
        result["history_id"] = store.insert_scan_history(
            payload.url, host, result.get("normalized_url") or f"{scheme}://{host}",
            result["verdict"], result["risk_score"], result.get("risk_category", "LOW"),
            result["reasons"], result["external_provider_status"],
            result.get("threat_category") and [result["threat_category"]] or [],
            result.get("cache_status", "none"), payload.external_consent)
    else:
        result["history_id"] = None
    return result


@app.get("/api/scans", dependencies=[Depends(require_token)])
def scan_history(limit: int = 100, verdict: str = "", q: str = ""):
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 500")
    if q:
        return {"entries": store.search_scan_history(q, limit)}
    return {"entries": store.scan_history(limit, verdict)}


@app.delete("/api/scans/{row_id}", dependencies=[Depends(require_token)])
def delete_scan_history(row_id: int):
    if row_id <= 0 or not store.delete_scan_history(row_id):
        raise HTTPException(status_code=404, detail="Scan history entry not found")
    return {"deleted": True}


@app.delete("/api/scans", dependencies=[Depends(require_token)])
def clear_scan_history():
    return {"deleted_count": store.clear_scan_history()}


@app.get("/api/scans/settings")
def scan_history_settings():
    return {"scan_history_enabled": store.scan_history_enabled()}


@app.post("/api/scans/settings", dependencies=[Depends(require_token)])
def control_scan_history(payload: ScanHistoryControlInput):
    store.set_scan_history_enabled(payload.enabled)
    return {"scan_history_enabled": store.scan_history_enabled()}


@app.get("/api/reputation/status")
def reputation_status():
    return safe_browsing.status()


@app.post("/api/reputation/check")
def reputation_check():
    result = safe_browsing.check_health()
    return {**safe_browsing.status(), "lookup_result": result["status"]}


@app.post("/api/reputation/cache/clear", dependencies=[Depends(require_token)])
def reputation_cache_clear():
    return {"cleared_entries": safe_browsing.clear_cache()}


@app.get("/api/whitelist", dependencies=[Depends(require_token)])
def list_whitelist():
    try:
        return {"entries": store.whitelist()}
    except sqlite3.DatabaseError as error:
        raise HTTPException(status_code=503, detail="Database temporarily unavailable") from error


@app.post("/api/whitelist", dependencies=[Depends(require_token)], status_code=201)
def add_whitelist(payload: WhitelistInput):
    return {"id": store.add_whitelist(payload.host), "host": payload.host}


@app.delete("/api/whitelist/{row_id}", dependencies=[Depends(require_token)])
def remove_whitelist(row_id: int):
    if row_id <= 0 or not store.delete_whitelist(row_id):
        raise HTTPException(status_code=404, detail="Allowlist entry not found.")
    return {"deleted": True}


@app.get("/api/settings/protection-mode")
def protection_mode():
    return {"mode": store.protection_mode()}


@app.post("/api/settings/protection-mode", dependencies=[Depends(require_token)])
def set_protection_mode(payload: ProtectionModeInput):
    try:
        store.set_protection_mode(payload.mode)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    return {"mode": store.protection_mode()}


@app.post("/api/control", dependencies=[Depends(require_token)])
def control(payload: ControlInput):
    store.set_protection(payload.enabled)
    return {"protection_enabled": store.protection_enabled()}


@app.get("/")
def dashboard():
    return FileResponse(ROOT / "dashboard" / "index.html")


app.mount("/dashboard", StaticFiles(directory=ROOT / "dashboard"), name="dashboard")