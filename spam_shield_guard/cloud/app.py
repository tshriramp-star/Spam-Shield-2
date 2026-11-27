from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.orm import Session

from cloud.database import Base, SessionLocal, engine, get_db
from cloud.models import CloudAllowlist, CloudScanHistory, CloudSession, User


SECRET = __import__("os").environ.get("SPAM_SHIELD_SESSION_SECRET", "")
if len(SECRET) < 32:
    raise RuntimeError("SPAM_SHIELD_SESSION_SECRET must contain at least 32 characters")
COOKIE_NAME = "ssg_cloud_session"
CSRF_COOKIE_NAME = "ssg_cloud_csrf"
SESSION_DAYS = 7
passwords = PasswordHasher()
login_attempts: dict[str, list[float]] = {}

app = FastAPI(title="Spam Shield Guard Cloud", docs_url=None, redoc_url=None)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin for origin in __import__("os").environ.get("SPAM_SHIELD_CORS_ORIGINS", "").split(",") if origin],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
)


class RegisterInput(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class LoginInput(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)


class AllowlistInput(BaseModel):
    host: str = Field(min_length=3, max_length=253)


@app.on_event("startup")
def startup():
    Base.metadata.create_all(bind=engine)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def get_user(db: Session = Depends(get_db), authorization: str | None = Header(default=None), request: Request = None):
    token = ""
    if authorization and authorization.startswith("Bearer "):
        token = authorization.removeprefix("Bearer ").strip()
    if not token and request:
        token = request.cookies.get(COOKIE_NAME, "")
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")
    record = db.query(CloudSession).filter(CloudSession.token_hash == token_hash(token)).first()
    now = datetime.now(timezone.utc)
    if not record:
        raise HTTPException(status_code=401, detail="Session expired or revoked")
    expires_at = record.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if record.revoked_at is not None or expires_at <= now:
        raise HTTPException(status_code=401, detail="Session expired or revoked")
    user = db.query(User).filter(User.id == record.user_id, User.is_active == True).first()
    if not user:
        raise HTTPException(status_code=401, detail="Account unavailable")
    return user


def require_csrf(request: Request):
    authorization = request.headers.get("Authorization", "")
    if authorization.startswith("Bearer "):
        return
    if request.method in {"POST", "DELETE", "PUT", "PATCH"}:
        cookie_csrf = request.cookies.get(CSRF_COOKIE_NAME)
        header_csrf = request.headers.get("X-CSRF-Token")
        if not cookie_csrf or not header_csrf or not hmac.compare_digest(cookie_csrf, header_csrf):
            raise HTTPException(status_code=403, detail="CSRF validation failed")


@app.get("/api/cloud/health")
def health():
    with SessionLocal() as db:
        db.execute(__import__("sqlalchemy").text("SELECT 1"))
    return {"status": "ok", "database": "reachable"}


@app.post("/api/cloud/register")
def register(payload: RegisterInput, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="An account already exists for this email")
    user = User(email=email, password_hash=passwords.hash(payload.password), role="user")
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"id": user.id, "email": user.email, "role": user.role}


@app.post("/api/cloud/login")
def login(payload: LoginInput, request: Request, response: Response, db: Session = Depends(get_db)):
    key = payload.email.strip().lower()
    now = time.monotonic()
    attempts = [stamp for stamp in login_attempts.get(key, []) if now - stamp < 300]
    if len(attempts) >= 5:
        raise HTTPException(status_code=429, detail="Too many login attempts")
    attempts.append(now)
    login_attempts[key] = attempts
    user = db.query(User).filter(User.email == key, User.is_active == True).first()
    if not user:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    try:
        passwords.verify(user.password_hash, payload.password)
    except VerifyMismatchError:
        raise HTTPException(status_code=401, detail="Invalid email or password")

    login_attempts.pop(key, None)
    token = secrets.token_urlsafe(48)
    csrf = secrets.token_urlsafe(32)
    record = CloudSession(user_id=user.id, token_hash=token_hash(token),
                          expires_at=datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS))
    db.add(record)
    db.commit()
    secure = __import__("os").environ.get("SPAM_SHIELD_ENV") == "production"
    response.set_cookie(COOKIE_NAME, token, httponly=True, secure=secure, samesite="lax", max_age=SESSION_DAYS * 86400)
    response.set_cookie(CSRF_COOKIE_NAME, csrf, httponly=False, secure=secure, samesite="lax", max_age=SESSION_DAYS * 86400)
    return {"authenticated": True, "csrf_token": csrf, "role": user.role}


@app.post("/api/cloud/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db), user: User = Depends(get_user)):
    require_csrf(request)
    token = request.cookies.get(COOKIE_NAME, "")
    authorization = request.headers.get("Authorization", "")
    if authorization.startswith("Bearer "):
        token = authorization.removeprefix("Bearer ").strip()
    record = db.query(CloudSession).filter(CloudSession.token_hash == token_hash(token)).first()
    if record:
        record.revoked_at = datetime.now(timezone.utc)
        db.commit()
    response.delete_cookie(COOKIE_NAME)
    response.delete_cookie(CSRF_COOKIE_NAME)
    return {"logged_out": True}


class PasswordChangeInput(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


@app.post("/api/cloud/account/password")
def change_password(payload: PasswordChangeInput, request: Request, db: Session = Depends(get_db), user: User = Depends(get_user)):
    require_csrf(request)
    try:
        passwords.verify(user.password_hash, payload.current_password)
    except VerifyMismatchError:
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    user.password_hash = passwords.hash(payload.new_password)
    db.commit()
    return {"changed": True}


@app.delete("/api/cloud/account")
def delete_account(request: Request, db: Session = Depends(get_db), user: User = Depends(get_user)):
    require_csrf(request)
    db.query(CloudSession).filter(CloudSession.user_id == user.id).delete(synchronize_session=False)
    db.query(CloudAllowlist).filter(CloudAllowlist.user_id == user.id).delete(synchronize_session=False)
    db.query(CloudScanHistory).filter(CloudScanHistory.user_id == user.id).delete(synchronize_session=False)
    db.delete(user)
    db.commit()
    return {"deleted": True}


@app.get("/api/cloud/me")
def me(user: User = Depends(get_user)):
    return {"id": user.id, "email": user.email, "role": user.role}


@app.get("/api/cloud/allowlist")
def cloud_allowlist(db: Session = Depends(get_db), user: User = Depends(get_user)):
    entries = db.query(CloudAllowlist).filter(CloudAllowlist.user_id == user.id).order_by(CloudAllowlist.host).all()
    return {"entries": [{"id": entry.id, "host": entry.host} for entry in entries]}


@app.post("/api/cloud/allowlist")
def add_cloud_allowlist(request: Request, payload: AllowlistInput, db: Session = Depends(get_db), user: User = Depends(get_user)):
    require_csrf(request)
    host = payload.host.strip().rstrip(".").lower()
    if db.query(CloudAllowlist).filter(CloudAllowlist.user_id == user.id, CloudAllowlist.host == host).first():
        raise HTTPException(status_code=409, detail="Host already exists")
    entry = CloudAllowlist(user_id=user.id, host=host)
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return {"id": entry.id, "host": entry.host}


@app.delete("/api/cloud/allowlist/{row_id}")
def delete_cloud_allowlist(request: Request, row_id: int, db: Session = Depends(get_db), user: User = Depends(get_user)):
    require_csrf(request)
    entry = db.query(CloudAllowlist).filter(CloudAllowlist.id == row_id, CloudAllowlist.user_id == user.id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Allowlist entry not found")
    db.delete(entry)
    db.commit()
    return {"deleted": True}


class CloudScanInput(BaseModel):
    url: str = Field(min_length=8, max_length=2048)
    verdict: str = Field(max_length=40)
    risk_score: int = Field(ge=0, le=100)
    reasons: list[str] = Field(default_factory=list, max_length=100)


@app.get("/api/cloud/scans")
def cloud_scans(db: Session = Depends(get_db), user: User = Depends(get_user)):
    entries = db.query(CloudScanHistory).filter(CloudScanHistory.user_id == user.id).order_by(CloudScanHistory.id.desc()).limit(100).all()
    return {"entries": [{"id": entry.id, "url": entry.url, "host": entry.host, "verdict": entry.verdict,
                        "risk_score": entry.risk_score, "reasons": entry.reasons,
                        "created_at": entry.created_at.isoformat()} for entry in entries]}


@app.post("/api/cloud/scans")
def add_cloud_scan(request: Request, payload: CloudScanInput, db: Session = Depends(get_db), user: User = Depends(get_user)):
    require_csrf(request)
    try:
        from urllib.parse import urlsplit
        parsed = urlsplit(payload.url)
        host = parsed.hostname.encode("idna").decode("ascii").lower() if parsed.hostname else ""
    except (ValueError, UnicodeError):
        raise HTTPException(status_code=422, detail="Invalid URL")
    if parsed.scheme not in {"http", "https"} or not host:
        raise HTTPException(status_code=422, detail="Only HTTP(S) URLs are accepted")
    entry = CloudScanHistory(user_id=user.id, url=payload.url[:2048], host=host,
                             verdict=payload.verdict[:40], risk_score=payload.risk_score,
                             reasons="; ".join(payload.reasons)[:5000])
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return {"id": entry.id}
