import csv
import io
import re
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from auth import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from config import settings
from database import SecurityLog, User, get_db, init_db
from rules import evaluate_event

app = FastAPI(title="AegisAuth & LogShield API", version="0.2.0")
security = HTTPBearer(auto_error=False)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

ALLOWED_ROLES = {"admin", "analyst", "user"}


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=6, max_length=128)
    role: str = Field(default="user")


class LoginRequest(BaseModel):
    username: str
    password: str
    device: str = Field(default="desktop-browser")


class PasswordCheckRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=128)


@app.on_event("startup")
def on_startup() -> None:
    init_db()


def _record_log(
    db: Session,
    username: str,
    event_type: str,
    ip_address: str,
    device: str,
) -> SecurityLog:
    risk_score, is_suspicious, reason = evaluate_event(
        db=db,
        username=username,
        event_type=event_type,
        ip_address=ip_address,
        device=device,
    )
    entry = SecurityLog(
        username=username,
        event_type=event_type,
        ip_address=ip_address,
        device=device,
        risk_score=risk_score,
        is_suspicious=is_suspicious,
        reason=reason,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
    db: Session = Depends(get_db),
) -> User:
    ip = request.client.host if request.client else "0.0.0.0"
    device = request.headers.get("User-Agent", "unknown")[:120]

    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
        )

    payload = decode_access_token(credentials.credentials)
    if not payload or "sub" not in payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )

    user = db.query(User).filter(User.username == payload["sub"]).first()
    if not user:
        _record_log(db, payload["sub"], "login_failed", ip, device)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )
    return user


def require_roles(*allowed: str):
    def role_checker(
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if current_user.role not in allowed:
            ip = request.client.host if request.client else "0.0.0.0"
            device = request.headers.get("User-Agent", "unknown")[:120]
            _record_log(db, current_user.username, "forbidden_access", ip, device)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied for role '{current_user.role}'",
            )
        return current_user

    return role_checker


@app.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    if payload.role not in ALLOWED_ROLES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Role must be one of: admin, analyst, user",
        )

    existing = db.query(User).filter(User.username == payload.username).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists",
        )

    user = User(
        username=payload.username,
        password_hash=hash_password(payload.password),
        role=payload.role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"id": user.id, "username": user.username, "role": user.role}


@app.post("/auth/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "0.0.0.0"
    device = payload.device or request.headers.get("User-Agent", "unknown")[:120]

    user = db.query(User).filter(User.username == payload.username).first()
    if not user or not verify_password(payload.password, user.password_hash):
        log_entry = _record_log(db, payload.username, "login_failed", ip, device)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "message": "Invalid username or password",
                "risk_score": log_entry.risk_score,
                "is_suspicious": log_entry.is_suspicious,
            },
        )

    log_entry = _record_log(db, user.username, "login_success", ip, device)
    token = create_access_token(username=user.username, role=user.role)
    return {
        "access_token": token,
        "token_type": "bearer",
        "username": user.username,
        "role": user.role,
        "login_risk_score": log_entry.risk_score,
        "login_suspicious": log_entry.is_suspicious,
    }


@app.get("/auth/me")
def me(current_user: User = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "username": current_user.username,
        "role": current_user.role,
    }


@app.get("/admin/users")
def list_users(
    _: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    users = db.query(User).all()
    return [{"id": u.id, "username": u.username, "role": u.role} for u in users]


@app.get("/logs")
def get_logs(
    suspicious_only: bool = Query(default=False),
    search: str = Query(default=""),
    _: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityLog).order_by(SecurityLog.id.desc())
    if suspicious_only:
        query = query.filter(SecurityLog.is_suspicious.is_(True))

    logs = query.all()
    needle = search.strip().lower()
    if needle:
        logs = [
            item
            for item in logs
            if needle in item.username.lower()
            or needle in item.event_type.lower()
            or needle in item.ip_address.lower()
            or needle in item.reason.lower()
        ]

    return [
        {
            "id": item.id,
            "username": item.username,
            "event_type": item.event_type,
            "ip_address": item.ip_address,
            "device": item.device,
            "risk_score": item.risk_score,
            "is_suspicious": item.is_suspicious,
            "reason": item.reason,
            "created_at": item.created_at.isoformat() if item.created_at else None,
        }
        for item in logs
    ]


@app.get("/logs/summary")
def get_logs_summary(
    _: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    logs = db.query(SecurityLog).all()
    total = len(logs)
    suspicious = sum(1 for item in logs if item.is_suspicious)
    avg_risk = round(sum(item.risk_score for item in logs) / total, 1) if total else 0.0
    return {
        "total_events": total,
        "suspicious_events": suspicious,
        "average_risk_score": avg_risk,
    }


@app.get("/logs/export")
def export_logs(
    fmt: str = Query(default="json", pattern="^(json|csv)$"),
    _: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    logs = db.query(SecurityLog).order_by(SecurityLog.id.desc()).all()
    rows = [
        {
            "id": item.id,
            "username": item.username,
            "event_type": item.event_type,
            "ip_address": item.ip_address,
            "device": item.device,
            "risk_score": item.risk_score,
            "is_suspicious": item.is_suspicious,
            "reason": item.reason,
            "created_at": item.created_at.isoformat() if item.created_at else "",
        }
        for item in logs
    ]

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.DictWriter(
            buf,
            fieldnames=[
                "id",
                "username",
                "event_type",
                "ip_address",
                "device",
                "risk_score",
                "is_suspicious",
                "reason",
                "created_at",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": "attachment; filename=security_logs.csv"},
        )

    return rows


@app.post("/security/check-password")
def check_password(payload: PasswordCheckRequest):
    pwd = payload.password
    checks = {
        "length_12_plus": len(pwd) >= 12,
        "has_uppercase": bool(re.search(r"[A-Z]", pwd)),
        "has_lowercase": bool(re.search(r"[a-z]", pwd)),
        "has_digit": bool(re.search(r"\d", pwd)),
        "has_symbol": bool(re.search(r"[^A-Za-z0-9]", pwd)),
    }
    score = sum(20 for passed in checks.values() if passed)
    verdict = "strong" if score >= 80 else ("medium" if score >= 60 else "weak")
    return {"score": score, "verdict": verdict, "checks": checks}


@app.get("/security/config-audit")
def config_audit(_: User = Depends(require_roles("admin", "analyst"))):
    findings = []
    if settings.secret_key == "dev-only-change-in-prod":
        findings.append("Default SECRET_KEY is in use; set AEGIS_SECRET_KEY in environment.")
    if settings.access_token_minutes > 60:
        findings.append("Access token lifetime exceeds 60 minutes.")

    return {
        "status": "needs_attention" if findings else "ok",
        "findings_count": len(findings),
        "findings": findings,
    }