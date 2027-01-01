import asyncio
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional
from uuid import uuid4

import httpx
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, Field, HttpUrl
from sqlalchemy.orm import Session

import auth
import models
from auth import (
    create_access_token,
    encrypt_secret,
    get_current_user,
    get_feed_org_id,
    hash_api_key,
    hash_invite_token,
    hash_password,
    validate_outbound_siem_url,
    verify_org_admin,
    verify_password,
    verify_tenant_access,
)
from connectors import (
    query_abuseipdb,
    query_hibp,
    query_misp,
    query_urlhaus,
    query_virustotal,
)
from database import engine, get_db
from engine import (
    AllowedIOCType,
    build_context_and_summary,
    evaluate_sources,
    inspect_file_bytes,
    validate_and_normalize_ioc,
)
from jobs import start_scheduler, stop_scheduler

CACHE_TTL_MINUTES = int(os.getenv("IOC_CACHE_TTL_MINUTES", "60"))
MAX_UPLOAD_BYTES = 32 * 1024 * 1024  # 32 MB


@asynccontextmanager
async def lifespan(app: FastAPI):
    auth.validate_security_config()
    models.Base.metadata.create_all(bind=engine)
    enable_scheduler = os.getenv("ENABLE_EMBEDDED_SCHEDULER", "true").strip().lower() in ("1", "true", "yes")
    if enable_scheduler:
        start_scheduler()
    yield
    if enable_scheduler:
        stop_scheduler()
        print("Shutting down background jobs...")


app = FastAPI(
    title="ThreatMapper v2 API",
    description="Multi-tenant Threat Intelligence & Monitoring Platform with JWT Authentication",
    version="2.0.0",
    lifespan=lifespan,
)

allowed_origins = [
    o.strip()
    for o in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://localhost:3000").split(",")
    if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --- Pydantic Data Models ---
class UserRegister(BaseModel):
    username: str = Field(min_length=3, max_length=100)
    password: str = Field(min_length=8, max_length=72)
    org_id: int
    email: Optional[str] = None
    invite_token: Optional[str] = None


class InviteCreate(BaseModel):
    role: Literal["analyst", "admin"] = "analyst"
    expires_in_hours: int = 72


class UserLogin(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    org_id: int
    role: str


class WatchlistCreate(BaseModel):
    org_id: int
    ioc_value: str
    ioc_type: AllowedIOCType


class IOCRequest(BaseModel):
    ioc_value: str
    ioc_type: AllowedIOCType
    force_refresh: bool = False


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=100)


class SiemConfigCreate(BaseModel):
    siem_type: str
    endpoint_url: Optional[HttpUrl] = None
    auth_token: str
    sync_mode: str = "push"


class FeedKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)


def _escape_stix_value(val: str) -> str:
    return val.replace("\\", "\\\\").replace("'", "\\'")


def _pack_breakdown(
    source_results: dict,
    context: dict,
    abstract_summary: str,
) -> str:
    return json.dumps({
        "sources": source_results,
        "context": context,
        "abstract_summary": abstract_summary,
    })


def _unpack_breakdown(raw: str | None) -> tuple[dict, dict | None, str | None]:
    if not raw:
        return {}, None, None
    try:
        parsed = json.loads(raw)
    except Exception:
        return {}, None, None

    if isinstance(parsed, dict) and isinstance(parsed.get("sources"), dict):
        return (
            parsed["sources"],
            parsed.get("context") if isinstance(parsed.get("context"), dict) else None,
            parsed.get("abstract_summary") if isinstance(parsed.get("abstract_summary"), str) else None,
        )
    if isinstance(parsed, dict):
        return parsed, None, None
    return {}, None, None


async def _run_all_connectors(ioc_value: str, ioc_type: str) -> dict:
    results = await asyncio.gather(
        query_virustotal(ioc_value, ioc_type),
        query_abuseipdb(ioc_value, ioc_type),
        query_urlhaus(ioc_value, ioc_type),
        query_misp(ioc_value, ioc_type),
        query_hibp(ioc_value, ioc_type),
        return_exceptions=True,
    )
    names = ["virustotal", "abuseipdb", "urlhaus", "misp", "hibp"]
    out: dict = {}
    for name, item in zip(names, results):
        if isinstance(item, Exception):
            out[name] = {
                "source": name,
                "available": True,
                "applicable": True,
                "is_flagged": False,
                "score": 0,
                "error": str(item),
                "reason": str(item),
                "details": {},
            }
        else:
            out[name] = item
    return out


# --- Health Check ---
@app.get("/api/health")
async def health_check():
    return {"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}


# --- Authentication Endpoints ---
@app.post("/api/auth/register")
async def register_user(req: UserRegister, db: Session = Depends(get_db)):
    org = db.query(models.Organization).filter(models.Organization.id == req.org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    if db.query(models.User).filter(models.User.username == req.username).first():
        raise HTTPException(status_code=400, detail="Username already registered")

    if req.email and db.query(models.User).filter(models.User.email == req.email).first():
        raise HTTPException(status_code=400, detail="Email already registered")

    raw_invite = (req.invite_token or "").strip()

    # Path A: Invite token provided -> validate single-use invite, assign invite.role, activate immediately
    if raw_invite:
        invite_hash = hash_invite_token(raw_invite)
        invite = (
            db.query(models.OrganizationInvite)
            .filter(
                models.OrganizationInvite.org_id == req.org_id,
                models.OrganizationInvite.token_hash == invite_hash,
            )
            .first()
        )
        if not invite:
            raise HTTPException(status_code=400, detail="Invalid invite token for this organization")
        if invite.used_at is not None:
            raise HTTPException(status_code=400, detail="Invite token has already been used")

        now = datetime.now(timezone.utc)
        expires_at = (
            invite.expires_at.replace(tzinfo=timezone.utc)
            if invite.expires_at.tzinfo is None
            else invite.expires_at
        )
        if now >= expires_at:
            raise HTTPException(status_code=400, detail="Invite token has expired")

        invite.used_at = now
        new_user = models.User(
            username=req.username,
            email=req.email,
            hashed_password=hash_password(req.password),
            org_id=req.org_id,
            role=invite.role,
            is_active=True,
        )
        db.add(new_user)
        db.commit()
        db.refresh(new_user)

        token = create_access_token(data={
            "sub": new_user.username,
            "org_id": new_user.org_id,
            "role": new_user.role,
        })
        return {
            "access_token": token,
            "token_type": "bearer",
            "username": new_user.username,
            "org_id": new_user.org_id,
            "role": new_user.role,
        }

    # Path B: No invite provided -> create inactive analyst awaiting org admin approval (no JWT issued)
    new_user = models.User(
        username=req.username,
        email=req.email,
        hashed_password=hash_password(req.password),
        org_id=req.org_id,
        role="analyst",
        is_active=False,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={
            "status": "pending_approval",
            "message": "Account created and awaiting organization admin approval.",
            "user_id": new_user.id,
            "org_id": new_user.org_id,
        },
    )


@app.post("/api/auth/login", response_model=TokenResponse)
async def login_json(credentials: UserLogin, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.username == credentials.username).first()
    if not user or not verify_password(credentials.password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is pending admin approval or inactive.",
        )

    token = create_access_token(data={"sub": user.username, "org_id": user.org_id, "role": user.role})
    return {
        "access_token": token,
        "token_type": "bearer",
        "username": user.username,
        "org_id": user.org_id,
        "role": user.role,
    }


@app.post("/api/auth/token")
async def login_oauth2(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.username == form_data.username).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is pending admin approval or inactive.",
        )

    token = create_access_token(data={"sub": user.username, "org_id": user.org_id, "role": user.role})
    return {"access_token": token, "token_type": "bearer"}


@app.get("/api/auth/me")
async def get_current_user_profile(
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    org = db.query(models.Organization).filter(models.Organization.id == current_user.org_id).first()
    return {
        "id": current_user.id,
        "username": current_user.username,
        "email": current_user.email,
        "role": current_user.role,
        "org_id": current_user.org_id,
        "org_name": org.name if org else None,
        "created_at": current_user.created_at,
    }


# --- Core IOC Lookup Endpoint (Cache-Aware) ---
@app.post("/api/lookup")
async def lookup_ioc(
    request: IOCRequest,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    try:
        clean_ioc = validate_and_normalize_ioc(request.ioc_value, request.ioc_type)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    now = datetime.now(timezone.utc)
    existing_record = (
        db.query(models.IOCRecord)
        .filter(
            models.IOCRecord.org_id == current_user.org_id,
            models.IOCRecord.ioc_value == clean_ioc,
        )
        .first()
    )

    if (
        existing_record
        and not request.force_refresh
        and existing_record.last_seen
        and existing_record.verdict != "unknown"
    ):
        last_seen = (
            existing_record.last_seen.replace(tzinfo=timezone.utc)
            if existing_record.last_seen.tzinfo is None
            else existing_record.last_seen
        )
        if now - last_seen < timedelta(minutes=CACHE_TTL_MINUTES):
            breakdown, ctx, summary = _unpack_breakdown(existing_record.source_breakdown)
            _, _, sources_queried, warnings = evaluate_sources(breakdown)
            if ctx is None or summary is None:
                ctx, summary = build_context_and_summary(
                    ioc_value=clean_ioc,
                    ioc_type=existing_record.ioc_type,
                    verdict=existing_record.verdict,
                    confidence_score=float(existing_record.confidence_score or 0.0),
                    source_results=breakdown,
                )
            return {
                "ioc": clean_ioc,
                "type": existing_record.ioc_type,
                "verdict": existing_record.verdict,
                "confidence_score": existing_record.confidence_score,
                "sources_queried": sources_queried,
                "source_breakdown": breakdown,
                "context": ctx,
                "abstract_summary": summary,
                "warnings": warnings,
                "cached": True,
            }

    live_source_results = await _run_all_connectors(clean_ioc, request.ioc_type)
    score, verdict, evaluated_sources, warnings = evaluate_sources(live_source_results)
    context, abstract_summary = build_context_and_summary(
        ioc_value=clean_ioc,
        ioc_type=request.ioc_type,
        verdict=verdict,
        confidence_score=score,
        source_results=live_source_results,
    )
    packed_breakdown = _pack_breakdown(live_source_results, context, abstract_summary)

    # Do not cache "unknown" results or overwrite a valid cached verdict during transient feed outages
    if verdict != "unknown":
        if existing_record:
            existing_record.confidence_score = score
            existing_record.verdict = verdict
            existing_record.source_breakdown = packed_breakdown
            existing_record.last_seen = now
        else:
            db.add(
                models.IOCRecord(
                    org_id=current_user.org_id,
                    ioc_value=clean_ioc,
                    ioc_type=request.ioc_type,
                    verdict=verdict,
                    confidence_score=score,
                    source_breakdown=packed_breakdown,
                    last_seen=now,
                )
            )
        db.commit()

    return {
        "ioc": clean_ioc,
        "type": request.ioc_type,
        "verdict": verdict,
        "confidence_score": score,
        "sources_queried": evaluated_sources,
        "source_breakdown": live_source_results,
        "context": context,
        "abstract_summary": abstract_summary,
        "warnings": warnings,
        "cached": False,
    }


# --- File Upload Malware Scan Endpoint ---
@app.post("/api/lookup/file")
async def lookup_file(
    file: UploadFile = File(...),
    submit_if_unknown: bool = Form(False),
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Streams an uploaded file in 64 KB chunks up to 32 MB to compute SHA-256 and
    run static byte inspection. Raw file contents are discarded immediately and never
    saved to application storage or the database (FastAPI/Starlette multipart parsing
    may use OS temporary spooling for payloads above Starlette's spool threshold).
    """
    chunks: list[bytes] = []
    sha256_hasher = hashlib.sha256()
    total_size = 0
    try:
        while True:
            chunk = await file.read(65536)
            if not chunk:
                break
            total_size += len(chunk)
            if total_size > MAX_UPLOAD_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail="File exceeds the 32 MB maximum upload limit.",
                )
            sha256_hasher.update(chunk)
            chunks.append(chunk)
    finally:
        await file.close()

    if total_size == 0:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    content = b"".join(chunks)
    file_inspection = inspect_file_bytes(content, file.filename)
    sha256_hash = sha256_hasher.hexdigest()

    live_source_results = await _run_all_connectors(sha256_hash, "hash")

    vt_res = live_source_results.get("virustotal") or {}
    vt_not_found = bool((vt_res.get("details") or {}).get("not_found"))
    vt_analysis_id: str | None = None
    vt_api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

    if submit_if_unknown and vt_not_found and vt_api_key:
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(30.0, connect=10.0)) as client:
                upload_resp = await client.post(
                    "https://www.virustotal.com/api/v3/files",
                    headers={"x-apikey": vt_api_key, "Accept": "application/json"},
                    files={"file": (file.filename or "sample.bin", content)},
                )
            if upload_resp.is_success:
                vt_analysis_id = ((upload_resp.json() or {}).get("data") or {}).get("id")
        except Exception as exc:
            live_source_results["virustotal"] = {
                **vt_res,
                "error": f"Sandbox upload failed: {exc}",
            }

    score, verdict, evaluated_sources, warnings = evaluate_sources(live_source_results)
    context, abstract_summary = build_context_and_summary(
        ioc_value=sha256_hash,
        ioc_type="file",
        verdict=verdict,
        confidence_score=score,
        source_results=live_source_results,
        file_inspection=file_inspection,
    )
    packed_breakdown = _pack_breakdown(live_source_results, context, abstract_summary)

    now = datetime.now(timezone.utc)
    existing_record = (
        db.query(models.IOCRecord)
        .filter(
            models.IOCRecord.org_id == current_user.org_id,
            models.IOCRecord.ioc_value == sha256_hash,
        )
        .first()
    )
    if verdict != "unknown":
        if existing_record:
            existing_record.ioc_type = "hash"
            existing_record.confidence_score = score
            existing_record.verdict = verdict
            existing_record.source_breakdown = packed_breakdown
            existing_record.last_seen = now
        else:
            db.add(
                models.IOCRecord(
                    org_id=current_user.org_id,
                    ioc_value=sha256_hash,
                    ioc_type="hash",
                    verdict=verdict,
                    confidence_score=score,
                    source_breakdown=packed_breakdown,
                    last_seen=now,
                )
            )
        db.commit()

    return {
        "ioc": sha256_hash,
        "filename": file.filename,
        "type": "file",
        "verdict": verdict,
        "confidence_score": score,
        "sources_queried": evaluated_sources,
        "source_breakdown": live_source_results,
        "context": context,
        "abstract_summary": abstract_summary,
        "file_inspection": file_inspection,
        "vt_analysis_id": vt_analysis_id,
        "warnings": warnings,
        "cached": False,
    }


# --- Watchlist Endpoints ---
@app.post("/api/watchlist")
async def add_to_watchlist(
    request: WatchlistCreate,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    verify_tenant_access(current_user, request.org_id)

    try:
        clean_ioc = validate_and_normalize_ioc(request.ioc_value, request.ioc_type)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    org = db.query(models.Organization).filter(models.Organization.id == request.org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    existing = (
        db.query(models.WatchlistRecord)
        .filter(
            models.WatchlistRecord.org_id == request.org_id,
            models.WatchlistRecord.ioc_value == clean_ioc,
        )
        .first()
    )
    if existing:
        return {"status": "info", "watchlist_id": existing.id, "message": "IOC is already on the watchlist"}

    cached_ioc = (
        db.query(models.IOCRecord)
        .filter(
            models.IOCRecord.org_id == request.org_id,
            models.IOCRecord.ioc_value == clean_ioc,
        )
        .first()
    )

    new_watch = models.WatchlistRecord(
        org_id=request.org_id,
        ioc_value=clean_ioc,
        ioc_type=request.ioc_type,
        last_verdict=cached_ioc.verdict if cached_ioc else None,
        last_score=cached_ioc.confidence_score if cached_ioc else None,
    )
    db.add(new_watch)
    db.commit()
    db.refresh(new_watch)

    return {
        "status": "success",
        "watchlist_id": new_watch.id,
        "message": f"{clean_ioc} added to watchlist for org {request.org_id}",
    }


@app.get("/api/organizations/{org_id}/watchlist")
async def get_watchlist(
    org_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    verify_tenant_access(current_user, org_id)
    watchlist = db.query(models.WatchlistRecord).filter(models.WatchlistRecord.org_id == org_id).all()
    return {
        "org_id": org_id,
        "watchlist": [
            {
                "id": w.id,
                "ioc_value": w.ioc_value,
                "ioc_type": w.ioc_type,
                "added_at": w.added_at,
                "last_checked": w.last_checked,
                "last_verdict": w.last_verdict,
                "last_score": w.last_score,
            }
            for w in watchlist
        ],
    }


@app.delete("/api/watchlist/{watchlist_id}")
async def delete_watchlist_item(
    watchlist_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    record = db.query(models.WatchlistRecord).filter(models.WatchlistRecord.id == watchlist_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Watchlist item not found")
    verify_tenant_access(current_user, record.org_id)

    db.delete(record)
    db.commit()
    return {"status": "success", "message": "Removed from watchlist"}


# --- Multi-Tenant Organization & SIEM Endpoints ---
@app.post("/api/organizations")
async def create_organization(
    org: OrganizationCreate,
    db: Session = Depends(get_db),
    x_admin_key: Optional[str] = Header(default=None),
):
    try:
        required_admin_key = auth.validate_secret_value(
            "ORG_CREATION_SECRET",
            os.getenv("ORG_CREATION_SECRET"),
            min_length=16,
        )
    except RuntimeError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Organization creation is disabled: ORG_CREATION_SECRET is not configured on the server.",
        )

    provided_key = (x_admin_key or "").strip()
    if not provided_key or not hmac.compare_digest(provided_key, required_admin_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing X-Admin-Key.",
        )

    new_org = models.Organization(name=org.name)
    db.add(new_org)
    db.flush()

    raw_admin_invite = secrets.token_urlsafe(32)
    initial_invite = models.OrganizationInvite(
        org_id=new_org.id,
        token_hash=hash_invite_token(raw_admin_invite),
        role="admin",
        created_by=None,
        expires_at=datetime.now(timezone.utc) + timedelta(days=7),
    )
    db.add(initial_invite)
    db.commit()
    db.refresh(new_org)
    return {
        "message": "Organization created",
        "org_id": new_org.id,
        "name": new_org.name,
        "initial_admin_invite_token": raw_admin_invite,
    }


@app.post("/api/organizations/{org_id}/invites")
async def create_organization_invite(
    org_id: int,
    req: Optional[InviteCreate] = None,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    verify_org_admin(current_user, org_id)

    org = db.query(models.Organization).filter(models.Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    payload = req or InviteCreate()
    hours = max(1, min(168, payload.expires_in_hours))
    raw_token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(hours=hours)

    invite = models.OrganizationInvite(
        org_id=org_id,
        token_hash=hash_invite_token(raw_token),
        role=payload.role,
        created_by=current_user.id,
        expires_at=expires_at,
    )
    db.add(invite)
    db.commit()

    return {
        "invite_token": raw_token,
        "role": payload.role,
        "org_id": org_id,
        "expires_at": expires_at.isoformat(),
    }


@app.get("/api/organizations/{org_id}/users/pending")
async def list_pending_users(
    org_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    verify_org_admin(current_user, org_id)

    pending = (
        db.query(models.User)
        .filter(
            models.User.org_id == org_id,
            models.User.is_active == False,  # noqa: E712
        )
        .order_by(models.User.created_at.asc())
        .all()
    )
    return {
        "org_id": org_id,
        "pending_users": [
            {
                "id": u.id,
                "username": u.username,
                "email": u.email,
                "role": u.role,
                "is_active": u.is_active,
                "created_at": u.created_at,
            }
            for u in pending
        ],
    }


@app.patch("/api/users/{user_id}/approve")
async def approve_pending_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organization admin privileges required for this action.",
        )

    target_user = db.query(models.User).filter(models.User.id == user_id).first()
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")

    verify_org_admin(current_user, target_user.org_id)

    target_user.is_active = True
    db.commit()
    db.refresh(target_user)
    return {
        "status": "approved",
        "user_id": target_user.id,
        "username": target_user.username,
        "org_id": target_user.org_id,
        "is_active": target_user.is_active,
    }


@app.post("/api/organizations/{org_id}/siem/config")
async def update_siem_config(
    org_id: int,
    config: SiemConfigCreate,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    verify_tenant_access(current_user, org_id)

    safe_url = None
    if config.endpoint_url:
        try:
            safe_url = validate_outbound_siem_url(str(config.endpoint_url))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    org = db.query(models.Organization).filter(models.Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    encrypted_token = encrypt_secret(config.auth_token)
    existing_config = (
        db.query(models.SiemConfigRecord)
        .filter(
            models.SiemConfigRecord.org_id == org_id,
            models.SiemConfigRecord.siem_type == config.siem_type,
        )
        .first()
    )

    if existing_config:
        existing_config.endpoint_url = safe_url
        existing_config.auth_token = encrypted_token
        existing_config.sync_mode = config.sync_mode
        existing_config.updated_at = datetime.now(timezone.utc)
        message = "Configuration updated"
    else:
        db.add(
            models.SiemConfigRecord(
                org_id=org_id,
                siem_type=config.siem_type,
                endpoint_url=safe_url,
                auth_token=encrypted_token,
                sync_mode=config.sync_mode,
            )
        )
        message = "Configuration created"

    db.commit()
    return {"status": "success", "message": f"{config.siem_type} {message} for org {org_id}"}


@app.get("/api/organizations/{org_id}/siem/config")
async def get_siem_configs(
    org_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    verify_tenant_access(current_user, org_id)
    configs = db.query(models.SiemConfigRecord).filter(models.SiemConfigRecord.org_id == org_id).all()
    return {
        "org_id": org_id,
        "configs": [
            {
                "siem_type": c.siem_type,
                "endpoint_url": c.endpoint_url,
                "sync_mode": c.sync_mode,
                "updated_at": c.updated_at,
            }
            for c in configs
        ],
    }


# --- STIX 2.1 & CSV Export Endpoints ---
@app.get("/api/export/stix21/{watchlist_id}")
async def export_stix21(
    watchlist_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    record = db.query(models.WatchlistRecord).filter(models.WatchlistRecord.id == watchlist_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Watchlist record not found")
    verify_tenant_access(current_user, record.org_id)

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    ioc_type_clean = record.ioc_type.lower()
    val_clean = record.ioc_value.strip()
    escaped_val = _escape_stix_value(val_clean)

    if ioc_type_clean == "ip":
        try:
            ip_obj = ipaddress.ip_address(val_clean)
            observable_type = "ipv6-addr" if ip_obj.version == 6 else "ipv4-addr"
        except ValueError:
            observable_type = "ipv4-addr"
        pattern = f"[{observable_type}:value = '{escaped_val}']"
    elif ioc_type_clean == "domain":
        pattern = f"[domain-name:value = '{escaped_val}']"
    elif ioc_type_clean == "url":
        pattern = f"[url:value = '{escaped_val}']"
    elif ioc_type_clean == "email":
        pattern = f"[email-addr:value = '{escaped_val}']"
    elif ioc_type_clean in ("hash", "file"):
        hash_algo = {32: "MD5", 40: "'SHA-1'", 64: "'SHA-256'"}.get(len(val_clean), "'SHA-256'")
        pattern = f"[file:hashes.{hash_algo} = '{escaped_val}']"
    else:
        pattern = f"[x-threatmapper-ioc:value = '{escaped_val}']"

    return {
        "type": "bundle",
        "id": f"bundle--{uuid4()}",
        "objects": [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid4()}",
                "created": now_iso,
                "modified": now_iso,
                "name": f"ThreatMapper Alert - {record.ioc_value}",
                "description": f"Automated STIX 2.1 export for organization {record.org_id}",
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": now_iso,
            }
        ],
    }


@app.get("/api/export/csv")
async def export_watchlist_csv(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    watched = (
        db.query(models.WatchlistRecord)
        .filter(models.WatchlistRecord.org_id == current_user.org_id)
        .all()
    )
    watched_values = [w.ioc_value for w in watched]
    ioc_map = (
        {
            r.ioc_value: r
            for r in db.query(models.IOCRecord)
            .filter(
                models.IOCRecord.org_id == current_user.org_id,
                models.IOCRecord.ioc_value.in_(watched_values),
            )
            .all()
        }
        if watched_values
        else {}
    )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ioc_value", "ioc_type", "verdict", "confidence_score", "added_at", "last_checked"])
    for w in watched:
        cached = ioc_map.get(w.ioc_value)
        writer.writerow([
            w.ioc_value,
            w.ioc_type,
            cached.verdict if cached else "pending",
            cached.confidence_score if cached else 0.0,
            w.added_at.isoformat() if w.added_at else "",
            w.last_checked.isoformat() if w.last_checked else "",
        ])

    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=threatmapper_org_{current_user.org_id}.csv"},
    )


# --- Revocable SIEM Feed API Keys (Wazuh Pull Mode) ---
@app.post("/api/organizations/{org_id}/feed-keys")
async def create_feed_api_key(
    org_id: int,
    req: FeedKeyCreate,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    verify_org_admin(current_user, org_id)

    org = db.query(models.Organization).filter(models.Organization.id == org_id).first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    raw_key = f"tm_feed_{secrets.token_urlsafe(32)}"
    key_prefix = raw_key[:12]
    key_record = models.FeedApiKey(
        org_id=org_id,
        name=req.name.strip(),
        key_prefix=key_prefix,
        key_hash=hash_api_key(raw_key),
        created_by=current_user.id,
        is_active=True,
    )
    db.add(key_record)
    db.commit()
    db.refresh(key_record)

    return {
        "id": key_record.id,
        "org_id": org_id,
        "name": key_record.name,
        "key_prefix": key_record.key_prefix,
        "api_key": raw_key,
        "created_at": key_record.created_at,
    }


@app.get("/api/organizations/{org_id}/feed-keys")
async def list_feed_api_keys(
    org_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    verify_org_admin(current_user, org_id)

    keys = (
        db.query(models.FeedApiKey)
        .filter(models.FeedApiKey.org_id == org_id)
        .order_by(models.FeedApiKey.created_at.desc())
        .all()
    )
    return {
        "org_id": org_id,
        "feed_keys": [
            {
                "id": k.id,
                "name": k.name,
                "key_prefix": k.key_prefix,
                "is_active": k.is_active,
                "last_used_at": k.last_used_at,
                "created_at": k.created_at,
                "revoked_at": k.revoked_at,
            }
            for k in keys
        ],
    }


@app.delete("/api/organizations/{org_id}/feed-keys/{key_id}")
async def revoke_feed_api_key(
    org_id: int,
    key_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    verify_org_admin(current_user, org_id)

    key_record = (
        db.query(models.FeedApiKey)
        .filter(models.FeedApiKey.id == key_id, models.FeedApiKey.org_id == org_id)
        .first()
    )
    if not key_record:
        raise HTTPException(status_code=404, detail="Feed API key not found")

    key_record.is_active = False
    key_record.revoked_at = datetime.now(timezone.utc)
    db.commit()
    return {"status": "success", "id": key_record.id, "revoked": True}


# --- SIEM Live Feed (Pull Mode) ---
@app.get("/api/feed")
async def get_live_feed(
    db: Session = Depends(get_db),
    org_id: int = Depends(get_feed_org_id),
):
    watched = (
        db.query(models.WatchlistRecord.ioc_value)
        .filter(models.WatchlistRecord.org_id == org_id)
        .all()
    )
    watched_values = [w[0] for w in watched]
    if not watched_values:
        return {"org_id": org_id, "feed": []}

    active_threats = (
        db.query(models.IOCRecord)
        .filter(
            models.IOCRecord.org_id == org_id,
            models.IOCRecord.ioc_value.in_(watched_values),
            models.IOCRecord.verdict.in_(["malicious", "suspicious"]),
        )
        .all()
    )
    return {
        "org_id": org_id,
        "feed": [
            {
                "ioc_value": t.ioc_value,
                "ioc_type": t.ioc_type,
                "verdict": t.verdict,
                "confidence_score": t.confidence_score,
                "last_seen": t.last_seen,
            }
            for t in active_threats
        ],
    }


# --- Threat Correlation & Dashboard Analytics ---
@app.get("/api/correlation")
async def get_correlation(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    watched = (
        db.query(models.WatchlistRecord)
        .filter(models.WatchlistRecord.org_id == current_user.org_id)
        .all()
    )
    type_distribution = {}
    for w in watched:
        type_distribution[w.ioc_type] = type_distribution.get(w.ioc_type, 0) + 1

    return {
        "org_id": current_user.org_id,
        "total_monitored": len(watched),
        "distribution": type_distribution,
    }


# --- Analyst Alerts ---
@app.get("/api/alerts")
async def get_alerts(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    alerts = (
        db.query(models.AlertRecord)
        .filter(models.AlertRecord.org_id == current_user.org_id)
        .order_by(models.AlertRecord.created_at.desc())
        .all()
    )
    return {
        "org_id": current_user.org_id,
        "alerts": [
            {
                "id": a.id,
                "ioc_value": a.ioc_value,
                "ioc_type": a.ioc_type,
                "threat_score": a.threat_score,
                "message": a.message,
                "acknowledged": a.acknowledged,
                "created_at": a.created_at,
            }
            for a in alerts
        ],
    }


@app.patch("/api/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    alert = db.query(models.AlertRecord).filter(models.AlertRecord.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    verify_tenant_access(current_user, alert.org_id)

    alert.acknowledged = True
    db.commit()
    return {"status": "success", "id": alert.id, "acknowledged": True}