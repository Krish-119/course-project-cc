"""Authentication, RBAC guards, CSRF enforcement, and login rate limiting."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
import hashlib
import secrets
import time
from typing import Callable

from fastapi import APIRouter, Depends, Request, Response
import jwt
from pydantic import BaseModel, Field

from shared.config import get_settings
from shared.db import DatabasePool
from shared.security import create_access_token, decode_access_token, verify_password

from .deps import APIError, get_db, get_request_id, write_audit_event

ROLE_LEVEL = {"VIEWER": 1, "OPERATOR": 2, "ADMIN": 3}
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# In-memory sliding window login rate limiter (10 attempts / 60s / IP)
# shortcut: process-local rate limit window; move to shared store if horizontally scaled beyond 1 replica.
_LOGIN_ATTEMPTS: dict[str, deque[float]] = defaultdict(deque)
LOGIN_MAX_PER_MIN = 10


def _check_login_rate_limit(client_ip: str) -> None:
    now = time.monotonic()
    q = _LOGIN_ATTEMPTS[client_ip]
    while q and now - q[0] > 60.0:
        q.popleft()
    if len(q) >= LOGIN_MAX_PER_MIN:
        raise APIError(
            429,
            "RATE_LIMIT_EXCEEDED",
            "Too many login attempts; retry after 60 seconds.",
            retryable=True,
        )
    q.append(now)


@dataclass(frozen=True)
class Actor:
    user_id: str
    username: str
    role: str
    auth_via: str  # "bearer" | "cookie"


async def get_current_actor(request: Request, db: DatabasePool = Depends(get_db)) -> Actor:
    settings = get_settings()
    token: str | None = None
    auth_via = "bearer"

    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        auth_via = "bearer"
    else:
        cookie_tok = request.cookies.get(settings.cookie_name)
        if cookie_tok:
            token = cookie_tok
            auth_via = "cookie"

    if not token:
        raise APIError(401, "UNAUTHORIZED", "Authentication required.")

    # Enforce CSRF double-submit check on cookie-authenticated mutations
    if auth_via == "cookie" and request.method.upper() in MUTATING_METHODS:
        csrf_cookie = request.cookies.get(settings.csrf_cookie_name)
        csrf_header = request.headers.get("X-CSRF-Token")
        if not csrf_cookie or not csrf_header or not secrets.compare_digest(csrf_cookie, csrf_header):
            raise APIError(403, "CSRF_TOKEN_INVALID", "Missing or invalid X-CSRF-Token for cookie mutation.")

    try:
        claims = decode_access_token(token, secret=settings.jwt_secret, algorithm=settings.jwt_algorithm)
    except jwt.ExpiredSignatureError as exc:
        raise APIError(401, "TOKEN_EXPIRED", "Session token has expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise APIError(401, "INVALID_TOKEN", "Invalid authentication token.") from exc

    # AUD-22: Reject server-side revoked JWTs even if replayed via Authorization Bearer header
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    revoked = await db.fetchrow(
        "SELECT 1 AS revoked FROM api_idempotency_keys WHERE scope = 'AUTH_REVOKED_JWT' AND idempotency_key = $1",
        token_hash,
    )
    if revoked and revoked.get("revoked"):
        raise APIError(401, "TOKEN_REVOKED", "Session token has been revoked.")

    user_id = claims.get("sub")
    if not user_id:
        raise APIError(401, "INVALID_TOKEN", "Token missing subject claim.")

    row = await db.fetchrow(
        "SELECT user_id, username, role, is_active, tokens_valid_after_utc FROM users WHERE user_id = $1::uuid",
        user_id,
    )
    if not row or not row["is_active"]:
        raise APIError(401, "USER_INACTIVE", "User account is inactive or does not exist.")

    valid_after = row.get("tokens_valid_after_utc")
    if valid_after is not None:
        iat_val = claims.get("iat")
        if iat_val is None or float(iat_val) < valid_after.timestamp():
            raise APIError(401, "TOKEN_REVOKED", "Session token invalidated after user governance change.")

    return Actor(
        user_id=str(row["user_id"]),
        username=row["username"],
        role=row["role"],
        auth_via=auth_via,
    )


def require_role(min_role: str) -> Callable[..., Actor]:
    min_level = ROLE_LEVEL[min_role]

    async def _guard(
        request: Request,
        actor: Actor = Depends(get_current_actor),
        db: DatabasePool = Depends(get_db),
    ) -> Actor:
        if ROLE_LEVEL.get(actor.role, 0) < min_level:
            await write_audit_event(
                db,
                actor_id=actor.user_id,
                actor_role=actor.role,
                action="RBAC_DENIED",
                target_type="endpoint",
                target_id=f"{request.method} {request.url.path}",
                outcome="DENIED",
                request_id=get_request_id(request),
                metadata={"required_role": min_role},
            )
            raise APIError(
                403,
                "FORBIDDEN",
                f"Role {actor.role} lacks required privilege ({min_role}).",
            )
        return actor

    return _guard


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


router = APIRouter(prefix="/api/v1", tags=["auth"])


@router.post("/auth/login")
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: DatabasePool = Depends(get_db),
) -> dict:
    client_ip = request.client.host if request.client else "unknown"
    _check_login_rate_limit(client_ip)
    req_id = get_request_id(request)
    settings = get_settings()

    row = await db.fetchrow(
        "SELECT user_id, username, password_hash, role, is_active FROM users WHERE username = $1",
        body.username.strip(),
    )
    if not row or not row["is_active"] or not verify_password(body.password, row["password_hash"]):
        await write_audit_event(
            db,
            actor_id=body.username.strip(),
            actor_role="ANONYMOUS",
            action="AUTH_LOGIN",
            target_type="user",
            target_id=body.username.strip(),
            outcome="DENIED",
            request_id=req_id,
            metadata={"client_ip": client_ip},
        )
        raise APIError(401, "INVALID_CREDENTIALS", "Invalid username or password.")

    token = create_access_token(
        user_id=str(row["user_id"]),
        username=row["username"],
        role=row["role"],
        secret=settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
        expire_minutes=settings.jwt_expire_minutes,
    )
    csrf_token = secrets.token_urlsafe(24)

    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        httponly=True,
        samesite="strict",
        secure=settings.cookie_secure,
        max_age=settings.jwt_expire_minutes * 60,
        path="/",
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        httponly=False,
        samesite="strict",
        secure=settings.cookie_secure,
        max_age=settings.jwt_expire_minutes * 60,
        path="/",
    )

    await write_audit_event(
        db,
        actor_id=str(row["user_id"]),
        actor_role=row["role"],
        action="AUTH_LOGIN",
        target_type="user",
        target_id=str(row["user_id"]),
        outcome="SUCCESS",
        request_id=req_id,
        metadata={"client_ip": client_ip},
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "csrf_token": csrf_token,
        "user": {
            "user_id": str(row["user_id"]),
            "username": row["username"],
            "role": row["role"],
        },
    }


@router.post("/auth/logout")
async def logout(
    request: Request,
    response: Response,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    settings = get_settings()
    raw_token: str | None = None
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        raw_token = auth_header[7:].strip()
    else:
        raw_token = request.cookies.get(settings.cookie_name)
    if raw_token:
        tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        await db.execute(
            """
            INSERT INTO api_idempotency_keys (scope, idempotency_key, request_hash, status_code, response_json)
            VALUES ('AUTH_REVOKED_JWT', $1::varchar, $2::char(64), 401, '{"revoked": true}'::jsonb)
            ON CONFLICT (scope, idempotency_key) DO NOTHING
            """,
            tok_hash,
            tok_hash,
        )
    response.delete_cookie(settings.cookie_name, path="/")
    response.delete_cookie(settings.csrf_cookie_name, path="/")
    await write_audit_event(
        db,
        actor_id=actor.user_id,
        actor_role=actor.role,
        action="AUTH_LOGOUT",
        target_type="user",
        target_id=actor.user_id,
        outcome="SUCCESS",
        request_id=get_request_id(request),
    )
    return {"status": "logged_out"}


@router.get("/me")
async def me(actor: Actor = Depends(require_role("VIEWER"))) -> dict:
    return {
        "user_id": actor.user_id,
        "username": actor.username,
        "role": actor.role,
    }
