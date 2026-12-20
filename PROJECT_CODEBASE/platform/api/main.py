"""Operations API (FastAPI) entry point on port 8000."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
import sys
import uuid

# Ensure platform/ is importable without shadowing Python stdlib 'platform'
_PLATFORM_DIR = Path(__file__).resolve().parents[1]
if str(_PLATFORM_DIR) not in sys.path:
    sys.path.insert(0, str(_PLATFORM_DIR))

import asyncpg
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from shared.config import get_settings
from shared.db import DatabasePool
from shared.logging import get_json_logger

from .auth import router as auth_router
from .deps import APIError, get_request_id
from .routers.apps_and_telemetry import router as apps_router
from .routers.generalized import router as generalized_router
from .routers.incidents import router as incidents_router
from .routers.intelligence_and_audit import router as intel_router
from .routers.remediation import router as remediation_router

logger = get_json_logger("operations-api")

_DB_CONN_ERRORS = (
    OSError,
    TimeoutError,
    asyncpg.PostgresConnectionError,
    asyncpg.CannotConnectNowError,
    asyncpg.InterfaceError,
)


def create_app(db_dsn: str | None = None) -> FastAPI:
    settings = get_settings()
    dsn = db_dsn or settings.ops_db_url

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        pool = DatabasePool(dsn)
        app.state.db = pool
        try:
            await pool.connect()
            logger.info("operations-api started and connected to ops_db")
        except Exception as exc:
            # A06: Liveness must stay decoupled from ops_db availability at boot; pool connects lazily
            logger.warning("operations-api started while ops_db is unavailable (will retry lazily): %s", exc)
        try:
            yield
        finally:
            await pool.close()
            logger.info("operations-api closed ops_db connection pool")

    app = FastAPI(
        title="AIOps Operations API",
        version="1.0.0",
        openapi_url="/api/v1/openapi.json",
        docs_url="/api/v1/docs",
        lifespan=lifespan,
    )
    # Ensure app.state.db exists even when ASGI lifespan is not entered in unit tests
    app.state.db = DatabasePool(dsn)

    origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def request_id_middleware(request: Request, call_next):
        req_id = request.headers.get("X-Request-ID") or f"req_{uuid.uuid4().hex[:12]}"
        request.state.request_id = req_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = req_id
        return response

    @app.exception_handler(APIError)
    async def api_error_handler(request: Request, exc: APIError):
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "request_id": get_request_id(request),
                    "retryable": exc.retryable,
                }
            },
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": f"HTTP_{exc.status_code}",
                    "message": str(exc.detail),
                    "request_id": get_request_id(request),
                    "retryable": exc.status_code >= 500,
                }
            },
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        first = exc.errors()[0] if exc.errors() else {"msg": "Validation error"}
        loc = ".".join(str(p) for p in first.get("loc", []))
        msg = f"{loc}: {first.get('msg', 'Invalid request')}" if loc else str(first.get("msg", "Invalid request"))
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": msg,
                    "request_id": get_request_id(request),
                    "retryable": False,
                }
            },
        )

    async def db_unavailable_handler(request: Request, exc: Exception):
        req_id = get_request_id(request)
        logger.error("Database unavailable in request %s: %s", req_id, exc)
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "DB_UNAVAILABLE",
                    "message": "ops_db is currently unreachable.",
                    "request_id": req_id,
                    "retryable": True,
                }
            },
        )

    for _db_err_cls in _DB_CONN_ERRORS:
        app.add_exception_handler(_db_err_cls, db_unavailable_handler)

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        req_id = get_request_id(request)
        logger.exception("Unhandled error in request %s", req_id)
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_SERVER_ERROR",
                    "message": "An unexpected internal error occurred.",
                    "request_id": req_id,
                    "retryable": True,
                }
            },
        )

    @app.get("/health/live", tags=["health"])
    async def health_live() -> dict:
        return {"status": "alive"}

    @app.get("/health/ready", tags=["health"])
    async def health_ready(request: Request) -> JSONResponse:
        try:
            val = await request.app.state.db.fetchval("SELECT 1")
            if val == 1:
                return JSONResponse(status_code=200, content={"status": "ready", "database": "ops_db"})
        except Exception as exc:
            logger.error("Readiness check failed: %s", exc)
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": "DB_UNAVAILABLE",
                    "message": "ops_db readiness probe failed.",
                    "request_id": get_request_id(request),
                    "retryable": True,
                }
            },
        )

    app.include_router(auth_router)
    app.include_router(apps_router)
    app.include_router(incidents_router)
    app.include_router(remediation_router)
    app.include_router(intel_router)
    app.include_router(generalized_router)
    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    cfg = get_settings()
    uvicorn.run("api.main:app", host=cfg.api_host, port=cfg.api_port, reload=False)
