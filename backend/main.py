from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from core.config import settings
from core.quarantine_manager import quarantine_manager
from core.rbac import ensure_rbac_schema_and_seed


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await ensure_rbac_schema_and_seed()
    yield


app = FastAPI(
    title=settings.PROJECT_NAME,
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    lifespan=lifespan,
)


# Zero Trust Host Quarantine Middleware
@app.middleware("http")
async def enforce_quarantine_middleware(request: Request, call_next):
    # Allow telemetry ingestion endpoints so sensor feeds & simulated attacks can always report to SOC
    if request.url.path.startswith("/api/v1/events/ingest") or request.url.path.startswith("/api/v1/events/sensors"):
        return await call_next(request)

    client_ip = request.client.host if request.client else None
    if client_ip and quarantine_manager.is_blocked(client_ip):
        return JSONResponse(
            status_code=403,
            content={
                "error": "Access Denied: Zero Trust Host Quarantine Enforced",
                "quarantined_ip": client_ip,
                "policy": "NIST SP 800-207 Zero Trust Isolation Active",
            },
        )
    return await call_next(request)


# Set up CORS: Support localhost, dynamic Vercel previews (*.vercel.app), and configured origins
raw_origins = [origin.strip() for origin in settings.CORS_ORIGINS.split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"https://.*\.vercel\.app|http://localhost:\d+|http://127\.0\.0\.1:\d+",
    allow_origins=raw_origins if raw_origins else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

from api.api import api_router  # noqa: E402

app.include_router(api_router, prefix=settings.API_V1_STR)


@app.get("/")
async def root_index():
    return {
        "status": "online",
        "service": "SentinelAI 2.0 Autonomous AI SOC Engine",
        "health": "/health",
        "docs": "/docs",
        "api_v1": settings.API_V1_STR,
    }


@app.get("/health")
async def health_check():
    return {"status": "ok", "project": settings.PROJECT_NAME}
