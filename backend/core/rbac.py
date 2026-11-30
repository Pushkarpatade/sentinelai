"""SentinelAI 2.0 RBAC Dependencies, Audit Logger & 3-User AES-256 Seeder."""

from typing import Any

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from core.database import AsyncSessionLocal, Base, engine, get_db
from core.security import (
    ROLE_DISPLAY_NAMES,
    decode_access_token,
    encrypt_password_aes256,
    get_permissions_for_role,
)
from models.audit_log import AuditLog
from models.user import User


SEED_USERS = [
    {
        "username": "pushkar",
        "full_name": "Pushkar Patade",
        "email": "pushkarpatade97@gmail.com",
        "plain_password": "Pushkar@SOC2026",
        "role": "SOC_ADMIN",
        "department": "Chief SOC Commander & Architecture",
        "allowed_zone": "GLOBAL_OVERRIDE",
        "allowed_city": "Global Emergency Access (MFA Mandatory)",
        "geo_lat": 18.4901,
        "geo_lon": 74.0255,
        "geo_radius_km": 20000.0,
        "is_superuser": True,
    },
    {
        "username": "sanchit",
        "full_name": "Sanchit Agalave",
        "email": "myselfaaglave27@gmail.com",
        "plain_password": "Sanchit@SOC2026",
        "role": "SENIOR_ANALYST",
        "department": "Tier-2 AI & Incident Response Lead",
        "allowed_zone": "MIT_ADT_CAMPUS_SOC",
        "allowed_city": "MIT ADT University Campus, Pune",
        "geo_lat": 18.4901,
        "geo_lon": 74.0255,
        "geo_radius_km": 15.0,
        "is_superuser": False,
    },
    {
        "username": "sarang",
        "full_name": "Sarang Bele",
        "email": "sarangbele121@gmail.com",
        "plain_password": "Sarang@SOC2026",
        "role": "JUNIOR_VIEWER",
        "department": "Tier-1 SOC Monitoring (Read-Only)",
        "allowed_zone": "MIT_ADT_CAMPUS_SOC",
        "allowed_city": "MIT ADT University Campus, Pune",
        "geo_lat": 18.4901,
        "geo_lon": 74.0255,
        "geo_radius_km": 15.0,
        "is_superuser": False,
    },
]


async def write_audit_log(
    db: AsyncSession,
    *,
    actor_username: str,
    actor_role: str,
    action: str,
    target: str,
    status: str,
    details: str,
    client_ip: str | None = None,
    location_zone: str | None = None,
) -> None:
    entry = AuditLog(
        actor_username=actor_username,
        actor_role=actor_role,
        action=action,
        target=target,
        client_ip=client_ip or "127.0.0.1",
        location_zone=location_zone or "MIT_ADT_CAMPUS_SOC",
        status=status,
        details=details,
    )
    db.add(entry)
    await db.commit()


async def ensure_rbac_schema_and_seed() -> None:
    """Safely upgrade SQLite users/audit_logs schema and seed the 3 AES-256-GCM team accounts."""
    async with engine.begin() as conn:
        # Ensure all models exist (creates audit_logs if missing; leaves incidents/alerts untouched)
        await conn.run_sync(Base.metadata.create_all)

        # Safely add new RBAC/Geofence columns to existing users table if created by older migration
        result = await conn.execute(text("PRAGMA table_info(users)"))
        existing_cols = {row[1] for row in result.fetchall()}
        migrations = [
            ("full_name", "VARCHAR NOT NULL DEFAULT 'SOC Analyst'"),
            ("role", "VARCHAR NOT NULL DEFAULT 'JUNIOR_VIEWER'"),
            ("department", "VARCHAR NOT NULL DEFAULT 'Cyber Defense SOC'"),
            ("allowed_zone", "VARCHAR NOT NULL DEFAULT 'MIT_ADT_CAMPUS_SOC'"),
            ("allowed_city", "VARCHAR NOT NULL DEFAULT 'MIT ADT University Campus, Pune'"),
            ("geo_lat", "FLOAT DEFAULT 18.4901"),
            ("geo_lon", "FLOAT DEFAULT 74.0255"),
            ("geo_radius_km", "FLOAT NOT NULL DEFAULT 15.0"),
            ("mfa_enabled", "BOOLEAN DEFAULT 1"),
        ]
        for col_name, col_def in migrations:
            if col_name not in existing_cols:
                await conn.execute(text(f"ALTER TABLE users ADD COLUMN {col_name} {col_def}"))

        # Safely add SentinelAI 2.0 Multi-Agent AI columns to incidents table
        inc_result = await conn.execute(text("PRAGMA table_info(incidents)"))
        existing_inc_cols = {row[1] for row in inc_result.fetchall()}
        inc_migrations = [
            ("multi_agent_dossier", "JSON DEFAULT NULL"),
            ("intelligent_risk_score", "FLOAT DEFAULT 0.0"),
            ("mitre_techniques", "JSON DEFAULT NULL"),
            ("xai_grounding_score", "FLOAT DEFAULT 0.0"),
            ("hallucination_detected", "BOOLEAN DEFAULT 0"),
            ("soar_status", "VARCHAR DEFAULT 'pending'"),
        ]
        for col_name, col_def in inc_migrations:
            if col_name not in existing_inc_cols:
                await conn.execute(text(f"ALTER TABLE incidents ADD COLUMN {col_name} {col_def}"))

    async with AsyncSessionLocal() as db:
        for spec in SEED_USERS:
            res = await db.execute(select(User).where(User.email == spec["email"]))
            existing = res.scalars().first()
            if not existing:
                encrypted_pw = encrypt_password_aes256(spec["plain_password"], spec["email"])
                user = User(
                    username=spec["username"],
                    full_name=spec["full_name"],
                    email=spec["email"],
                    hashed_password=encrypted_pw,
                    role=spec["role"],
                    department=spec["department"],
                    allowed_zone=spec["allowed_zone"],
                    allowed_city=spec["allowed_city"],
                    geo_lat=spec["geo_lat"],
                    geo_lon=spec["geo_lon"],
                    geo_radius_km=spec["geo_radius_km"],
                    mfa_enabled=True,
                    is_active=True,
                    is_superuser=spec["is_superuser"],
                )
                db.add(user)
        await db.commit()

        # Seed initial audit log entry if empty
        audit_res = await db.execute(select(AuditLog).limit(1))
        if not audit_res.scalars().first():
            db.add(
                AuditLog(
                    actor_username="System (Zero-Trust Vault)",
                    actor_role="SYSTEM",
                    action="RBAC_VAULT_INITIALIZED",
                    target="3 SOC Accounts (Pushkar, Sanchit, Sarang)",
                    client_ip="127.0.0.1",
                    location_zone="MIT_ADT_CAMPUS_SOC",
                    status="SUCCESS",
                    details="AES-256-GCM password vault, Email OTP MFA, and MIT ADT Geofence Conditional Access initialized.",
                )
            )
            await db.commit()


async def get_current_user_claims(
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Please log in with MFA to obtain a SentinelAI session token.",
        )
    token = authorization.split(" ", 1)[1].strip()
    claims = decode_access_token(token)
    if not claims:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session token. Please sign in again.",
        )
    return claims


def require_permission(permission: str):
    """FastAPI dependency that enforces RBAC permissions and logs blocked 403 attempts."""

    async def _checker(
        request: Request,
        claims: dict[str, Any] = Depends(get_current_user_claims),
        db: AsyncSession = Depends(get_db),
    ) -> dict[str, Any]:
        role = claims.get("role", "JUNIOR_VIEWER")
        perms = get_permissions_for_role(role)
        if permission not in perms:
            client_ip = request.client.host if request.client else "unknown"
            await write_audit_log(
                db,
                actor_username=claims.get("full_name") or claims.get("sub", "unknown"),
                actor_role=role,
                action="RBAC_ACCESS_DENIED",
                target=f"{request.method} {request.url.path}",
                client_ip=client_ip,
                location_zone=claims.get("location_zone", "UNKNOWN"),
                status="BLOCKED_RBAC",
                details=(
                    f"Zero-Trust RBAC blocked '{claims.get('full_name')}' ({ROLE_DISPLAY_NAMES.get(role, role)}) "
                    f"from executing '{permission}'. Elevated role required."
                ),
            )
            raise HTTPException(
                status_code=403,
                detail=(
                    f"RBAC Access Denied: Your role ({ROLE_DISPLAY_NAMES.get(role, role)}) is not authorized "
                    f"for '{permission}'. Only Senior Analysts / SOC Admins may perform this action."
                ),
            )
        return claims

    return _checker
