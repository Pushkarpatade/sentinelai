"""SentinelAI 2.0 Security Core: AES-256-GCM Password Vault, JWT, RBAC & Zero-Trust Geofencing."""

import base64
import hashlib
import hmac
import math
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from jose import JWTError, jwt

from core.config import settings

# ==============================================================================
# 1. ROLE-BASED ACCESS CONTROL (RBAC) PERMISSION MATRIX
# ==============================================================================
ROLE_PERMISSIONS: dict[str, list[str]] = {
    "SOC_ADMIN": [
        "view_dashboard",
        "view_incidents",
        "run_ai_investigation",
        "execute_quarantine",
        "unblock_ip",
        "run_attack_lab",
        "edit_settings",
        "export_reports",
        "use_chatbot",
        "view_audit_logs",
        "manage_users",
    ],
    "SENIOR_ANALYST": [
        "view_dashboard",
        "view_incidents",
        "run_ai_investigation",
        "execute_quarantine",
        "run_attack_lab",
        "export_reports",
        "use_chatbot",
        "view_audit_logs",
    ],
    "JUNIOR_VIEWER": [
        "view_dashboard",
        "view_incidents",
        "export_reports",
        "use_chatbot",
        "view_audit_logs",
    ],
}

ROLE_DISPLAY_NAMES: dict[str, str] = {
    "SOC_ADMIN": "Chief SOC Admin (Full Control)",
    "SENIOR_ANALYST": "Senior SOC Analyst (Tier-2 Responder)",
    "JUNIOR_VIEWER": "Junior Analyst (Read-Only Viewer)",
}


def get_permissions_for_role(role: str) -> list[str]:
    return ROLE_PERMISSIONS.get(role, ROLE_PERMISSIONS["JUNIOR_VIEWER"])


# ==============================================================================
# 2. AES-256-GCM AUTHENTICATED PASSWORD CRYPTOGRAPHY
# ==============================================================================
def _derive_aes256_key(salt: bytes) -> bytes:
    """Derive a 256-bit AES key using PBKDF2-HMAC-SHA256 from master secret + salt."""
    master = f"{settings.AES_MASTER_KEY}:{settings.SECRET_KEY}".encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256 bits
        salt=salt,
        iterations=100_000,
    )
    return kdf.derive(master)


def encrypt_password_aes256(plain_password: str, email: str) -> str:
    """Encrypt a password using AES-256-GCM with per-user salt, 96-bit nonce, and email AAD."""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_aes256_key(salt)
    aesgcm = AESGCM(key)
    aad = email.strip().lower().encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, plain_password.encode("utf-8"), aad)
    return (
        f"aes256gcm$"
        f"{base64.urlsafe_b64encode(salt).decode('ascii')}$"
        f"{base64.urlsafe_b64encode(nonce).decode('ascii')}$"
        f"{base64.urlsafe_b64encode(ciphertext).decode('ascii')}"
    )


def verify_password_aes256(plain_password: str, stored_value: str, email: str) -> bool:
    """Decrypt AES-256-GCM stored password and verify in constant time."""
    try:
        parts = stored_value.split("$")
        if len(parts) != 4 or parts[0] != "aes256gcm":
            return False
        salt = base64.urlsafe_b64decode(parts[1])
        nonce = base64.urlsafe_b64decode(parts[2])
        ciphertext = base64.urlsafe_b64decode(parts[3])
        key = _derive_aes256_key(salt)
        aesgcm = AESGCM(key)
        aad = email.strip().lower().encode("utf-8")
        decrypted = aesgcm.decrypt(nonce, ciphertext, aad).decode("utf-8")
        return hmac.compare_digest(decrypted, plain_password)
    except Exception:
        return False


# ==============================================================================
# 3. MFA OTP GENERATION & HASHING
# ==============================================================================
def generate_otp_code() -> str:
    """Generate a cryptographically secure 6-digit OTP."""
    return f"{secrets.randbelow(900000) + 100000}"


def hash_otp(otp_code: str, challenge_id: str) -> str:
    """Hash OTP with challenge salt using SHA-256."""
    return hashlib.sha256(f"{challenge_id}:{otp_code}:{settings.SECRET_KEY}".encode("utf-8")).hexdigest()


def mask_email(email: str) -> str:
    if "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    prefix = local[:3] if len(local) >= 3 else local[:1]
    return f"{prefix}***@{domain}"


# ==============================================================================
# 4. ZERO-TRUST GEOFENCING & CONTEXT-AWARE ACCESS EVALUATION
# ==============================================================================
def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Calculate great-circle distance in kilometers between two GPS coordinates."""
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return r * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def evaluate_zero_trust_location(
    *,
    allowed_zone: str,
    allowed_city: str,
    target_lat: float | None,
    target_lon: float | None,
    radius_km: float,
    login_zone: str,
    login_city: str,
    login_lat: float | None,
    login_lon: float | None,
) -> tuple[bool, float | None, str]:
    """
    Zero-Trust Conditional Access Location Check:
    - GLOBAL_OVERRIDE users (Chief SOC Admin) can authenticate from any verified location (with MFA).
    - Campus/SOC-restricted users (e.g. Sanchit & Sarang) MUST be inside the MIT ADT Campus Geofence.
      Attempts from Hometown / Unauthorized External Zones are HARD-BLOCKED before OTP issuance.
    """
    if allowed_zone == "GLOBAL_OVERRIDE":
        return (
            True,
            0.0,
            f"Global Admin Override granted for {login_city} (Mandatory Email OTP MFA enforced).",
        )

    distance_km: float | None = None
    if (
        target_lat is not None
        and target_lon is not None
        and login_lat is not None
        and login_lon is not None
    ):
        distance_km = round(haversine_km(target_lat, target_lon, login_lat, login_lon), 2)

    if login_zone != allowed_zone:
        dist_note = f" ({distance_km} km outside perimeter)" if distance_km is not None else ""
        return (
            False,
            distance_km,
            (
                f"ZERO-TRUST GEOFENCE VIOLATION: Access from '{login_city}'{dist_note} is DENIED. "
                f"This account is strictly bound to Authorized Zone '{allowed_city}' (MIT ADT Campus SOC)."
            ),
        )

    if distance_km is not None and distance_km > radius_km:
        return (
            False,
            distance_km,
            (
                f"ZERO-TRUST GEOFENCE VIOLATION: Detected location '{login_city}' is {distance_km} km "
                f"from {allowed_city} (max allowed radius: {radius_km} km)."
            ),
        )

    return (
        True,
        distance_km or 0.0,
        f"Geofence Verified: Inside Authorized Zone '{allowed_city}' ({distance_km or 0.0} km from SOC HQ).",
    )


# ==============================================================================
# 5. SIGNED JWT SESSION TOKENS
# ==============================================================================
def create_access_token(payload: dict[str, Any], expires_minutes: int | None = None) -> str:
    to_encode = payload.copy()
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=expires_minutes or settings.ACCESS_TOKEN_EXPIRE_MINUTES
    )
    to_encode.update({"exp": expire, "iat": datetime.now(timezone.utc)})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any] | None:
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    except JWTError:
        return None
