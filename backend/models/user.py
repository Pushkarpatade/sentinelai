from sqlalchemy import Column, Integer, String, Boolean, DateTime, Float
from sqlalchemy.sql import func
from core.database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    full_name = Column(String, nullable=False, default="SOC Analyst")
    email = Column(String, unique=True, index=True, nullable=False)
    # Stores AES-256-GCM authenticated ciphertext: aes256gcm$<salt>$<nonce>$<ciphertext>
    hashed_password = Column(String, nullable=False)
    # RBAC role: SOC_ADMIN | SENIOR_ANALYST | JUNIOR_VIEWER
    role = Column(String, nullable=False, default="JUNIOR_VIEWER")
    department = Column(String, nullable=False, default="Cyber Defense SOC")
    # Zero-Trust Context-Aware Geofencing & Conditional Access Policy
    allowed_zone = Column(String, nullable=False, default="MIT_ADT_CAMPUS_SOC")
    allowed_city = Column(String, nullable=False, default="Pune (MIT ADT Campus)")
    geo_lat = Column(Float, nullable=True, default=18.4901)
    geo_lon = Column(Float, nullable=True, default=74.0255)
    geo_radius_km = Column(Float, nullable=False, default=15.0)
    mfa_enabled = Column(Boolean, default=True)
    is_active = Column(Boolean, default=True)
    is_superuser = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
