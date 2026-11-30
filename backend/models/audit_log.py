from sqlalchemy import Column, Integer, String, DateTime, Text
from sqlalchemy.sql import func
from core.database import Base


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    actor_username = Column(String, nullable=False, index=True)
    actor_role = Column(String, nullable=False)
    action = Column(String, nullable=False, index=True)
    target = Column(String, nullable=False)
    client_ip = Column(String, nullable=True)
    location_zone = Column(String, nullable=True)
    status = Column(String, nullable=False)  # SUCCESS | BLOCKED_GEOFENCE | BLOCKED_RBAC | MFA_SENT | MFA_FAILED
    details = Column(Text, nullable=False)
