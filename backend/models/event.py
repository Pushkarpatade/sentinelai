from sqlalchemy import Column, Integer, String, JSON, DateTime, Float
from sqlalchemy.sql import func
from core.database import Base

class SecurityEvent(Base):
    __tablename__ = "security_events"
    
    id = Column(Integer, primary_key=True, index=True)
    source = Column(String, index=True, nullable=False) # e.g. "suricata", "wazuh", "synthetic"
    event_type = Column(String, index=True, nullable=False)
    timestamp = Column(DateTime(timezone=True), default=func.now(), index=True)
    source_ip = Column(String, index=True, nullable=True)
    destination_ip = Column(String, index=True, nullable=True)
    raw_data = Column(JSON, nullable=False)
    normalized_data = Column(JSON, nullable=True)
    risk_score = Column(Float, default=0.0)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
