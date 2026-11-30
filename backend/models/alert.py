from sqlalchemy import Column, Integer, String, JSON, DateTime, ForeignKey, Float
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from core.database import Base

class Alert(Base):
    __tablename__ = "alerts"
    
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    description = Column(String, nullable=True)
    severity = Column(String, index=True, nullable=False) # "low", "medium", "high", "critical"
    status = Column(String, index=True, default="new") # "new", "in_progress", "resolved"
    mitre_technique = Column(String, index=True, nullable=True)
    event_id = Column(Integer, ForeignKey("security_events.id"), nullable=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True)
    risk_score = Column(Float, default=0.0)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    # incident = relationship("Incident", back_populates="alerts")
