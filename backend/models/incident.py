from sqlalchemy import Column, Integer, String, JSON, DateTime, Float, Boolean
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from core.database import Base

class Incident(Base):
    __tablename__ = "incidents"
    
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    description = Column(String, nullable=True)
    status = Column(String, index=True, default="open") # "open", "investigating", "resolved", "closed"
    severity = Column(String, index=True, nullable=False)
    overall_risk_score = Column(Float, default=0.0)
    summary = Column(String, nullable=True) # AI generated summary
    recommendation = Column(String, nullable=True) # AI generated recommendation
    
    # SentinelAI 2.0 Multi-Agent AI (LangGraph) & XAI Fields
    multi_agent_dossier = Column(JSON, nullable=True) # Full 5-agent state, proofs, and consensus
    intelligent_risk_score = Column(Float, default=0.0)
    mitre_techniques = Column(JSON, nullable=True)
    xai_grounding_score = Column(Float, default=0.0)
    hallucination_detected = Column(Boolean, default=False)
    soar_status = Column(String, default="pending") # "pending", "contained", "rolled_back"
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    # alerts = relationship("Alert", back_populates="incident")
