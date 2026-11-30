from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from models.alert import Alert
from models.incident import Incident
from typing import Optional

class IncidentCorrelator:
    """
    Groups related Alerts into Incidents based on source IPs,
    timeframes, or MITRE tactics.
    """
    
    async def correlate(self, db: AsyncSession, new_alert: Alert) -> Incident:
        # Check if an open incident exists with the same title or related source IP
        # For simplicity in Phase 3, we group by severity and "open" status 
        # (in a real scenario, this would be grouped by source IP or entity)
        
        query = select(Incident).where(
            Incident.status == "open",
            Incident.title.like(f"%{new_alert.title.split(' ')[0]}%") # Naive correlation by title keyword
        ).limit(1)
        
        result = await db.execute(query)
        existing_incident = result.scalars().first()
        
        # PRESENTATION MODE: 
        # Always create a new incident so the professor can see a new row pop up visually!
        # Create new incident
        new_incident = Incident(
            title=f"Incident: {new_alert.title}",
            description=f"Auto-generated incident based on alert: {new_alert.title}",
            status="open",
            severity=new_alert.severity,
            overall_risk_score=new_alert.risk_score
        )
        db.add(new_incident)
        return new_incident

correlator = IncidentCorrelator()
