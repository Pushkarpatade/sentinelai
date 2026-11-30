from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from core.database import get_db
from core.config import settings
from core.incident_correlator import correlator
from core.sensor_auth import require_sensor_token
from models.alert import Alert
from models.event import SecurityEvent

router = APIRouter()


def _parse_timestamp(value: Any) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise HTTPException(status_code=422, detail="timestamp must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="timestamp must be an ISO-8601 string") from exc
    if parsed.tzinfo is None:
        raise HTTPException(status_code=422, detail="timestamp must include a timezone")
    return parsed


async def _require_json_object(request: Request) -> dict[str, Any]:
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Request body must be valid JSON") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Request body must be a JSON object")
    return payload


async def _save_alert_event(
    db: AsyncSession,
    *,
    source: str,
    event_type: str,
    source_ip: str | None,
    destination_ip: str | None,
    timestamp: datetime | None,
    raw_data: dict[str, Any],
    normalized_data: dict[str, Any],
    title: str,
    description: str,
    severity: str,
    risk_score: float,
    mitre_technique: str | None,
) -> tuple[SecurityEvent, Alert, int]:
    event = SecurityEvent(
        source=source,
        event_type=event_type,
        timestamp=timestamp or datetime.now().astimezone(),
        source_ip=source_ip,
        destination_ip=destination_ip,
        raw_data=raw_data,
        normalized_data=normalized_data,
    )
    db.add(event)
    await db.flush()

    alert = Alert(
        title=title,
        description=description,
        severity=severity,
        risk_score=risk_score,
        mitre_technique=mitre_technique,
        event_id=event.id,
    )
    db.add(alert)
    await db.flush()

    incident = await correlator.correlate(db, alert)
    await db.flush()
    alert.incident_id = incident.id
    await db.commit()
    await db.refresh(event)
    await db.refresh(alert)
    await db.refresh(incident)
    return event, alert, incident.id


@router.post("/suricata")
async def ingest_suricata(
    request: Request,
    x_api_key: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
):
    """Ingest one Suricata EVE alert while preserving its native evidence."""
    require_sensor_token(x_api_key, settings.SURICATA_INGEST_TOKEN, "Suricata")
    payload = await _require_json_object(request)
    if payload.get("event_type") != "alert":
        raise HTTPException(status_code=422, detail="Only Suricata EVE alert records are accepted")

    alert_data = payload.get("alert")
    if not isinstance(alert_data, dict):
        raise HTTPException(status_code=422, detail="Suricata alert object is required")

    signature = alert_data.get("signature")
    if not isinstance(signature, str) or not signature.strip():
        raise HTTPException(status_code=422, detail="Suricata alert signature is required")

    try:
        native_severity = int(alert_data.get("severity", 2))
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail="Suricata severity must be an integer") from exc

    severity_map = {1: ("critical", 95.0), 2: ("high", 75.0), 3: ("medium", 50.0), 4: ("low", 25.0)}
    severity, risk_score = severity_map.get(native_severity, ("medium", 50.0))
    source_ip = payload.get("src_ip")
    destination_ip = payload.get("dest_ip")
    if source_ip is not None and not isinstance(source_ip, str):
        raise HTTPException(status_code=422, detail="src_ip must be a string")
    if destination_ip is not None and not isinstance(destination_ip, str):
        raise HTTPException(status_code=422, detail="dest_ip must be a string")

    signature_id = alert_data.get("signature_id")
    normalized = {
        "signature": signature,
        "signature_id": signature_id,
        "native_severity": native_severity,
        "category": alert_data.get("category"),
        "action": alert_data.get("action"),
        "flow_id": payload.get("flow_id"),
        "sensor_interface": payload.get("in_iface"),
        "protocol": payload.get("proto"),
    }
    event, alert, incident_id = await _save_alert_event(
        db,
        source="suricata",
        event_type=signature,
        source_ip=source_ip,
        destination_ip=destination_ip,
        timestamp=_parse_timestamp(payload.get("timestamp")),
        raw_data=payload,
        normalized_data=normalized,
        title=f"[Suricata] {signature} from {source_ip}" if source_ip else f"[Suricata] {signature}",
        description=f"Suricata rule {signature_id or 'unknown'} matched. Native severity: {native_severity}.",
        severity=severity,
        risk_score=risk_score,
        mitre_technique=None,
    )
    return {
        "status": "accepted",
        "sensor": "suricata",
        "event_id": event.id,
        "alert_id": alert.id,
        "incident_id": incident_id,
    }


@router.post("/wazuh")
async def ingest_wazuh(
    request: Request,
    x_api_key: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
):
    """Ingest one Wazuh manager alert and preserve its native rule/agent metadata."""
    require_sensor_token(x_api_key, settings.WAZUH_INGEST_TOKEN, "Wazuh")
    payload = await _require_json_object(request)
    rule = payload.get("rule")
    if not isinstance(rule, dict):
        raise HTTPException(status_code=422, detail="Wazuh rule object is required")

    try:
        level = rule.get("level")
        if isinstance(level, bool):
            raise ValueError
        level = int(level)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail="Wazuh rule.level must be an integer") from exc
    if not 0 <= level <= 15:
        raise HTTPException(status_code=422, detail="Wazuh rule.level must be between 0 and 15")

    description = rule.get("description")
    if not isinstance(description, str) or not description.strip():
        raise HTTPException(status_code=422, detail="Wazuh rule.description is required")

    agent = payload.get("agent") or {}
    data = payload.get("data") or {}
    if not isinstance(agent, dict) or not isinstance(data, dict):
        raise HTTPException(status_code=422, detail="Wazuh agent and data fields must be objects")

    source_ip = data.get("srcip")
    destination_ip = data.get("dstip")
    mitre = rule.get("mitre") or {}
    if not isinstance(mitre, dict):
        mitre = {}
    technique_ids = mitre.get("id", [])
    if isinstance(technique_ids, str):
        technique_ids = [technique_ids]
    if not isinstance(technique_ids, list) or any(not isinstance(item, str) for item in technique_ids):
        technique_ids = []
    technique = ", ".join(technique_ids) or None

    if level >= 12:
        severity = "critical"
    elif level >= 8:
        severity = "high"
    elif level >= 4:
        severity = "medium"
    else:
        severity = "low"
    risk_score = round((level / 15) * 100, 1)
    rule_id = rule.get("id")
    agent_id = agent.get("id")
    normalized = {
        "rule_id": rule_id,
        "rule_level": level,
        "rule_groups": rule.get("groups", []),
        "mitre_technique_ids": technique_ids,
        "agent_id": agent_id,
        "agent_name": agent.get("name"),
        "agent_ip": agent.get("ip"),
        "manager_name": (payload.get("manager") or {}).get("name")
        if isinstance(payload.get("manager") or {}, dict)
        else None,
        "source_alert_id": payload.get("id"),
    }
    event, alert, incident_id = await _save_alert_event(
        db,
        source="wazuh",
        event_type=description,
        source_ip=source_ip if isinstance(source_ip, str) else None,
        destination_ip=destination_ip if isinstance(destination_ip, str) else None,
        timestamp=_parse_timestamp(payload.get("timestamp")),
        raw_data=payload,
        normalized_data=normalized,
        title=f"[Wazuh rule {rule_id or 'unknown'}] {description} from {source_ip}" if source_ip else f"[Wazuh rule {rule_id or 'unknown'}] {description}",
        description=f"Wazuh rule level {level}; agent {agent.get('name') or agent_id or 'unknown'}.",
        severity=severity,
        risk_score=risk_score,
        mitre_technique=technique,
    )
    return {
        "status": "accepted",
        "sensor": "wazuh",
        "event_id": event.id,
        "alert_id": alert.id,
        "incident_id": incident_id,
    }
