import hmac

from fastapi import HTTPException


def require_sensor_token(provided_token: str | None, expected_token: str | None, sensor_name: str) -> None:
    """Fail closed when the sensor integration credential is missing or invalid."""
    if not expected_token:
        raise HTTPException(
            status_code=503,
            detail=f"{sensor_name} integration is not configured: set its ingest token.",
        )
    if not provided_token or not hmac.compare_digest(provided_token, expected_token):
        raise HTTPException(status_code=401, detail="Invalid sensor credentials")
