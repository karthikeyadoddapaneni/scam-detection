"""
CIPHER — Phone Number Risk API Route
"""

from fastapi import APIRouter, HTTPException, status
from backend.schemas.schemas import PhoneCheckRequest, DetectionResponse
from backend.services.phone_detector import detect_phone_risk
from src.database import log_analysis

router = APIRouter(prefix="/api/detect", tags=["Phone Detection"])

@router.post("/phone", response_model=DetectionResponse)
async def check_phone(payload: PhoneCheckRequest):
    if not payload.phone_number or not payload.phone_number.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please enter a valid phone number."
        )
    result = detect_phone_risk(payload.phone_number)
    log_analysis(
        text=payload.phone_number,
        categories=result.get("risk_level", "UNABLE_TO_VERIFY"),
        risk_score=result.get("risk_score") or 0,
        explanation=result.get("reasons", [])
    )
    return result
