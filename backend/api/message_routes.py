"""
CIPHER — Message Detection API Route
"""

from fastapi import APIRouter, HTTPException, status
from backend.schemas.schemas import MessageCheckRequest, DetectionResponse
from backend.services.message_detector import detect_message_scam
from src.database import log_analysis

router = APIRouter(prefix="/api/detect", tags=["Message Detection"])

@router.post("/message", response_model=DetectionResponse)
async def check_message(payload: MessageCheckRequest):
    if not payload.text or not payload.text.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please enter a message to analyze."
        )
    result = detect_message_scam(payload.text)
    log_analysis(
        text=payload.text,
        categories=result.get("risk_level", "UNKNOWN"),
        risk_score=result.get("risk_score", 0),
        explanation=result.get("reasons", [])
    )
    return result
