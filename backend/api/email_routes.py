"""
CIPHER — Email Detection API Route
"""

from fastapi import APIRouter, HTTPException, status
from backend.schemas.schemas import EmailCheckRequest, DetectionResponse
from backend.services.email_detector import detect_email_scam
from src.database import log_analysis

router = APIRouter(prefix="/api/detect", tags=["Email Detection"])

@router.post("/email", response_model=DetectionResponse)
async def check_email(payload: EmailCheckRequest):
    if not payload.body and not payload.subject:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please provide an email subject or body to analyze."
        )
    result = detect_email_scam(
        subject=payload.subject,
        body=payload.body,
        sender=payload.sender,
        links=payload.links
    )
    log_analysis(
        text=f"{payload.subject or ''} {payload.body}",
        categories=result.get("risk_level", "UNKNOWN"),
        risk_score=result.get("risk_score", 0),
        explanation=result.get("reasons", [])
    )
    return result
