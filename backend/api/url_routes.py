"""
CIPHER — URL / Website Detection API Route
"""

from fastapi import APIRouter, HTTPException, status
from backend.schemas.schemas import UrlCheckRequest, DetectionResponse
from backend.services.url_detector import detect_url_phishing
from src.database import log_analysis

router = APIRouter(prefix="/api/detect", tags=["URL Detection"])

@router.post("/url", response_model=DetectionResponse)
async def check_url(payload: UrlCheckRequest):
    if not payload.url or not payload.url.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please enter a valid website link."
        )
    result = detect_url_phishing(payload.url)
    log_analysis(
        text=payload.url,
        categories=result.get("risk_level", "UNKNOWN"),
        risk_score=result.get("risk_score", 0),
        explanation=result.get("reasons", [])
    )
    return result
