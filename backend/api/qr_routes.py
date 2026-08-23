"""
CIPHER — QR Code Image Detection API Route
"""

from fastapi import APIRouter, File, UploadFile, HTTPException, status
from backend.schemas.schemas import DetectionResponse
from backend.services.qr_detector import detect_qr_code
from src.database import log_analysis

router = APIRouter(prefix="/api/detect", tags=["QR Code Detection"])

@router.post("/qr", response_model=DetectionResponse)
async def check_qr(file: UploadFile = File(...)):
    if not file.content_type.startswith("image/"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Please upload a valid QR code image file."
        )
    contents = await file.read()
    result = detect_qr_code(contents)
    log_analysis(
        text=result.get("decoded_content") or "QR Image",
        categories=result.get("risk_level", "UNKNOWN"),
        risk_score=result.get("risk_score") or 0,
        explanation=result.get("reasons", [])
    )
    return result
