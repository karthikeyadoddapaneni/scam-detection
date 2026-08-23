"""
CIPHER — Pydantic Request & Response Schemas
"""

from pydantic import BaseModel, Field
from typing import List, Optional, Any, Dict

# Requests
class MessageCheckRequest(BaseModel):
    text: str = Field(..., example="Congratulations! You won ₹50,000. Click here immediately.")

class EmailCheckRequest(BaseModel):
    subject: Optional[str] = Field(None, example="Your account requires verification")
    body: str = Field(..., example="Click here to verify your account credentials.")
    sender: Optional[str] = Field(None, example="security@bank-verify.xyz")
    links: Optional[List[str]] = Field(default=[], example=["http://bank-verify.xyz/login"])

class UrlCheckRequest(BaseModel):
    url: str = Field(..., example="https://example.com")

class PhoneCheckRequest(BaseModel):
    phone_number: str = Field(..., example="+919876543210")

# Unified Response
class DetectionResponse(BaseModel):
    status: str = Field("success", example="success")
    risk_level: str = Field(..., example="HIGH_RISK")
    risk_score: Optional[int] = Field(None, example=88)
    classification: str = Field(..., example="potential_scam")
    reasons: List[str] = Field(..., example=["Urgency-based language detected"])
    recommendations: List[str] = Field(..., example=["Do not click links"])
    domain: Optional[str] = None
    phone_number: Optional[str] = None
    decoded_content: Optional[str] = None
    content_type: Optional[str] = None
    detection_sources: Optional[Dict[str, Any]] = None

class HealthResponse(BaseModel):
    status: str = Field("ok", example="ok")
    service: str = Field("CIPHER Backend", example="CIPHER Backend")
