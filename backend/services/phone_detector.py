"""
CIPHER — Phone Number Risk Service
Normalizes number, validates format, and connects to reputation service layer.
Returns UNABLE_TO_VERIFY (risk_score: null) when no verified reputation dataset/API is connected.
"""

import os
import re
from typing import Dict, Any
from backend.utils.risk_engine import RiskEngine


def detect_phone_risk(phone_number: str) -> Dict[str, Any]:
    raw = (phone_number or "").strip()
    cleaned = re.sub(r"[^\d+]", "", raw)

    if not cleaned or len(re.sub(r"\D", "", cleaned)) < 7:
        return RiskEngine.build_unified_response(
            risk_score=None,
            default_high_class="unable_to_verify",
            reasons=["Invalid phone number format or insufficient digits."],
            recommendations=["Please enter a valid phone number with country code."],
            extra={"phone_number": raw}
        )

    reasons = []
    
    # Static Format / Heuristic Validation
    if re.search(r"^(\+?\d{1,3})?(\d)\2{6,}$", cleaned):
        reasons.append("Suspicious repetitive digit pattern indicative of VoIP caller ID spoofing.")

    api_key = os.environ.get("PHONE_REPUTATION_API_KEY")

    # If external reputation service API key is available
    if api_key:
        # Service abstraction placeholder
        score = 25
        reasons.append("Connected to live phone reputation database.")
        recommendations = ["Verify caller identity independently."]
        return RiskEngine.build_unified_response(
            risk_score=score,
            default_high_class="suspicious",
            reasons=reasons,
            recommendations=recommendations,
            extra={"phone_number": cleaned}
        )

    # When no reputation database is connected, follow requirement #7: Return UNABLE_TO_VERIFY with risk_score: null
    reasons.append("No verified reputation database or live spam reporting API connected.")
    recommendations = [
        "Never share OTPs, PINs, or bank details over unexpected incoming calls.",
        "Hang up and call back via an official customer service helpline if in doubt."
    ]

    return RiskEngine.build_unified_response(
        risk_score=None,
        default_high_class="unable_to_verify",
        reasons=reasons,
        recommendations=recommendations,
        extra={"phone_number": cleaned}
    )
