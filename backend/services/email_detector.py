"""
CIPHER — Email Scam & Phishing Detector Service
Analyzes subject, body, sender address, and embedded links using ML model & rule engine.
"""

import os
import re
import pickle
from typing import Dict, Any, List, Optional
from backend.utils.risk_engine import RiskEngine

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "models", "email_model.pkl")
VEC_PATH = os.path.join(BASE_DIR, "models", "email_vectorizer.pkl")

_model = None
_vectorizer = None


def _load_artifacts():
    global _model, _vectorizer
    if _model is None and os.path.exists(MODEL_PATH):
        with open(MODEL_PATH, "rb") as f:
            _model = pickle.load(f)
    if _vectorizer is None and os.path.exists(VEC_PATH):
        with open(VEC_PATH, "rb") as f:
            _vectorizer = pickle.load(f)


def detect_email_scam(
    subject: Optional[str],
    body: str,
    sender: Optional[str] = None,
    links: Optional[List[str]] = None
) -> Dict[str, Any]:
    full_text = f"{subject or ''} {body}".strip()
    if not full_text:
        return RiskEngine.build_unified_response(
            risk_score=0,
            default_high_class="likely_safe",
            reasons=["Empty email content."],
            recommendations=["Provide email subject or body to analyze."]
        )

    _load_artifacts()
    t_lower = full_text.lower()
    reasons = []
    recommendations = []

    # Rule checks
    has_urgency = bool(re.search(r"\b(action required|account suspended|deactivated|within 24 hours|immediate action|security alert)\b", t_lower))
    has_credentials = bool(re.search(r"\b(verify your account|update password|login credentials|confirm pin|security check)\b", t_lower))
    has_financial = bool(re.search(r"\b(billing error|payment failed|tax refund|wire transfer|invoice attached)\b", t_lower))
    has_suspicious_sender = bool(sender and re.search(r"(@(gmail|yahoo|hotmail|outlook)\.com)", sender.lower()) and ("bank" in t_lower or "security" in t_lower))

    if has_urgency:
        reasons.append("High-urgency subject/body phrasing coercing quick user response.")
    if has_credentials:
        reasons.append("Credential verification or account login prompt detected.")
    if has_financial:
        reasons.append("Unverified invoice or billing dispute reference.")
    if has_suspicious_sender:
        reasons.append("Official/corporate claims originating from a generic public email provider address.")

    if links:
        for link in links:
            if re.search(r"(\.xyz|\.top|\.ml|\.tk|bit\.ly|tinyurl|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", link.lower()):
                reasons.append(f"Embedded suspicious URL detected: {link}")

    # ML Model Prediction
    if _model is not None and _vectorizer is not None:
        X_vec = _vectorizer.transform([full_text])
        prob = float(_model.predict_proba(X_vec)[0][1])
        base_score = int(prob * 100)
    else:
        base_score = 0

    if has_credentials and (has_urgency or links):
        base_score = max(base_score, 88)
    elif has_suspicious_sender:
        base_score = max(base_score, 78)

    if base_score > 70:
        recommendations = [
            "Do not click any embedded links or open unexpected email attachments.",
            "Inspect the sender's full email address header for spoofing.",
            "Contact your organization's IT/Security team or company support directly."
        ]
    elif base_score > 40:
        recommendations = [
            "Verify the email request via an official separate communication channel."
        ]
    else:
        recommendations = [
            "Email structure appears standard. Practice standard inbox security."
        ]

    return RiskEngine.build_unified_response(
        risk_score=min(100, base_score),
        default_high_class="phishing",
        reasons=reasons if reasons else ["No urgent credential harvesting or deceptive link indicators found."],
        recommendations=recommendations
    )
