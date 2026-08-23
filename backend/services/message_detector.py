"""
CIPHER — Message Scam Detector Service
Loads trained ML model + vectorizer & extracts detectable indicators.
"""

import os
import re
import pickle
from typing import Dict, Any
from backend.utils.risk_engine import RiskEngine

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "models", "message_model.pkl")
VEC_PATH = os.path.join(BASE_DIR, "models", "message_vectorizer.pkl")

# Singleton Model Holder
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


def detect_message_scam(text: str) -> Dict[str, Any]:
    text_str = (text or "").strip()
    if not text_str:
        return RiskEngine.build_unified_response(
            risk_score=0,
            default_high_class="likely_safe",
            reasons=["Empty message provided."],
            recommendations=["Enter valid message text to analyze."]
        )

    _load_artifacts()
    t_lower = text_str.lower()
    reasons = []
    recommendations = []
    
    # Feature & Indicator Extraction
    has_urgency = bool(re.search(r"\b(immediately|urgent|urgently|within 24 hours|today|expires|final notice|account suspended|deactivated)\b", t_lower))
    has_credentials = bool(re.search(r"\b(otp|password|passcode|pin|cvv|netbanking|login credentials|verify your account)\b", t_lower))
    has_financial = bool(re.search(r"\b(wire|send ₹|send \$|pay ₹|pay \$|transfer|bitcoin|btc|crypto|gift card|registration fee|upi)\b", t_lower))
    has_extortion = bool(re.search(r"\b(publish|leak|expose|private photos|intimate|recorded video|webcam|tell your family)\b", t_lower))
    has_reward = bool(re.search(r"\b(congratulations|won \$|won ₹|lottery|winner|free iphone|guaranteed profit|double your money)\b", t_lower))
    has_link = bool(re.search(r"(https?://|www\.|\.xyz|\.top|\.ml|bit\.ly|tinyurl)", t_lower))

    if has_urgency:
        reasons.append("Urgency-based language detected pushing immediate action without verification.")
    if has_credentials:
        reasons.append("Direct request for sensitive authentication credentials, OTPs, or PIN secrets.")
    if has_financial:
        reasons.append("Unsolicited payment demand or digital money transfer directive.")
    if has_extortion:
        reasons.append("Extortion threat language targeting personal reputation.")
    if has_reward:
        reasons.append("Unrealistic prize, lottery, or guaranteed reward claim.")
    if has_link:
        reasons.append("Contains suspicious external web link.")

    # Model Probability Prediction
    if _model is not None and _vectorizer is not None:
        X_vec = _vectorizer.transform([text_str])
        prob = float(_model.predict_proba(X_vec)[0][1])
        base_score = int(prob * 100)
    else:
        base_score = 0

    # Heuristic adjustment for explicit threats
    if has_credentials or has_extortion:
        base_score = max(base_score, 85)
    elif has_urgency and has_link:
        base_score = max(base_score, 75)
    elif has_reward and has_link:
        base_score = max(base_score, 70)

    # Recommendations based on score
    if base_score > 70:
        recommendations = [
            "Do not click any links or scan QR codes in this message.",
            "Never share OTPs, passwords, or PIN numbers with anyone.",
            "Verify the sender independently through official organization helplines."
        ]
    elif base_score > 40:
        recommendations = [
            "Exercise caution and double-check sender details.",
            "Do not transfer funds or share personal details."
        ]
    else:
        recommendations = [
            "Message displays standard characteristics. Practice regular digital safety."
        ]

    return RiskEngine.build_unified_response(
        risk_score=min(100, base_score),
        default_high_class="potential_scam",
        reasons=reasons if reasons else ["No pressure tactics or credential harvest indicators detected."],
        recommendations=recommendations
    )
