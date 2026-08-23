"""
CIPHER — URL & Website Phishing Detector Service
Combines TWO independent signals:
  Signal A: ML URL Classifier (Lexical Random Forest Model)
  Signal B: External URL Reputation & Threat-Intelligence Service
SAFE: Does not visit or execute submitted URLs.
"""

import os
import re
import pickle
import urllib.parse
import pandas as pd
from typing import Dict, Any
from backend.utils.risk_engine import RiskEngine
from backend.training.train_url import extract_url_features, WHITELIST_DOMAINS, SHORTENERS
from backend.services.reputation_service import get_url_reputation

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "models", "url_model.pkl")

_model = None


def _load_artifacts():
    global _model
    if _model is None and os.path.exists(MODEL_PATH):
        with open(MODEL_PATH, "rb") as f:
            _model = pickle.load(f)


def detect_url_phishing(url_str: str) -> Dict[str, Any]:
    raw_url = (url_str or "").strip()
    if not raw_url:
        return RiskEngine.build_unified_response(
            risk_score=0,
            default_high_class="likely_safe",
            reasons=["Empty URL provided."],
            recommendations=["Enter a valid URL to analyze."]
        )

    if not re.match(r"^https?://", raw_url, re.IGNORECASE):
        full_url = "http://" + raw_url
    else:
        full_url = raw_url

    parsed = urllib.parse.urlparse(full_url)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""

    # Whitelist protection against false positives for popular banking/shopping/tech sites
    is_whitelisted = False
    for wd in WHITELIST_DOMAINS:
        if hostname == wd or hostname.endswith("." + wd):
            is_whitelisted = True
            break

    # =========================================================================
    # SIGNAL A: ML Model Inference & Lexical Feature Extraction
    # =========================================================================
    ml_reasons = []
    if parsed.scheme.lower() == "http":
        ml_reasons.append("Unencrypted HTTP protocol connection (sensitive data can be intercepted).")
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname):
        ml_reasons.append("Direct IP address host used instead of registered domain name.")
    if hostname in SHORTENERS:
        ml_reasons.append("URL shortener service hides true target destination.")
    if re.search(r"(\.xyz|\.top|\.ml|\.tk|\.ga|\.cf|\.gq|\.site|\.online|\.buzz|\.work|\.ru)$", hostname):
        ml_reasons.append("Uses non-standard Top Level Domain frequently used for disposable phishing sites.")
    if len(hostname.split(".")) > 4:
        ml_reasons.append(f"Excessive subdomain depth ({len(hostname.split('.'))} levels).")
    if re.search(r"(paypal|apple|microsoft|netflix|google|amazon|chase|hdfc|sbi|icici)", hostname) and not is_whitelisted:
        ml_reasons.append("Brand keyword present in unverified domain structure (potential brand spoofing).")

    feats = extract_url_features(full_url)
    X_df = pd.DataFrame([feats])

    _load_artifacts()
    if _model is not None:
        ml_prob = float(_model.predict_proba(X_df)[0][1])
        ml_score = int(ml_prob * 100)
    else:
        ml_score = 30 if ml_reasons else 10
        ml_prob = ml_score / 100.0

    # =========================================================================
    # SIGNAL B: External Threat Intelligence & Reputation Service
    # =========================================================================
    reputation = get_url_reputation(full_url)
    is_reputation_threat = reputation.get("is_threat", False)

    # =========================================================================
    # COMBINED RISK ASSESSMENT
    # =========================================================================
    reasons = []
    recommendations = []
    final_score = ml_score
    classification = "likely_safe"

    if is_reputation_threat:
        # Threat Intelligence overrides ML model
        final_score = max(88, ml_score)
        classification = "malicious_threat"
        reasons.append(f"External Threat Intelligence Alert: {reputation.get('details')}")
        if ml_reasons:
            reasons.extend(ml_reasons)
        recommendations = [
            "Do NOT visit this website or enter any credentials.",
            "Domain has been flagged by external threat intelligence sources for malicious activity.",
            "Block or report this URL in your security software."
        ]
    elif is_whitelisted:
        # Whitelisted brand protection
        final_score = min(15, ml_score)
        classification = "verified_authentic"
        reasons.append(f"Verified authentic high-reputation domain ({hostname}).")
        recommendations = ["Standard digital safety practices apply."]
    elif ml_score >= 70:
        # High Risk from ML structural / phishing analysis
        final_score = ml_score
        classification = "potential_phishing"
        reasons.extend(ml_reasons if ml_reasons else ["High-risk phishing structural patterns detected by ML model."])
        recommendations = [
            "Do not enter passwords, OTPs, or financial details on this web page.",
            "Manually navigate to the official website instead of clicking unknown links."
        ]
    elif ml_score >= 40:
        final_score = ml_score
        classification = "suspicious"
        reasons.extend(ml_reasons)
        recommendations = ["Proceed with caution. Check browser address bar for subtle misspellings."]
    else:
        # ML predicts safe, but reputation is unverified
        final_score = 25
        classification = "likely_safe"
        reasons.append("ML lexical analysis shows standard structure.")
        reasons.append("External threat intelligence: Unable to verify reputation (no active threat report indexed).")
        recommendations = [
            "Link structure matches standard web conventions.",
            "Always verify unfamiliar links before disclosing sensitive information."
        ]

    # Detection sources breakdown
    detection_sources = {
        "ml_model": {
            "predicted_score": ml_score,
            "probability_malicious": round(ml_prob, 4),
            "method": "Random Forest Lexical Analysis",
            "signals_flagged": ml_reasons
        },
        "external_reputation": {
            "status": reputation.get("status", "UNABLE_TO_VERIFY"),
            "provider": reputation.get("provider", "Threat Intelligence Feed"),
            "details": reputation.get("details", "Unable to verify.")
        },
        "combined_assessment": {
            "verdict": RiskEngine.calculate_risk_level(final_score),
            "final_risk_score": final_score,
            "classification": classification,
            "rationale": "Combined ML lexical analysis with external threat intelligence feed."
        }
    }

    return RiskEngine.build_unified_response(
        risk_score=min(100, final_score),
        default_high_class="potentially_dangerous",
        reasons=reasons,
        recommendations=recommendations,
        extra={
            "domain": hostname,
            "detection_sources": detection_sources
        }
    )
