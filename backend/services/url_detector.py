"""
CIPHER — URL & Website Phishing Detector Service
Extracts lexical features, checks domain safety whitelist, and runs Random Forest ML model.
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

    # Whitelist protection against false positives for popular banking/shopping sites
    is_whitelisted = False
    for wd in WHITELIST_DOMAINS:
        if hostname == wd or hostname.endswith("." + wd):
            is_whitelisted = True
            break

    reasons = []
    recommendations = []

    # Lexical Rule Indicators
    if parsed.scheme.lower() == "http":
        reasons.append("Unencrypted HTTP protocol connection (sensitive login data can be intercepted).")
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname):
        reasons.append("Direct IP address host used instead of an authentic registered domain name.")
    if hostname in SHORTENERS:
        reasons.append("URL shortener service hides the true target destination website.")
    if re.search(r"(\.xyz|\.top|\.ml|\.tk|\.ga|\.cf|\.gq|\.site|\.online|\.buzz|\.work|\.ru)$", hostname):
        reasons.append("Uses a non-standard Top Level Domain frequently associated with disposable phishing sites.")
    if len(hostname.split(".")) > 4:
        reasons.append(f"Excessive subdomain depth detected ({len(hostname.split('.'))} levels).")
    if re.search(r"(paypal|apple|microsoft|netflix|google|amazon|chase|hdfc|sbi|icici)", hostname) and not is_whitelisted:
        reasons.append("Brand keyword present in unverified domain structure (potential typosquatting / brand spoofing).")

    # Feature Extraction & Model Inference
    feats = extract_url_features(full_url)
    X_df = pd.DataFrame([feats])

    _load_artifacts()
    if _model is not None:
        prob = float(_model.predict_proba(X_df)[0][1])
        base_score = int(prob * 100)
    else:
        base_score = 30 if reasons else 10

    # Apply Whitelist Override for legitimate major domains
    if is_whitelisted:
        base_score = min(15, base_score)
        reasons = ["Verified authentic top-tier domain."]

    if base_score > 70:
        recommendations = [
            "Do not enter passwords, OTPs, or financial details on this web page.",
            "Manually type the official company web address into your browser address bar instead.",
            "Check for official security certificates before proceeding."
        ]
    elif base_score > 40:
        recommendations = [
            "Proceed with caution. Verify the browser address bar for correct domain spelling."
        ]
    else:
        recommendations = [
            "Link structure matches standard web conventions."
        ]

    return RiskEngine.build_unified_response(
        risk_score=min(100, base_score),
        default_high_class="potentially_dangerous",
        reasons=reasons if reasons else ["Standard HTTPS encryption and recognized domain layout."],
        recommendations=recommendations,
        extra={"domain": hostname}
    )
