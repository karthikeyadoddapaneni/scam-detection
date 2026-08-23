"""
CIPHER — Unified Risk Engine & Response Formatter
Standardizes risk scoring across all detection vectors:
0–20   : SAFE (likely_safe)
21–40  : LOW_RISK (low_risk)
41–70  : SUSPICIOUS (suspicious)
71–100 : HIGH_RISK (potential_scam / phishing / dangerous)
UNABLE_TO_VERIFY : For phone numbers or missing reputation lookup
"""

from typing import List, Dict, Any, Optional

class RiskEngine:
    @staticmethod
    def calculate_risk_level(score: Optional[int]) -> str:
        if score is None:
            return "UNABLE_TO_VERIFY"
        if score <= 20:
            return "SAFE"
        elif score <= 40:
            return "LOW_RISK"
        elif score <= 70:
            return "SUSPICIOUS"
        else:
            return "HIGH_RISK"

    @staticmethod
    def get_classification(risk_level: str, default_class: str = "unknown") -> str:
        mapping = {
            "SAFE": "likely_safe",
            "LOW_RISK": "low_risk",
            "SUSPICIOUS": "suspicious",
            "HIGH_RISK": default_class,
            "UNABLE_TO_VERIFY": "unable_to_verify"
        }
        return mapping.get(risk_level, "unknown")

    @staticmethod
    def build_unified_response(
        risk_score: Optional[int],
        default_high_class: str,
        reasons: List[str],
        recommendations: List[str],
        extra: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        risk_level = RiskEngine.calculate_risk_level(risk_score)
        classification = RiskEngine.get_classification(risk_level, default_high_class)

        response = {
            "status": "success",
            "risk_level": risk_level,
            "risk_score": risk_score,
            "classification": classification,
            "reasons": reasons if reasons else ["No specific risk indicators detected."],
            "recommendations": recommendations if recommendations else ["Maintain standard digital security vigilance."]
        }
        if extra:
            response.update(extra)
        return response
