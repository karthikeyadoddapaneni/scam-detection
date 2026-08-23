"""
CIPHER — QR Code Detector Service
Decodes uploaded QR code images, extracts payload, and routes URLs or text to appropriate detection engines.
Does NOT automatically visit or execute decoded destinations.
"""

import re
import numpy as np
import cv2
from typing import Dict, Any
from backend.services.url_detector import detect_url_phishing
from backend.services.message_detector import detect_message_scam
from backend.utils.risk_engine import RiskEngine


def detect_qr_code(file_bytes: bytes) -> Dict[str, Any]:
    if not file_bytes:
        return RiskEngine.build_unified_response(
            risk_score=0,
            default_high_class="likely_safe",
            reasons=["No image uploaded."],
            recommendations=["Upload a valid QR code image."]
        )

    # Convert image bytes to OpenCV image format
    nparr = np.frombuffer(file_bytes, np.uint8)
    img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)

    if img is None:
        return RiskEngine.build_unified_response(
            risk_score=None,
            default_high_class="unable_to_verify",
            reasons=["Unreadable image file format."],
            recommendations=["Upload a clear image file containing a QR code."]
        )

    # OpenCV QRCodeDetector
    detector = cv2.QRCodeDetector()
    decoded_text, points, _ = detector.detectAndDecode(img)

    if not decoded_text or not decoded_text.strip():
        return RiskEngine.build_unified_response(
            risk_score=None,
            default_high_class="unable_to_verify",
            reasons=["We couldn't read a valid QR code in this image."],
            recommendations=["Ensure the QR code is clearly visible, well-lit, and unblurred."]
        )

    decoded_text = decoded_text.strip()
    is_url = bool(re.match(r"^https?://", decoded_text, re.IGNORECASE) or re.search(r"www\.", decoded_text, re.IGNORECASE))
    is_upi = bool(re.match(r"^upi://pay", decoded_text, re.IGNORECASE))

    if is_url:
        result = detect_url_phishing(decoded_text)
        result["decoded_content"] = decoded_text
        result["content_type"] = "url"
        return result
    elif is_upi:
        reasons = [
            "Payment QR code payload directing money transfer from your digital wallet.",
            "Scanning a QR code is ONLY for SENDING money, never for receiving money or claiming rewards."
        ]
        recommendations = [
            "Never enter your UPI PIN to 'receive' money or claim a prize refund.",
            "Verify the recipient merchant name carefully before approving any transaction."
        ]
        return RiskEngine.build_unified_response(
            risk_score=65,
            default_high_class="suspicious",
            reasons=reasons,
            recommendations=recommendations,
            extra={"decoded_content": decoded_text, "content_type": "upi_payment"}
        )
    else:
        result = detect_message_scam(decoded_text)
        result["decoded_content"] = decoded_text
        result["content_type"] = "text"
        return result
