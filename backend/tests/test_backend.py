"""
CIPHER — Backend Automated Test Suite
Tests Message, Email, URL, Phone, QR Code, History, and Health API endpoints.
"""

import io
from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)


def test_health_check():
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["service"] == "CIPHER Backend"


def test_message_detection_phishing():
    payload = {"text": "URGENT: Your bank account is suspended. Verify credentials immediately at http://192.168.1.1/login"}
    response = client.post("/api/detect/message", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["risk_level"] in ["HIGH_RISK", "SUSPICIOUS"]
    assert len(data["reasons"]) > 0


def test_message_detection_safe():
    payload = {"text": "Hey, let's grab lunch tomorrow at 1 PM."}
    response = client.post("/api/detect/message", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["risk_level"] == "SAFE"


def test_email_detection_phishing():
    payload = {
        "subject": "Immediate Account Suspension Notice",
        "body": "Your bank access will be terminated within 24 hours unless you update password credentials.",
        "sender": "support@bank-verify.xyz"
    }
    response = client.post("/api/detect/email", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["risk_level"] == "HIGH_RISK"


def test_url_detection_malicious():
    payload = {"url": "http://192.168.1.1/login/verify.exe"}
    response = client.post("/api/detect/url", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["risk_level"] in ["HIGH_RISK", "SUSPICIOUS"]


def test_url_detection_whitelisted_safe():
    payload = {"url": "https://www.google.com"}
    response = client.post("/api/detect/url", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["risk_level"] == "SAFE"


def test_phone_detection_unable_to_verify():
    payload = {"phone_number": "+919876543210"}
    response = client.post("/api/detect/phone", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["risk_level"] == "UNABLE_TO_VERIFY"
    assert data["risk_score"] is None


def test_qr_detection_invalid_file():
    response = client.post(
        "/api/detect/qr",
        files={"file": ("test.txt", b"invalid image bytes", "text/plain")}
    )
    assert response.status_code == 400


def test_history_endpoints():
    res_get = client.get("/api/history")
    assert res_get.status_code == 200
    assert res_get.json()["status"] == "success"

    res_del = client.delete("/api/history")
    assert res_del.status_code == 200
    assert res_del.json()["status"] == "success"
