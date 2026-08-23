"""
CIPHER — Netlify Python Serverless Function Handler
Routes /api/detect/*, /api/history, and /api/health to backend services.
"""

import os
import sys
import json
import traceback

curr_dir = os.path.dirname(os.path.abspath(__file__))
parent_root = os.path.abspath(os.path.join(curr_dir, "..", ".."))

for p in [parent_root, "/var/task", curr_dir]:
    if os.path.exists(p) and p not in sys.path:
        sys.path.insert(0, p)

try:
    from backend.services.message_detector import detect_message_scam
    from backend.services.email_detector import detect_email_scam
    from backend.services.url_detector import detect_url_phishing
    from backend.services.phone_detector import detect_phone_risk
    from backend.services.qr_detector import detect_qr_code
    from src.database import get_summary_analytics, clear_all_history
    IMPORT_SUCCESS = True
    IMPORT_ERROR = None
except Exception as imp_err:
    IMPORT_SUCCESS = False
    IMPORT_ERROR = f"{imp_err}\n{traceback.format_exc()}"


def handler(event, context):
    http_method = event.get("httpMethod", "GET")
    path = event.get("path", "")

    headers = {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS"
    }

    if http_method == "OPTIONS":
        return {"statusCode": 200, "headers": headers, "body": ""}

    if "health" in path:
        return {
            "statusCode": 200,
            "headers": headers,
            "body": json.dumps({
                "status": "ok",
                "service": "CIPHER Backend (Netlify Serverless)",
                "import_status": IMPORT_SUCCESS
            })
        }

    if not IMPORT_SUCCESS:
        return {
            "statusCode": 500,
            "headers": headers,
            "body": json.dumps({
                "status": "error",
                "message": f"Module import failed: {IMPORT_ERROR}"
            })
        }

    try:
        body_raw = event.get("body") or "{}"
        data = json.loads(body_raw) if isinstance(body_raw, str) and body_raw.strip().startswith("{") else {}

        # 1. Message Detection
        if "detect/message" in path or (http_method == "POST" and "text" in data and "url" not in data):
            result = detect_message_scam(data.get("text", ""))
            return {"statusCode": 200, "headers": headers, "body": json.dumps(result)}

        # 2. Email Detection
        if "detect/email" in path:
            result = detect_email_scam(
                subject=data.get("subject"),
                body=data.get("body", ""),
                sender=data.get("sender"),
                links=data.get("links", [])
            )
            return {"statusCode": 200, "headers": headers, "body": json.dumps(result)}

        # 3. URL Detection
        if "detect/url" in path or "url" in data:
            result = detect_url_phishing(data.get("url", data.get("text", "")))
            return {"statusCode": 200, "headers": headers, "body": json.dumps(result)}

        # 4. Phone Detection
        if "detect/phone" in path or "phone_number" in data:
            result = detect_phone_risk(data.get("phone_number", ""))
            return {"statusCode": 200, "headers": headers, "body": json.dumps(result)}

        # 5. History
        if "history" in path:
            if http_method == "DELETE":
                clear_all_history()
                return {"statusCode": 200, "headers": headers, "body": json.dumps({"status": "success", "message": "History cleared"})}
            analytics = get_summary_analytics()
            return {"statusCode": 200, "headers": headers, "body": json.dumps({"status": "success", "history": analytics.get("recent_analyses", [])})}

        # Default fallback
        result = detect_message_scam(data.get("text", ""))
        return {"statusCode": 200, "headers": headers, "body": json.dumps(result)}

    except Exception as e:
        tb_str = traceback.format_exc()
        return {
            "statusCode": 500,
            "headers": headers,
            "body": json.dumps({"status": "error", "message": str(e), "details": tb_str[:200]})
        }
