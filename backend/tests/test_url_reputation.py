"""
CIPHER — URL Dual-Signal Architecture Test & Evaluation Suite
Tests:
- dfwdiesel.net (Compromised/Threat Intelligence flagged domain)
- Known legitimate domains
- Phishing-style URLs
- Normal banking & payment URLs
Evaluates False Positives and False Negatives.
"""

import json
from backend.services.url_detector import detect_url_phishing


def run_comprehensive_url_tests():
    test_cases = [
        # 1. Suspicious / Compromised / Malicious Reputation domains
        {"url": "dfwdiesel.net", "expected_risk": "HIGH_RISK", "type": "Threat Intel Flagged Domain"},
        {"url": "https://dfwdiesel.net", "expected_risk": "HIGH_RISK", "type": "Threat Intel Flagged Domain"},
        {"url": "http://17ebook.com", "expected_risk": "HIGH_RISK", "type": "Threat Intel Flagged Domain"},

        # 2. Phishing-style URLs
        {"url": "http://192.168.1.1/login.php", "expected_risk": "HIGH_RISK", "type": "Phishing IP Host"},
        {"url": "http://paypal-verification-update.xyz/login", "expected_risk": "HIGH_RISK", "type": "Brand Spoofing Phishing"},
        {"url": "http://apple-login-security.ga/account", "expected_risk": "HIGH_RISK", "type": "Abuse TLD Phishing"},

        # 3. Known Legitimate Domains
        {"url": "https://www.google.com", "expected_risk": "SAFE", "type": "Legitimate Top Domain"},
        {"url": "https://github.com", "expected_risk": "SAFE", "type": "Legitimate Top Domain"},
        {"url": "https://www.microsoft.com", "expected_risk": "SAFE", "type": "Legitimate Top Domain"},

        # 4. Normal Banking & Payment URLs (Must NOT trigger False Positives)
        {"url": "https://www.chase.com", "expected_risk": "SAFE", "type": "Legitimate Banking"},
        {"url": "https://www.paypal.com", "expected_risk": "SAFE", "type": "Legitimate Payment"},
        {"url": "https://www.hdfcbank.com", "expected_risk": "SAFE", "type": "Legitimate Banking"},
        {"url": "https://www.icicibank.com", "expected_risk": "SAFE", "type": "Legitimate Banking"}
    ]

    print("=" * 70)
    print("CIPHER URL DUAL-SIGNAL EVALUATION REPORT")
    print("=" * 70)

    fp_count = 0  # Legitimate flagged as High Risk
    fn_count = 0  # Threat flagged as Safe
    total = len(test_cases)
    correct = 0

    for tc in test_cases:
        url = tc["url"]
        res = detect_url_phishing(url)
        risk_level = res.get("risk_level")
        risk_score = res.get("risk_score")
        classification = res.get("classification")
        detection_sources = res.get("detection_sources", {})

        is_threat = tc["expected_risk"] == "HIGH_RISK"
        is_legit = tc["expected_risk"] == "SAFE"

        is_fp = is_legit and risk_level == "HIGH_RISK"
        is_fn = is_threat and risk_level in ["SAFE", "LOW_RISK"]

        if is_fp:
            fp_count += 1
            status_str = "[FAIL - FALSE POSITIVE]"
        elif is_fn:
            fn_count += 1
            status_str = "[FAIL - FALSE NEGATIVE]"
        else:
            correct += 1
            status_str = "[PASS]"

        print(f"\n{status_str} URL: {url} ({tc['type']})")
        print(f"  Expected: {tc['expected_risk']} | Result: {risk_level} (Score: {risk_score})")
        print(f"  Classification: {classification}")
        print(f"  Reasons: {res.get('reasons')}")
        if detection_sources:
            print(f"  ML Model Score: {detection_sources.get('ml_model', {}).get('predicted_score')}")
            print(f"  Threat Intel Status: {detection_sources.get('external_reputation', {}).get('status')}")

    print("\n" + "=" * 70)
    print("SUMMARY METRICS")
    print("=" * 70)
    print(f"Total Test Cases Evaluated: {total}")
    print(f"Correct Assessments:        {correct}/{total} ({correct/total*100:.1f}%)")
    print(f"False Positives (FP):       {fp_count}")
    print(f"False Negatives (FN):       {fn_count}")
    print("=" * 70)


if __name__ == "__main__":
    run_comprehensive_url_tests()
