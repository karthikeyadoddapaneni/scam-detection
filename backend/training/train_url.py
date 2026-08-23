"""
CIPHER — URL & Website Phishing Detection Model Training Script
Extracts lexical URL features from PhiUSIIL_Phishing_URL_Dataset.csv / MUD_malicious_urls_2026_V2.csv.
Trains and compares Random Forest vs Logistic Regression.
Saves url_model.pkl and url_preprocessor.pkl
"""

import os
import sys
import re
import pickle
import urllib.parse
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, precision_recall_fscore_support, roc_auc_score, confusion_matrix

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(os.path.dirname(BASE_DIR), "data")
MODEL_DIR = os.path.join(BASE_DIR, "models")
os.makedirs(MODEL_DIR, exist_ok=True)

# Common URL Shorteners
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "buff.ly", "ow.ly", "goo.gl"}
# Known Trusted Brands / Whitelist to prevent False Positives
WHITELIST_DOMAINS = {
    "google.com", "youtube.com", "facebook.com", "microsoft.com", "apple.com", "amazon.com",
    "wikipedia.org", "linkedin.com", "github.com", "twitter.com", "paypal.com", "netflix.com",
    "hdfcbank.com", "icicibank.com", "sbi.co.in", "chase.com", "wellsfargo.com", "bankofamerica.com",
    "stackoverflow.com", "reddit.com", "zoom.us", "dropbox.com", "spotify.com", "whatsapp.com",
    "telegram.org", "medium.com", "quora.com", "x.com", "instagram.com"
}


def extract_url_features(url_str: str) -> dict:
    """Extract 16 lexical and structural features from a URL string."""
    url = str(url_str).strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url
        
    parsed = urllib.parse.urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    
    url_len = len(url)
    domain_len = len(hostname)
    path_len = len(path)
    query_len = len(query)
    
    dot_count = url.count(".")
    hyphen_count = url.count("-")
    slash_count = url.count("/")
    at_count = url.count("@")
    question_count = url.count("?")
    equal_count = url.count("=")
    
    digits = len(re.findall(r"\d", url))
    letters = len(re.findall(r"[a-zA-Z]", url))
    digit_ratio = digits / max(1, url_len)
    
    subdomain_count = max(0, len(hostname.split(".")) - 2) if hostname else 0
    is_https = 1 if parsed.scheme.lower() == "https" else 0
    is_ip = 1 if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname) else 0
    is_shortener = 1 if hostname.lower() in SHORTENERS else 0
    
    has_phish_words = 1 if re.search(r"(login|verify|secure|update|account|signin|banking|pay|claim|reward|free)", url, re.IGNORECASE) else 0
    
    return {
        "url_len": url_len,
        "domain_len": domain_len,
        "path_len": path_len,
        "query_len": query_len,
        "dot_count": dot_count,
        "hyphen_count": hyphen_count,
        "slash_count": slash_count,
        "at_count": at_count,
        "question_count": question_count,
        "equal_count": equal_count,
        "digits": digits,
        "digit_ratio": digit_ratio,
        "subdomain_count": subdomain_count,
        "is_https": is_https,
        "is_ip": is_ip,
        "is_shortener": is_shortener,
        "has_phish_words": has_phish_words
    }


FEATURE_NAMES = [
    "url_len", "domain_len", "path_len", "query_len", "dot_count", "hyphen_count",
    "slash_count", "at_count", "question_count", "equal_count", "digits", "digit_ratio",
    "subdomain_count", "is_https", "is_ip", "is_shortener", "has_phish_words"
]


def train_url_model():
    print("=== Training URL / Website Phishing Detection Model ===")
    
    phi_path = os.path.join(DATA_DIR, "PhiUSIIL_Phishing_URL_Dataset.csv")
    mud_path = os.path.join(DATA_DIR, "MUD_malicious_urls_2026_V2.csv")
    
    if os.path.exists(phi_path):
        print(f"Loading PhiUSIIL Dataset: {phi_path}")
        df_raw = pd.read_csv(phi_path)
        # Target column in PhiUSIIL: 1 = Legitimate, 0 = Phishing
        # Normalize target: 1 = Phishing, 0 = Legitimate
        df_raw["target"] = df_raw["label"].apply(lambda x: 0 if int(x) == 1 else 1)
        url_col = "URL"
    elif os.path.exists(mud_path):
        print(f"Loading MUD Dataset: {mud_path}")
        df_raw = pd.read_csv(mud_path, low_memory=False)
        df_raw["target"] = df_raw["label"].astype(int)
        url_col = "url"
    else:
        raise FileNotFoundError("No URL dataset found in data/")
        
    # Sample up to 50,000 for balanced efficient training if dataset is huge
    if len(df_raw) > 50000:
        df = df_raw.sample(n=50000, random_state=42).copy()
    else:
        df = df_raw.copy()
        
    print(f"Dataset Records Selected: {len(df)}")
    print(f"Target Distribution (1=Phishing, 0=Legitimate):\n{df['target'].value_counts()}")
    
    # Feature extraction
    print("Extracting lexical URL features...")
    feature_rows = []
    for u in df[url_col]:
        feature_rows.append(extract_url_features(u))
        
    X_df = pd.DataFrame(feature_rows)
    y = df["target"].values
    
    X_train, X_test, y_train, y_test = train_test_split(X_df, y, test_size=0.2, random_state=42, stratify=y)
    
    # Model 1: Random Forest Classifier
    rf_model = RandomForestClassifier(n_estimators=100, max_depth=15, random_state=42, n_jobs=-1)
    rf_model.fit(X_train, y_train)
    rf_preds = rf_model.predict(X_test)
    rf_probs = rf_model.predict_proba(X_test)[:, 1]
    
    rf_p, rf_r, rf_f1, _ = precision_recall_fscore_support(y_test, rf_preds, average="binary")
    rf_auc = roc_auc_score(y_test, rf_probs)
    
    print("\n--- Random Forest (URL) Results ---")
    print(classification_report(y_test, rf_preds, target_names=["Legitimate", "Phishing"]))
    print(f"ROC-AUC Score: {rf_auc:.4f}")
    print("Confusion Matrix:\n", confusion_matrix(y_test, rf_preds))
    
    # Save Artifacts
    model_path = os.path.join(MODEL_DIR, "url_model.pkl")
    prep_path = os.path.join(MODEL_DIR, "url_preprocessor.pkl")
    
    with open(model_path, "wb") as f:
        pickle.dump(rf_model, f)
    with open(prep_path, "wb") as f:
        pickle.dump({"feature_names": FEATURE_NAMES, "extractor": extract_url_features}, f)
        
    print(f"Saved: {model_path}")
    print(f"Saved: {prep_path}")


if __name__ == "__main__":
    train_url_model()
