"""
CIPHER - Unified Dataset Loader & Data Fusion Engine
Merges 5 distinct threat datasets into a standardized multi-label corpus:
1. demo_dataset.csv (129 fine-grained multi-label anchor samples)
2. spam.csv (5,572 SMS messages, latin-1 encoded)
3. CEAS_08.csv (39,154 phishing/ham emails)
4. PhiUSIIL_Phishing_URL_Dataset.csv (235,795 phishing/legit URLs)
5. MUD_malicious_urls_2026_V2.csv (632,844 malicious/benign URLs)
"""

import os
import sys
import pandas as pd
import numpy as np

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")


def build_unified_dataset(
    data_dir: str = "data",
    output_path: str = "data/unified_dataset.csv",
    sample_limit_ceas: int = 15000,
    sample_limit_phi: int = 15000,
    sample_limit_mud: int = 15000
) -> str:
    """
    Loads, cleans, labels, and merges all available CSV datasets into a single
    standardized multi-label CSV file containing 'text' and 'categories'.
    """
    records = []
    print("[+] Building CIPHER unified multi-domain dataset...")

    # 1. demo_dataset.csv (Anchor Multi-Label Corpus)
    demo_path = os.path.join(data_dir, "demo_dataset.csv")
    if os.path.exists(demo_path):
        df_demo = pd.read_csv(demo_path)
        for _, row in df_demo.iterrows():
            text = str(row["text"]).strip()
            cat = str(row["categories"]).strip()
            if text and cat:
                # Multiply anchor samples 5x to preserve high weight on specialized threat categories
                for _ in range(5):
                    records.append({"text": text, "categories": cat, "source": "demo"})
        print(f"  [✓] Loaded {len(df_demo)} anchor multi-label samples from demo_dataset.csv")

    # 2. spam.csv (SMS Spam Collection)
    spam_path = os.path.join(data_dir, "spam.csv")
    if os.path.exists(spam_path):
        try:
            df_spam = pd.read_csv(spam_path, encoding="latin-1")
            v1_col = "v1" if "v1" in df_spam.columns else df_spam.columns[0]
            v2_col = "v2" if "v2" in df_spam.columns else df_spam.columns[1]
            
            count_spam = 0
            for _, row in df_spam.iterrows():
                label = str(row[v1_col]).lower().strip()
                text = str(row[v2_col]).strip()
                if not text or text == "nan":
                    continue
                if label == "spam":
                    records.append({"text": text, "categories": "SCAM|PHISHING", "source": "spam_sms"})
                    count_spam += 1
                elif label == "ham":
                    records.append({"text": text, "categories": "SAFE", "source": "spam_sms"})
                    count_spam += 1
            print(f"  [✓] Loaded {count_spam} SMS samples from spam.csv")
        except Exception as e:
            print(f"  [!] Warning loading spam.csv: {e}")

    # 3. CEAS_08.csv (Phishing & Email Spam Corpus)
    ceas_path = os.path.join(data_dir, "CEAS_08.csv")
    if os.path.exists(ceas_path):
        try:
            df_ceas = pd.read_csv(ceas_path)
            # Sample up to limit for balanced training
            if len(df_ceas) > sample_limit_ceas:
                df_ceas = df_ceas.sample(n=sample_limit_ceas, random_state=42)
            
            count_ceas = 0
            for _, row in df_ceas.iterrows():
                subj = str(row.get("subject", "")).strip()
                body = str(row.get("body", "")).strip()
                label = row.get("label", 0)
                
                # Combine subject and snippet of body (up to 300 chars for efficient NLP)
                text = f"{subj}. {body[:300]}".strip(" .")
                if len(text) < 10 or text.lower() == "nan":
                    continue
                    
                if label == 1:
                    records.append({"text": text, "categories": "PHISHING|SCAM", "source": "ceas_email"})
                else:
                    records.append({"text": text, "categories": "SAFE", "source": "ceas_email"})
                count_ceas += 1
            print(f"  [✓] Loaded {count_ceas} email samples from CEAS_08.csv")
        except Exception as e:
            print(f"  [!] Warning loading CEAS_08.csv: {e}")

    # 4. PhiUSIIL_Phishing_URL_Dataset.csv (URL Phishing Corpus)
    phi_path = os.path.join(data_dir, "PhiUSIIL_Phishing_URL_Dataset.csv")
    if os.path.exists(phi_path):
        try:
            df_phi = pd.read_csv(phi_path, usecols=["URL", "label"])
            if len(df_phi) > sample_limit_phi:
                df_phi = df_phi.sample(n=sample_limit_phi, random_state=42)
                
            count_phi = 0
            for _, row in df_phi.iterrows():
                url = str(row.get("URL", "")).strip()
                label = row.get("label", 0)
                if not url or url.lower() == "nan":
                    continue
                    
                text = f"Check this link: {url}"
                if label == 1:
                    records.append({"text": text, "categories": "PHISHING", "source": "phiusiil_url"})
                else:
                    records.append({"text": text, "categories": "SAFE", "source": "phiusiil_url"})
                count_phi += 1
            print(f"  [✓] Loaded {count_phi} URL samples from PhiUSIIL dataset")
        except Exception as e:
            print(f"  [!] Warning loading PhiUSIIL: {e}")

    # 5. MUD_malicious_urls_2026_V2.csv (Malicious URL Corpus)
    mud_path = os.path.join(data_dir, "MUD_malicious_urls_2026_V2.csv")
    if os.path.exists(mud_path):
        try:
            df_mud = pd.read_csv(mud_path, usecols=["url", "class_label"])
            if len(df_mud) > sample_limit_mud:
                df_mud = df_mud.sample(n=sample_limit_mud, random_state=42)
                
            count_mud = 0
            for _, row in df_mud.iterrows():
                url = str(row.get("url", "")).strip()
                clabel = str(row.get("class_label", "benign")).lower().strip()
                if not url or url == "nan":
                    continue
                    
                text = f"Download or visit {url}"
                if clabel == "phishing":
                    records.append({"text": text, "categories": "PHISHING", "source": "mud_url"})
                elif clabel == "malware":
                    records.append({"text": text, "categories": "PHISHING|THREAT", "source": "mud_url"})
                elif clabel == "defacement":
                    records.append({"text": text, "categories": "SCAM|THREAT", "source": "mud_url"})
                else:
                    records.append({"text": text, "categories": "SAFE", "source": "mud_url"})
                count_mud += 1
            print(f"  [✓] Loaded {count_mud} URL samples from MUD dataset")
        except Exception as e:
            print(f"  [!] Warning loading MUD dataset: {e}")

    df_unified = pd.DataFrame(records)
    # Deduplicate text
    df_unified = df_unified.drop_duplicates(subset=["text"])
    
    # Save to disk
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    df_unified[["text", "categories"]].to_csv(output_path, index=False)
    print(f"[✓] Successfully compiled unified dataset with {len(df_unified)} samples -> {output_path}")
    
    return output_path


if __name__ == "__main__":
    build_unified_dataset()
