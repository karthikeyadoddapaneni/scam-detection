"""
CIPHER — Email Scam & Phishing Detection Model Training Script
Uses CEAS_08.csv dataset. Evaluates TF-IDF + Logistic Regression / Naive Bayes.
Saves email_model.pkl and email_vectorizer.pkl
"""

import os
import sys
import pickle
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.metrics import classification_report, precision_recall_fscore_support

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(os.path.dirname(BASE_DIR), "data")
MODEL_DIR = os.path.join(BASE_DIR, "models")
os.makedirs(MODEL_DIR, exist_ok=True)


def train_email_model():
    print("=== Training Email Scam / Phishing Detection Model ===")
    ceas_path = os.path.join(DATA_DIR, "CEAS_08.csv")
    if not os.path.exists(ceas_path):
        raise FileNotFoundError(f"CEAS_08.csv not found at {ceas_path}")
        
    df = pd.read_csv(ceas_path)
    print(f"Loaded CEAS_08.csv: {len(df)} rows")
    
    # Preprocessing: combine Subject and Body
    df["subject"] = df["subject"].fillna("")
    df["body"] = df["body"].fillna("")
    df["full_text"] = df["subject"] + " " + df["body"]
    
    # Clean empty strings
    df = df[df["full_text"].str.strip() != ""].drop_duplicates(subset=["full_text"])
    print(f"Valid Email Records: {len(df)}")
    print(f"Class Distribution:\n{df['label'].value_counts()}")
    
    X = df["full_text"]
    y = df["label"]
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    # Vectorizer
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), max_features=15000, stop_words="english")
    X_train_tfidf = vectorizer.fit_transform(X_train)
    X_test_tfidf = vectorizer.transform(X_test)
    
    # Model 1: Logistic Regression
    lr_model = LogisticRegression(max_iter=1000, C=2.0)
    lr_model.fit(X_train_tfidf, y_train)
    lr_preds = lr_model.predict(X_test_tfidf)
    lr_p, lr_r, lr_f1, _ = precision_recall_fscore_support(y_test, lr_preds, average="binary")
    
    print("\n--- Logistic Regression (Email) Results ---")
    print(classification_report(y_test, lr_preds, target_names=["Legitimate", "Phishing"]))
    
    # Save Model & Vectorizer
    model_path = os.path.join(MODEL_DIR, "email_model.pkl")
    vec_path = os.path.join(MODEL_DIR, "email_vectorizer.pkl")
    
    with open(model_path, "wb") as f:
        pickle.dump(lr_model, f)
    with open(vec_path, "wb") as f:
        pickle.dump(vectorizer, f)
        
    print(f"Saved: {model_path}")
    print(f"Saved: {vec_path}")


if __name__ == "__main__":
    train_email_model()
