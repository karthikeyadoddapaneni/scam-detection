"""
CIPHER — Message / SMS Scam Detection Model Training Script
Evaluates Logistic Regression vs Multinomial Naive Bayes on unseen test split.
Saves message_model.pkl and message_vectorizer.pkl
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
from sklearn.metrics import classification_report, precision_recall_fscore_support, confusion_matrix

# Directories
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(os.path.dirname(BASE_DIR), "data")
MODEL_DIR = os.path.join(BASE_DIR, "models")
os.makedirs(MODEL_DIR, exist_ok=True)


def load_message_data():
    """Load and combine message datasets."""
    datasets = []
    
    # 1. SMS Spam Dataset
    spam_path = os.path.join(DATA_DIR, "spam.csv")
    if os.path.exists(spam_path):
        try:
            df_spam = pd.read_csv(spam_path, encoding="latin-1")[["v1", "v2"]].dropna()
            df_spam.columns = ["label_str", "text"]
            df_spam["label"] = df_spam["label_str"].apply(lambda x: 1 if str(x).lower().strip() == "spam" else 0)
            datasets.append(df_spam[["text", "label"]])
            print(f"Loaded spam.csv: {len(df_spam)} rows")
        except Exception as e:
            print(f"Error loading spam.csv: {e}")
            
    # 2. Unified Dataset
    unified_path = os.path.join(DATA_DIR, "unified_dataset.csv")
    if os.path.exists(unified_path):
        try:
            df_u = pd.read_csv(unified_path).dropna()
            df_u["label"] = df_u["categories"].apply(lambda x: 0 if str(x).strip().upper() == "SAFE" else 1)
            datasets.append(df_u[["text", "label"]])
            print(f"Loaded unified_dataset.csv: {len(df_u)} rows")
        except Exception as e:
            print(f"Error loading unified_dataset.csv: {e}")
            
    if not datasets:
        raise FileNotFoundError("No message datasets found in data/")
        
    df = pd.concat(datasets, ignore_index=True).drop_duplicates(subset=["text"])
    print(f"Combined Message Dataset: {len(df)} total unique records")
    print(f"Class Distribution: {df['label'].value_counts().to_dict()}")
    return df


def train_message_model():
    print("=== Training Message / SMS Scam Detection Model ===")
    df = load_message_data()
    
    X = df["text"]
    y = df["label"]
    
    # 80/20 Train/Test Split
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    # Vectorizer
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), max_features=10000, stop_words="english")
    X_train_tfidf = vectorizer.fit_transform(X_train)
    X_test_tfidf = vectorizer.transform(X_test)
    
    # Model 1: Logistic Regression
    lr_model = LogisticRegression(max_iter=1000, C=2.0)
    lr_model.fit(X_train_tfidf, y_train)
    lr_preds = lr_model.predict(X_test_tfidf)
    lr_p, lr_r, lr_f1, _ = precision_recall_fscore_support(y_test, lr_preds, average="binary")
    
    print("\n--- Logistic Regression Results ---")
    print(classification_report(y_test, lr_preds, target_names=["Safe", "Scam/Spam"]))
    
    # Model 2: Multinomial Naive Bayes
    nb_model = MultinomialNB(alpha=0.1)
    nb_model.fit(X_train_tfidf, y_train)
    nb_preds = nb_model.predict(X_test_tfidf)
    nb_p, nb_r, nb_f1, _ = precision_recall_fscore_support(y_test, nb_preds, average="binary")
    
    print("--- Multinomial Naive Bayes Results ---")
    print(classification_report(y_test, nb_preds, target_names=["Safe", "Scam/Spam"]))
    
    # Select Best Model based on F1-Score
    best_model = lr_model if lr_f1 >= nb_f1 else nb_model
    best_name = "Logistic Regression" if lr_f1 >= nb_f1 else "Multinomial Naive Bayes"
    print(f"--> Selected Best Model: {best_name} (F1 Score: {max(lr_f1, nb_f1):.4f})")
    
    # Save Artifacts
    model_path = os.path.join(MODEL_DIR, "message_model.pkl")
    vec_path = os.path.join(MODEL_DIR, "message_vectorizer.pkl")
    
    with open(model_path, "wb") as f:
        pickle.dump(best_model, f)
    with open(vec_path, "wb") as f:
        pickle.dump(vectorizer, f)
        
    print(f"Saved: {model_path}")
    print(f"Saved: {vec_path}")


if __name__ == "__main__":
    train_message_model()
