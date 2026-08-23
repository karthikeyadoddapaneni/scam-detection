# CIPHER — AI Fraud & Digital Threat Detection System

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-1.2%2B-F7931E.svg)](https://scikit-learn.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](#)

> **Important Notice**: CIPHER is an automated AI digital fraud risk assessment tool. It provides statistical probability and heuristic pattern indicators to assist user decision-making, but cannot guarantee 100% security against evolving zero-day cyber threats.

---

## 🛡️ Project Overview

**CIPHER** is an end-to-end multi-vector cybersecurity platform designed to protect non-technical users from online fraud, phishing, scams, and digital identity attacks.

### Detection Vectors Supported
1. **Message / SMS Scam Detection**: TF-IDF + Logistic Regression trained on SMS spam and multi-label threat datasets.
2. **Email Phishing Detection**: Subject + Body text classifier trained on the `CEAS_08` email corpus.
3. **URL & Website Detection**: Lexical feature extractor (16 URL structural indicators) + Random Forest classifier with domain whitelist protection.
4. **Phone Number Risk Detection**: Number normalization, format validation, and reputation service abstraction returning `UNABLE_TO_VERIFY` when no live database key is configured.
5. **QR Code Detection**: OpenCV QR image decoding with automated destination routing.

---

## 🏗️ Architecture

```
EXISTING CIPHER FRONTEND (HTML5 / Vanilla CSS / Vanilla JS)
                    │
            REST API (FastAPI)
                    │
            ┌───────┴───────┐
            │ CIPHER BACKEND│
            └───────┬───────┘
  ┌───────────┬─────┴─────┬───────────┬───────────┐
  ▼           ▼           ▼           ▼           ▼
Message     Email        URL        Phone        QR
Scam ML   Phishing ML  Phishing ML Reputation  Decoder
  │           │           │           │           │
  └───────────┴─────┬─────┴───────────┴───────────┘
                    ▼
           Unified Risk Engine
 (SAFE / LOW_RISK / SUSPICIOUS / HIGH_RISK / UNABLE_TO_VERIFY)
                    │
                    ▼
          CIPHER Results UI Screen
```

---

## 📁 Repository Directory Layout

```
scam det/
├── backend/
│   ├── api/                  # FastAPI APIRouter handlers
│   │   ├── message_routes.py
│   │   ├── email_routes.py
│   │   ├── url_routes.py
│   │   ├── phone_routes.py
│   │   ├── qr_routes.py
│   │   └── history_routes.py
│   ├── services/             # Core detection services
│   ├── models/               # Trained Scikit-Learn .pkl artifacts
│   ├── training/             # Model training & evaluation scripts
│   ├── schemas/              # Pydantic API schemas
│   ├── utils/                # Unified RiskEngine utility
│   ├── tests/                # Automated API test suite
│   └── main.py               # Application entry point
├── css/                      # CIPHER frontend styles
├── js/                       # CIPHER frontend application logic
├── data/                     # Local datasets (CEAS_08, PhiUSIIL, spam, etc.)
├── index.html                # Single-page web application
├── requirements.txt          # Python dependencies
└── README.md                 # System documentation
```

---

## ⚙️ Setup & Installation

### 1. Environment Setup
```bash
# Clone repository
git clone https://github.com/karthikeyadoddapaneni/scam-det.git
cd "scam det"

# Install Python dependencies
pip install -r requirements.txt
```

### 2. Environment Variables (`.env`)
Copy `.env.example` to `.env`:
```bash
PHONE_REPUTATION_API_KEY=
URL_REPUTATION_API_KEY=
ALLOWED_ORIGINS=http://localhost:8000,http://127.0.0.1:8000
ENVIRONMENT=development
```

---

## 🤖 Model Training

To retrain the machine learning models on local datasets:

```bash
# Train Message / SMS model
python backend/training/train_message.py

# Train Email Phishing model
python backend/training/train_email.py

# Train URL Phishing model
python backend/training/train_url.py
```

---

## 🚀 Running the System

### Run Full Stack (Backend + Served Frontend)
```bash
python backend/main.py
```
Or using Uvicorn directly:
```bash
uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
```

- **Web Frontend**: Open [http://localhost:8000](http://localhost:8000)
- **Interactive OpenAPI Documentation**: Open [http://localhost:8000/docs](http://localhost:8000/docs)

---

## 🧪 Running Automated Tests

```bash
python -c "from backend.tests.test_backend import *; test_health_check(); test_message_detection_phishing(); test_email_detection_phishing(); test_url_detection_malicious(); test_phone_detection_unable_to_verify(); print('All backend tests passed successfully!')"
```

---

## 🔌 API Endpoints Summary

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/detect/message` | Analyzes text messages for urgency, financial demands, extortion, and phishing links. |
| `POST` | `/api/detect/email` | Analyzes subject, body, sender address, and embedded links. |
| `POST` | `/api/detect/url` | Safely evaluates URL string lexical features without executing or opening the destination. |
| `POST` | `/api/detect/phone` | Validates format/country code; returns `UNABLE_TO_VERIFY` unless API key is set. |
| `POST` | `/api/detect/qr` | Decodes QR code image and forwards payload to URL or Message detection engine. |
| `GET` | `/api/history` | Retrieves recent safety check analytics and scan history. |
| `DELETE` | `/api/history` | Clears local SQLite verification history. |
| `GET` | `/api/health` | Backend status check endpoint. |

---

## ⚠️ Limitations & Future Improvements

- **Phone Reputation**: Phone number checks default to `UNABLE_TO_VERIFY` until integrated with a live carrier/telecom spam database API key.
- **Deepfake & Voice Cloning**: Future releases will expand the `services/` module to include real-time acoustic neural network classification.