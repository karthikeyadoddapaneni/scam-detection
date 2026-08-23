# 🛡️ CIPHER — Online Fraud & Digital Threat Detection App
### *"Click with confidence."*

**CIPHER** is a modern, fintech-grade mobile web application designed to help users identify potential scams, fraud, phishing, malicious links, suspicious phone calls, dangerous websites, fake messages, QR-code scams, suspicious images, deceptive audio, and other digital threats before interacting with them.

---

## 🌟 Key Features

### 1. Brand & Fintech-Grade Visual Identity
- **Palette**: Electric intelligent blue (`#2563EB`) on crisp white and light blue (`#F8FAFC`), deep navy typography (`#0F172A`).
- **Logo**: Original geometric C-Shield combining a Shield + Letter C + Digital Encryption Circuit.
- **Microcopy**: Human, calm, clear language ("Check first.", "Stay sharp.", "Looks safe").

### 2. 10 Comprehensive Detection Services
1. **💬 Text Messages**: SMS link & fraud analyzer with urgency and OTP theft heuristics.
2. **📞 Phone Calls**: Spoken extortion, arrest threat, and screen-sharing scam detection.
3. **🔢 Unknown Numbers**: Caller reputation, shortcode, and international callback spam lookup.
4. **📲 WhatsApp Calls**: Scam call indicators and international video call warnings.
5. **📩 WhatsApp Texts**: Chat transcript, payment directive, and fake emergency check.
6. **🌐 Websites**: Full URL structure inspector (HTTPS check, IP hosts, shortening services, TLD risk, brand spoofing).
7. **📷 QR Codes**: Live camera QR scanner and decoded payload safety inspector (UPI payment QR vs web links).
8. **🖼️ Images & Screenshots**: Fake banking receipt, crypto voucher, and chat OCR evaluation.
9. **🎙️ Voice Detection**: Live microphone recording with real-time HTML5 waveform visualizer and synthetic voice cadence check.
10. **📁 Virus & File Alerts**: Executable, double-extension, and macro-enabled file risk checker.

### 3. Clear Risk Level System
- **✓ Likely Safe** (Green indicator)
- **ℹ Low Risk** (Blue indicator)
- **⚠ Suspicious** (Amber indicator)
- **🚨 High Risk** (Red indicator)
- **"Why CIPHER flagged this"** checklist in plain language.
- **"What you should do"** direct safety advice + **Emergency Guidance** for high-risk threats.

### 4. Accessibility & User Preferences
- **Text Scaling**: Standard, Large, and Extra Large font sizes.
- **High Contrast Mode**: Enhanced visual boundaries and high-contrast text.
- **Simplified Mode**: Streamlines dashboard to focus on primary safety checks.
- **Activity History & Security Alerts**: Local chronological activity log and threat updates.

---

## 🚀 How to Run

### Method 1: 1-Click Python Server (Recommended)
```bash
python run_cipher.py
```
Open your browser at **`http://localhost:8000`**.

### Method 2: Direct HTML Open
Simply open `index.html` in any modern web browser or mobile browser emulator.

### Method 3: Streamlit Interface
```bash
python -m streamlit run app.py
```
Open your browser at **`http://localhost:8501`**.

---

## 📂 Project Structure

```
cipher/
│
├── index.html                  # Main CIPHER Single-Page Mobile Web Application
├── run_cipher.py               # Standalone Python web server runner
├── app.py                      # Streamlit application interface
├── requirements.txt            # Python dependencies
├── README.md                   # Complete documentation
│
├── css/
│   └── styles.css              # CIPHER Fintech-grade Design System & CSS
├── js/
│   ├── app.js                  # Navigation, routing, state & accessibility controller
│   ├── detection_engine.js     # 10 threat detection engines & heuristic rules
│   ├── qr_scanner.js           # Live camera QR scanner & decoder
│   ├── audio_analyzer.js       # Live microphone waveform & acoustic check
│   └── logo.js                 # SVG geometric C-Shield brand logo generator
│
├── data/
│   └── demo_dataset.csv        # Multi-label threat training corpus
├── models/                     # Trained ML model weights
├── src/                        # Python NLP & ML pipeline
└── tests/                      # Automated test suite
```