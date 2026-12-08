# 🛡️ PhishShield AI - Real-Time Phishing Website Detection System

**PhishShield AI** is a machine learning-based cybersecurity web application designed to detect and flag phishing websites in real time. It extracts 15 lexical, structural, and domain features from any target URL and classifies it using trained supervised machine learning models (Random Forest, Decision Tree, Logistic Regression).

---

## 🌟 Key Features

1. **⚡ Real-Time Single URL Scanner**:
   - Analyzes target URL syntax instantly.
   - Computes a **Phishing Risk Score** (0–100%) and **Safety Rating**.
   - Displays verdict badges (`SAFE`, `SUSPICIOUS`, `PHISHING`).
   - Generates human-readable **Risk Signals** highlighting specific threat indicators (e.g. IP address in domain, missing HTTPS, hyphen spoofing, subdomain stacking).

2. **📊 Lexical & Structural Feature Extractor (15 Metrics)**:
   - Evaluates 15 core features: `url_length`, `num_dots`, `num_hyphens`, `num_at`, `num_question`, `num_equal`, `num_slash`, `has_ip`, `has_https`, `num_subdomains`, `is_shortened`, `suspicious_keywords_count`, `prefix_suffix`, `num_digits`, `digit_ratio`.

3. **📦 Batch URL Scanner & CSV Exporter**:
   - Analyze up to 100 URLs in a single request.
   - Real-time progress bar and summary breakdown (Total, Safe, Suspicious, Phishing).
   - One-click export to formatted CSV security report.

4. **📈 Machine Learning Model Analytics**:
   - Automated model comparison on benchmark dataset (Random Forest, Decision Tree, Logistic Regression).
   - Real-time display of Accuracy, F1-Score, Precision, and Recall metrics.
   - Interactive **Feature Importance Leaderboard** displaying the top factors driving threat classification.

5. **📜 Scan History Log**:
   - Session scan log capturing past analyzed URLs and security verdicts.
   - One-click "Re-Scan" action for past queries.

6. **🚀 Zero-Setup Auto-Training Fallback**:
   - If pre-trained model artifacts (`phishing_model.pkl`, `scaler.pkl`) are absent on server start, Flask automatically executes `train_model.py` to build and export model artifacts instantly.

---

## 🏗️ Project Architecture

```
web/
├── app.py                  # Flask backend REST server & routing engine
├── feature_extractor.py    # Core 15-feature lexical extractor & risk signal generator
├── train_model.py          # ML pipeline: dataset generator, model comparison & artifact exporter
├── test_app.py             # Pytest automated test suite
├── requirements.txt        # Python package dependencies
├── phishing_model.pkl      # Trained ML classifier artifact (generated)
├── scaler.pkl              # StandardScaler artifact (generated)
├── model_stats.json        # Evaluation stats & feature importances (generated)
├── scan_history.json       # Persistent scan history log (generated)
├── templates/
│   └── index.html          # Single-Page Web Application UI
└── static/
    ├── css/
    │   └── style.css       # Dark Mode Cyber-Security Design System
    └── js/
        └── main.js         # Frontend engine: tabs, gauge animation, batch scan, CSV exporter
```

---

## ⚡ Quick Start & Installation Guide

### Prerequisites
- Python 3.9+
- `pip` (Python package manager)

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Train the Machine Learning Model (Optional)
*Note: `app.py` auto-trains the model on launch if `phishing_model.pkl` is missing.*
```bash
python train_model.py
```

### 3. Run the Web Application Server
```bash
python app.py
```
Open your browser and navigate to: **`http://127.0.0.1:5000`**

---

## 🧪 Running Automated Tests

Run the test suite using `pytest`:
```bash
pytest test_app.py -v
```
Or via standard unittest:
```bash
python -m unittest test_app.py
```

---

## 📡 REST API Reference

### 1. Analyze Single URL
- **Endpoint**: `POST /api/analyze`
- **Body**: `{"url": "http://www.xyz-bank-login-verify.com/account"}`
- **Response**:
```json
{
  "status": "success",
  "data": {
    "url": "http://www.xyz-bank-login-verify.com/account",
    "domain": "www.xyz-bank-login-verify.com",
    "verdict": "PHISHING",
    "phishing_risk_score": 94.5,
    "safety_score": 5.5,
    "risk_signals": [
      {
        "level": "warning",
        "title": "Hyphen in Domain Name",
        "desc": "Phishing sites often use hyphens in domain names to impersonate brands."
      }
    ],
    "features": { "url_length": 45, "has_ip": 0, "has_https": 0, "..." : "..." },
    "timestamp": "2026-07-28 10:15:00"
  }
}
```

### 2. Batch Analyze URLs
- **Endpoint**: `POST /api/batch`
- **Body**: `{"urls": ["https://google.com", "http://192.168.1.1/login"]}`

### 3. Model Analytics & Stats
- **Endpoint**: `GET /api/stats`

### 4. Scan History
- **Endpoint**: `GET /api/history`
- **Endpoint**: `DELETE /api/history`

---

## 🤖 Machine Learning Model Benchmarks (5-Fold Stratified Cross-Validation)

Evaluated across out-of-fold test samples using 5-Fold Stratified Cross-Validation:

| Classifier | Accuracy | Precision | Recall | F1-Score |
| :--- | :---: | :---: | :---: | :---: |
| **Random Forest (Selected)** 🏆 | **97.4%** | **98.1%** | **96.3%** | **97.2%** |
| Decision Tree | 94.8% | 96.0% | 92.6% | 94.2% |
| Logistic Regression | 92.2% | 94.0% | 88.9% | 91.4% |

---

## 📄 License
This project is open-source and available under the MIT License.
