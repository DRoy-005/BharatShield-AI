# 🛡️ BharatShield AI

**Your Everyday Digital Fraud Protection Assistant**  
*Built for the **Build for Bharat** Hackathon*

BharatShield AI is a lightweight, mobile-friendly **Streamlit** web app that helps everyday users in India spot common SMS, WhatsApp, email, and link-based digital scams using **transparent, explainable, rule-based checks** — with **English and Hindi** support, **zero data storage**, and **no paid APIs or external AI keys**.

---

## ✨ Features

1. **Message Scam Detector**
   - Analyze pasted SMS, WhatsApp, or email messages for 10 major Indian fraud categories:
     1. OTP / verification code requests
     2. UPI PIN / MPIN / CVV / QR-to-receive requests
     3. Urgent payment / processing fee demands
     4. Fake KYC / PAN / Aadhaar update warnings
     5. Bank account / SIM suspension threats
     6. Suspicious rewards, lottery, KBC, or cashback lures
     7. Too-good-to-be-true job / Telegram prepaid-task offers
     8. Courier / customs / "digital arrest" scams
     9. Electricity / utility bill disconnection threats
     10. Fake government subsidy / free scheme lures
   - Plus supporting signals: urgency/pressure language, embedded links (checked offline), and personal mobile numbers paired with official claims.
   - Displays **Risk Level (`Low` / `Medium` / `High`)**, **Risk Score (`0–100`)**, **full arithmetic breakdown**, **highlighted suspicious phrases**, plain-language explanations, and **practical next steps**.

2. **Suspicious Link Checker (Strictly Offline)**
   - Statically analyzes URL text **without ever opening, fetching, or visiting** the submitted link.
   - Checks dangerous URI schemes (`javascript:`, `data:`), insecure `http://`, URL shorteners (`bit.ly`, `tinyurl.com`, etc.), direct IP addresses, suspicious TLDs (`.xyz`, `.top`, `.click`, etc.), brand impersonation patterns, deceptive domain keywords, `@` redirect tricks, punycode/non-ASCII lookalikes, excessive hyphens/subdomains, unusual characters/encoding, risky download extensions (`.apk`, `.exe`, etc.), and unusually long URLs.
   - Explicitly notes that this is a **preliminary check, not a guarantee of safety**.

3. **Indian User-Friendly & Bilingual Experience**
   - Clean dark-blue and white responsive design optimized for mobile and desktop screens.
   - Switch between **English** and **हिन्दी (Hindi)** from the sidebar.
   - Dedicated **Emergency Safety Tips** page featuring:
     - Golden rules (never share OTPs, UPI PINs, CVVs, passwords, or screen access).
     - Common Indian scam patterns explained simply.
     - **National Cybercrime Helpline: `1930`**
     - **Official Reporting Portal: https://cybercrime.gov.in/**

4. **Privacy & Honesty First**
   - **Zero storage:** Submitted messages and URLs stay only in memory during the current rerun; nothing is saved, logged, or sent externally.
   - **No fake ML claims:** This MVP uses deterministic, explainable heuristic rules — **not** a trained ML model. No accuracy percentage is claimed because no benchmark dataset was evaluated.

---

## 🛠️ Tech Stack

- **Language:** Python 3.10+
- **UI Framework:** Streamlit
- **Detection Engine:** Standard library only (`re`, `urllib.parse`, `ipaddress`, `html`, `dataclasses`)
- **Testing:** `pytest`
- **External APIs / API Keys:** None required

---

## 📁 Project Structure

```text
BharatShield-AI/
├── .streamlit/
│   └── config.toml         # Dark-blue / white theme & headless server config
├── tests/
│   └── test_detector.py    # Unit tests for message & URL analysis
├── .gitignore
├── .python-version         # Python runtime hint for hosting platforms
├── app.py                  # Streamlit UI dashboard
├── detector.py             # Explainable rule-based scoring engine
├── render.yaml             # Render Blueprint (Web Service) configuration
├── requirements.txt        # Minimal Python dependencies
├── translations.py         # English & Hindi UI copy, explanations & samples
└── README.md               # Documentation & deployment guide
```

---

## 🚀 Installation & Run Locally

```bash
# 1. Clone the repository
git clone https://github.com/<your-username>/BharatShield-AI.git
cd BharatShield-AI

# 2. (Optional) Create and activate a virtual environment
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the Streamlit app
streamlit run app.py
# (If `streamlit` is not on your PATH on Windows:)
python -m streamlit run app.py
```

The app will open in your browser at `http://localhost:8501`.

---

## 🧪 Run Tests

```bash
pytest -v
# (Or:)
python -m pytest -v
```

---

## ☁️ Deployment

### Option A: Render (Web Service — Recommended Blueprint)

This repository includes [render.yaml](render.yaml) configured for Render's **free** Python Web Service tier — no paid services, secrets, or API keys required.

1. Push this repository to GitHub (on branch `main`).
2. Sign in to [dashboard.render.com](https://dashboard.render.com/).
3. Click **New +** → **Blueprint**, connect your GitHub account, and select your `BharatShield-AI` repository.
4. Render automatically detects `render.yaml` and configures:
   - **Runtime:** Python (`PYTHON_VERSION=3.13.1`, also pinned via `.python-version`)
   - **Plan:** Free
   - **Build Command:** `pip install --upgrade pip && pip install -r requirements.txt`
   - **Start Command:** `streamlit run app.py --server.port $PORT --server.address 0.0.0.0`
   - **Health Check Path:** `/_stcore/health`
   - **Environment Variables:** `STREAMLIT_SERVER_HEADLESS=true`, `STREAMLIT_BROWSER_GATHER_USAGE_STATS=false`
5. Click **Apply** and wait for the build to finish. Your live URL will be `https://bharatshield-ai.onrender.com` (or the name Render assigns).

> **Note on Render Free Tier:** Free Web Services sleep after inactivity and may take ~30–60 seconds to wake up on the first request.

### Manual Render Web Service Setup (Alternative)

If you prefer not to use a Blueprint:

1. In [dashboard.render.com](https://dashboard.render.com/), click **New +** → **Web Service** and select your `BharatShield-AI` GitHub repo.
2. Fill in the settings:
   - **Environment / Runtime:** `Python`
   - **Branch:** `main`
   - **Build Command:** `pip install --upgrade pip && pip install -r requirements.txt`
   - **Start Command:** `streamlit run app.py --server.port $PORT --server.address 0.0.0.0`
   - **Instance Type:** `Free`
3. Under **Advanced**, set:
   - **Health Check Path:** `/_stcore/health`
   - **Environment Variables:** `PYTHON_VERSION=3.13.1`, `STREAMLIT_SERVER_HEADLESS=true`, `STREAMLIT_BROWSER_GATHER_USAGE_STATS=false`
4. Click **Create Web Service**.

### Option B: Streamlit Community Cloud

1. Push this repository to GitHub (public or private).
2. Go to [share.streamlit.io](https://share.streamlit.io/) and sign in with GitHub.
3. Click **New app**, choose your `BharatShield-AI` repository, branch `main`, and main file path `app.py`.
4. Click **Deploy** — no secrets or API keys needed!

---

## ⚠️ Limitations & Transparency

- **Heuristic-based:** Detection relies on transparent keyword, pattern, and URL-structure rules. Novel, heavily obfuscated, or voice-call scams may not trigger rules.
- **Not 100% accurate:** A **Low** risk score does **not** guarantee a message or website is safe, and a **High** score can occasionally happen on legitimate warnings or discussions about scams.
- **No live threat feeds:** Because URLs are never visited or resolved (for user safety and offline operation), the link checker cannot verify domain age, SSL certificates, or live page content.
- **No benchmark evaluation claimed:** No accuracy metric, dataset credential, or ML training claim is made in this hackathon MVP.
- **Emergency reminder:** If you suspect financial fraud or have already lost money in India, call **`1930`** immediately and report at **https://cybercrime.gov.in/**.

---

## 📄 License

Educational and public-awareness hackathon MVP built for **Build for Bharat**.
