# 🛡️ BharatShield AI

**Your Everyday Digital Fraud Protection Assistant**

*Built for the **Build for Bharat** Hackathon*

[![Live Demo](https://img.shields.io/badge/Live-Demo-brightgreen)](https://bharatshield-ai-o5qw.onrender.com)
[![Python](https://img.shields.io/badge/Python-3.13-blue)](https://www.python.org/)
[![Streamlit](https://img.shields.io/badge/Framework-Streamlit-red)](https://streamlit.io/)
[![Tests](https://img.shields.io/badge/Tests-13%20Passed-success)]()

---

## 🌐 Live Demo

**Try BharatShield AI:**  
https://bharatshield-ai-o5qw.onrender.com

**GitHub Repository:**  
https://github.com/DRoy-005/BharatShield-AI

> Note: The Render free instance may take around 30–60 seconds to wake up after a period of inactivity.

---

## 📌 About the Project

BharatShield AI is a lightweight, mobile-friendly Streamlit web application designed to help everyday users in India identify common digital and financial scams.

It analyzes suspicious SMS messages, WhatsApp messages, emails, and URLs using transparent, explainable, rule-based detection.

The application supports **English, Hindi, and common Hinglish scam expressions**, helping users recognize suspicious messages written in everyday language.

BharatShield AI is designed with a privacy-first approach:
- No paid APIs or external AI keys.
- No external network requests for submitted URLs.
- No message or URL storage.
- Explainable risk scoring instead of black-box predictions.

---

## ✨ Features

### 1. Message Scam Detector

Analyze pasted SMS, WhatsApp, and email messages for 10 major Indian digital fraud categories:

1. OTP / verification code requests.
2. UPI PIN / MPIN / CVV / QR-to-receive requests.
3. Urgent payment and processing fee demands.
4. Fake KYC / PAN / Aadhaar update warnings.
5. Bank account and SIM suspension threats.
6. Suspicious rewards, lottery, KBC, and cashback offers.
7. Fake job offers and prepaid-task scams.
8. Courier and customs scams.
9. Electricity and utility bill disconnection threats.
10. Fake government subsidy and free scheme offers.

The detector also identifies supporting warning signals:
- Urgency and pressure language.
- Embedded suspicious links.
- Personal mobile numbers combined with official support claims.

### 2. English, Hindi and Hinglish Detection

BharatShield AI recognizes suspicious expressions across English, Hindi, and common Hinglish patterns.

Examples of Hinglish expressions:

| Suspicious expression | Detection context |
|---|---|
| OTP bhejo / OTP batao | OTP theft |
| UPI PIN batao | UPI credential theft |
| KYC update karo | Fake KYC |
| Account band ho jayega | Account suspension threat |
| Ghar baithe roz paise kamao | Suspicious job offer |
| Bijli aaj kat jayegi | Electricity disconnection threat |

The detector uses regular expressions and deterministic rules to recognize these patterns.

### 3. Explainable Risk Scoring

Every message receives:
- Risk level: Low, Medium, or High.
- Risk score from 0–100.
- Breakdown of contributing risk signals.
- Highlighted suspicious phrases.
- Plain-language explanations.
- Practical safety recommendations.

The scoring system is deterministic and explainable, allowing users to understand why a message was flagged.

### 4. Suspicious Link Checker — Strictly Offline

The URL checker analyzes submitted URL text without opening, fetching, or visiting the link.

It checks for:
- Dangerous URI schemes such as `javascript:` and `data:`.
- Insecure HTTP links.
- URL shorteners.
- Direct IP addresses.
- Suspicious top-level domains.
- Brand impersonation patterns.
- Deceptive domain keywords.
- `@` redirect tricks.
- Punycode and non-ASCII lookalikes.
- Excessive hyphens and suspicious subdomains.
- Unusual URL encoding and characters.
- Risky download extensions such as `.apk` and `.exe`.
- Unusually long URLs.

The checker provides preliminary warning indicators, not a guarantee that a website is safe or malicious.

### 5. Indian User-Friendly Bilingual Experience

- Clean dark-blue and white interface.
- Responsive design for mobile and desktop.
- English and Hindi interface options.
- Dedicated Emergency Safety Tips section.
- Simple explanations of common Indian digital fraud patterns.

### 6. Emergency Safety Tips

The application provides practical safety guidance, including:

- Never share OTPs, UPI PINs, CVVs, or passwords.
- Never install unknown APK files received through