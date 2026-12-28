import pytest
"""Basic unit tests for BharatShield AI's transparent rule-based detector."""

from detector import (
    MAX_MESSAGE_LENGTH,
    MAX_URL_LENGTH,
    analyze_message,
    analyze_url,
    risk_level_from_score,
)


def test_risk_thresholds():
    assert risk_level_from_score(0) == "Low"
    assert risk_level_from_score(24) == "Low"
    assert risk_level_from_score(25) == "Medium"
    assert risk_level_from_score(54) == "Medium"
    assert risk_level_from_score(55) == "High"
    assert risk_level_from_score(100) == "High"


def test_empty_and_oversized_inputs():
    assert analyze_message("   ").error == "empty_message"
    assert analyze_message("a" * (MAX_MESSAGE_LENGTH + 1)).error == "message_too_long"
    assert analyze_url("").error == "empty_url"
    assert analyze_url("https://example.com/" + "a" * MAX_URL_LENGTH).error == "url_too_long"
    assert analyze_url("not a url").error == "invalid_url"


def test_benign_message_low_risk():
    res = analyze_message("Hey, let us meet at 6 PM near the metro station with the slides.")
    assert res.error is None
    assert res.risk_level == "Low"
    assert res.score < 25


def test_electricity_scam_high_risk():
    msg = (
        "Dear consumer, your electricity supply will be disconnected tonight at 9:30 PM "
        "because your previous month bill was not updated. Call officer immediately at "
        "9876543210 or pay now at http://bijli-bill-update.xyz/pay"
    )
    res = analyze_message(msg)
    cats = {s.category for s in res.signals}
    assert res.risk_level == "High"
    assert "electricity_disconnection" in cats
    assert "embedded_link" in cats
    assert res.embedded_urls
    assert res.score <= 100
    assert sum(step.points for step in res.score_breakdown) >= res.score


def test_all_ten_primary_categories_detected():
    samples = {
        "otp_request": "Please share the 6 digit OTP to verify.",
        "upi_pin_request": "Enter your UPI PIN to receive cashback now.",
        "urgent_payment": "Pay Rs 500 processing fee urgently today.",
        "fake_kyc": "Your KYC is expired, complete PAN update now.",
        "account_suspension": "Your bank account will be blocked within 24 hours.",
        "suspicious_reward": "Congratulations! You have won a lottery prize.",
        "job_offer": "Work from home part time job, Telegram task daily income.",
        "courier_scam": "FedEx parcel held at customs with illegal items, digital arrest warning.",
        "electricity_disconnection": "Your electricity will be disconnected tonight, bill unpaid.",
        "govt_subsidy": "Claim PM Kisan government subsidy approved today.",
    }
    for expected_cat, text in samples.items():
        res = analyze_message(text)
        found = {s.category for s in res.signals}
        assert expected_cat in found, f"Expected {expected_cat} in {found} for: {text}"


def test_hindi_message_detection():
    msg = "\u0905\u0902\u0924\u093f\u092e \u091a\u0947\u0924\u093e\u0935\u0928\u0940: \u0915\u0947\u0935\u093e\u0908\u0938\u0940 \u092a\u0942\u0930\u093e \u0928 \u0939\u094b\u0928\u0947 \u092a\u0930 \u0916\u093e\u0924\u093e \u092c\u0902\u0926 \u0939\u094b \u091c\u093e\u090f\u0917\u093e\u0964 \u0905\u092a\u0928\u093e \u0913\u091f\u0940\u092a\u0940 \u0914\u0930 \u092f\u0942\u092a\u0940\u0906\u0908 \u092a\u093f\u0928 \u0926\u0930\u094d\u091c \u0915\u0930\u0947\u0902\u0964"
    res = analyze_message(msg)
    cats = {s.category for s in res.signals}
    assert res.risk_level == "High"
    assert "fake_kyc" in cats
    assert "otp_request" in cats
    assert "upi_pin_request" in cats


def test_suspicious_url_checks():
    fake_sbi = analyze_url("http://sbi-kyc-update.xyz/verify-account")
    codes = {f.code for f in fake_sbi.findings}
    assert fake_sbi.risk_level == "High"
    assert "insecure_http" in codes
    assert "suspicious_tld" in codes
    assert "brand_impersonation" in codes
    assert "deceptive_domain_words" in codes

    shortener = analyze_url("https://bit.ly/3abcXYZ")
    assert "url_shortener" in {f.code for f in shortener.findings}
    assert shortener.risk_level == "Medium"

    ip_apk = analyze_url("http://198.51.100.12/bill-update.apk")
    ip_codes = {f.code for f in ip_apk.findings}
    assert "ip_address" in ip_codes
    assert "suspicious_extension" in ip_codes
    assert ip_apk.risk_level == "High"

    at_trick = analyze_url("https://sbi.co.in@evil.top/login")
    assert "at_symbol_trick" in {f.code for f in at_trick.findings}

    danger = analyze_url("javascript:alert(1)")
    assert "dangerous_scheme" in {f.code for f in danger.findings}
    assert danger.risk_level == "High"


def test_official_portal_url_low_risk_not_guaranteed():
    res = analyze_url("https://cybercrime.gov.in/")
    assert res.error is None
    assert res.risk_level == "Low"
    assert res.score == 0
    assert any(f.code == "official_gov_tld_note" for f in res.findings)

@pytest.mark.parametrize(
    ("message", "expected_category", "minimum_score"),
    [
        ("Aapka OTP bhejo warna account band ho jayega", "otp_request", 35),
        ("Apna UPI PIN batao payment receive karne ke liye", "upi_pin_request", 38),
        ("KYC update karo warna account block ho jayega", "fake_kyc", 30),
        ("Ghar baithe roz 5000 rupaye kamao", "job_offer", 25),
    ],
)
def test_hinglish_fraud_detection(message, expected_category, minimum_score):
    result = analyze_message(message)
    categories = [signal.category for signal in result.signals]

    assert expected_category in categories
    assert result.score >= minimum_score


def test_benign_appointment_message_remains_low_risk():
    result = analyze_message(
        "Hi, your appointment is confirmed for tomorrow"
    )

    assert result.risk_level == "Low"
    assert result.score == 0
