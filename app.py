"""
BharatShield AI - Mobile-Friendly Digital Fraud Awareness Dashboard.

Run locally with:
    streamlit run app.py

Privacy & Transparency:
- Zero storage: submitted messages and URLs stay only in memory during the current rerun
  and are never saved, logged, or transmitted to external services.
- Never opens or visits submitted URLs.
- Rule-based heuristic analysis (NOT an ML model, NOT 100% accurate).
"""

from __future__ import annotations

import html
from typing import List

import streamlit as st

from detector import (
    HighlightSpan,
    MessageAnalysisResult,
    URLAnalysisResult,
    analyze_message,
    analyze_url,
)
from translations import (
    CATEGORY_INFO,
    SAMPLE_MESSAGES,
    SAMPLE_URLS,
    SUPPORTED_LANGUAGES,
    UI,
    URL_FINDING_INFO,
    get_next_steps,
)

# ---------------------------------------------------------------------------
# Page setup
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="BharatShield AI — Digital Fraud Protection Assistant",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="auto",
)

# ---------------------------------------------------------------------------
# Custom Dark-Blue / White Responsive CSS
# ---------------------------------------------------------------------------
CUSTOM_CSS = """
<style>
/* Layout spacing & mobile friendliness */
.block-container {
    padding-top: 1.2rem;
    padding-bottom: 2.5rem;
    max-width: 1040px;
}

/* Hero Banner (Deep Navy -> Royal Blue) */
.bs-hero {
    background: linear-gradient(135deg, #0B1F4B 0%, #12347A 58%, #1D4ED8 100%);
    color: #FFFFFF;
    padding: 1.65rem 1.85rem;
    border-radius: 18px;
    box-shadow: 0 10px 28px rgba(11, 31, 75, 0.22);
    margin-bottom: 1.25rem;
}
.bs-hero-top {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
    margin-bottom: 0.75rem;
}
.bs-pill {
    background: rgba(255, 255, 255, 0.16);
    border: 1px solid rgba(255, 255, 255, 0.28);
    color: #F8FAFC;
    font-size: 0.78rem;
    font-weight: 600;
    padding: 0.22rem 0.7rem;
    border-radius: 999px;
    letter-spacing: 0.01em;
}
.bs-hero h1 {
    color: #FFFFFF !important;
    font-size: clamp(1.65rem, 3.6vw, 2.3rem);
    font-weight: 800;
    margin: 0 0 0.3rem 0;
    line-height: 1.15;
}
.bs-hero p {
    color: #DBEAFE;
    font-size: clamp(0.95rem, 2vw, 1.08rem);
    margin: 0;
    font-weight: 500;
}

/* White cards */
.bs-card {
    background: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 14px;
    padding: 1.2rem 1.35rem;
    margin-bottom: 1rem;
    box-shadow: 0 2px 10px rgba(15, 23, 42, 0.04);
}
.bs-card h3 {
    color: #0B1F4B;
    margin: 0 0 0.55rem 0;
    font-size: 1.12rem;
    font-weight: 700;
}

/* Risk Result Banner */
.bs-risk-card {
    border-radius: 16px;
    padding: 1.25rem 1.4rem;
    margin: 0.9rem 0 1.1rem 0;
    border: 2px solid transparent;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
}
.bs-risk-low {
    background: #ECFDF5;
    border-color: #10B981;
    color: #064E3B;
}
.bs-risk-medium {
    background: #FFFBEB;
    border-color: #F59E0B;
    color: #78350F;
}
.bs-risk-high {
    background: #FEF2F2;
    border-color: #EF4444;
    color: #7F1D1D;
}
.bs-risk-badge {
    font-size: 0.85rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    opacity: 0.9;
}
.bs-risk-title {
    font-size: clamp(1.35rem, 3vw, 1.8rem);
    font-weight: 800;
    margin: 0.15rem 0 0.25rem 0;
    line-height: 1.2;
}
.bs-risk-summary {
    font-size: 0.97rem;
    margin: 0;
    line-height: 1.45;
}
.bs-score-box {
    text-align: center;
    background: rgba(255, 255, 255, 0.82);
    border-radius: 12px;
    padding: 0.65rem 1.15rem;
    min-width: 112px;
    border: 1px solid rgba(15, 23, 42, 0.08);
}
.bs-score-num {
    font-size: 2rem;
    font-weight: 800;
    line-height: 1.05;
}
.bs-score-cap {
    font-size: 0.82rem;
    font-weight: 600;
    opacity: 0.8;
}

/* Highlighted message box */
.bs-highlight-box {
    background: #F8FAFC;
    border: 1px solid #CBD5E1;
    border-radius: 12px;
    padding: 1rem 1.1rem;
    line-height: 1.85;
    font-size: 0.98rem;
    color: #0F172A;
    white-space: pre-wrap;
    word-break: break-word;
}
.bs-hl {
    padding: 0.12rem 0.34rem;
    border-radius: 6px;
    font-weight: 700;
    border-bottom: 2px solid;
}
.bs-hl-danger {
    background: #FEE2E2;
    color: #991B1B;
    border-color: #DC2626;
}
.bs-hl-warn {
    background: #FEF3C7;
    color: #92400E;
    border-color: #D97706;
}
.bs-hl-info {
    background: #DBEAFE;
    color: #1E40AF;
    border-color: #2563EB;
}

/* Signal rows */
.bs-signal {
    background: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-left: 5px solid #1D4ED8;
    border-radius: 10px;
    padding: 0.85rem 1rem;
    margin-bottom: 0.65rem;
}
.bs-signal-high { border-left-color: #DC2626; }
.bs-signal-warn { border-left-color: #D97706; }
.bs-signal-info { border-left-color: #2563EB; }
.bs-signal-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 0.5rem;
    flex-wrap: wrap;
    font-weight: 700;
    color: #0F172A;
    margin-bottom: 0.25rem;
}
.bs-pts {
    background: #EFF6FF;
    color: #1E40AF;
    border: 1px solid #BFDBFE;
    font-size: 0.78rem;
    font-weight: 700;
    padding: 0.12rem 0.5rem;
    border-radius: 999px;
}
.bs-signal-why {
    color: #334155;
    font-size: 0.93rem;
    margin: 0.15rem 0 0.25rem 0;
    line-height: 1.45;
}
.bs-signal-match {
    color: #475569;
    font-size: 0.84rem;
    margin: 0;
}

/* Emergency Helpline Card */
.bs-helpline {
    background: linear-gradient(135deg, #0B1F4B 0%, #1E3A8A 100%);
    color: #FFFFFF;
    border-radius: 16px;
    padding: 1.35rem 1.5rem;
    margin-bottom: 1.1rem;
}
.bs-helpline-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 0.9rem;
    margin: 0.85rem 0;
}
.bs-helpline-tile {
    background: rgba(255, 255, 255, 0.12);
    border: 1px solid rgba(255, 255, 255, 0.24);
    border-radius: 12px;
    padding: 0.9rem 1rem;
}
.bs-helpline-tile .label {
    font-size: 0.8rem;
    color: #BFDBFE;
    text-transform: uppercase;
    font-weight: 600;
    letter-spacing: 0.03em;
}
.bs-helpline-tile .value {
    font-size: 1.45rem;
    font-weight: 800;
    color: #FFFFFF;
    margin-top: 0.18rem;
    word-break: break-word;
}
.bs-helpline-tile a {
    color: #FFFFFF !important;
    text-decoration: underline;
    font-size: 1.05rem;
    font-weight: 700;
}

/* Footer */
.bs-footer {
    text-align: center;
    color: #475569;
    font-size: 0.85rem;
    border-top: 1px solid #CBD5E1;
    margin-top: 2rem;
    padding-top: 1rem;
}

/* Sidebar navy styling */
section[data-testid="stSidebar"] {
    background: #0B1F4B;
}
section[data-testid="stSidebar"] * {
    color: #F8FAFC !important;
}
section[data-testid="stSidebar"] div[data-baseweb="select"] * {
    color: #0F172A !important;
}
section[data-testid="stSidebar"] hr {
    border-color: rgba(255, 255, 255, 0.2);
}

/* Ensure crisp buttons on mobile */
div.stButton > button {
    border-radius: 10px;
    font-weight: 600;
    min-height: 2.6rem;
}
div.stButton > button[kind="primary"] {
    background-color: #1D4ED8;
    border-color: #1D4ED8;
    color: #FFFFFF;
}
div.stButton > button[kind="primary"]:hover {
    background-color: #1E40AF;
    border-color: #1E40AF;
}

/* Make progress bar clear & modern */
div[data-testid="stProgress"] > div > div > div > div {
    border-radius: 999px;
}

@media (max-width: 640px) {
    .block-container {
        padding-left: 0.85rem;
        padding-right: 0.85rem;
    }
    .bs-hero {
        padding: 1.25rem 1.15rem;
    }
    .bs-risk-card {
        padding: 1rem 1.05rem;
    }
    .bs-score-box {
        width: 100%;
    }
}
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Helpers for safe rendering
# ---------------------------------------------------------------------------
HIGH_SEVERITY_CATEGORIES = {
    "otp_request",
    "upi_pin_request",
    "fake_kyc",
    "account_suspension",
    "electricity_disconnection",
    "courier_scam",
}
WARN_SEVERITY_CATEGORIES = {
    "urgent_payment",
    "suspicious_reward",
    "job_offer",
    "govt_subsidy",
    "suspicious_phone",
}


def _highlight_class(category: str) -> str:
    if category in HIGH_SEVERITY_CATEGORIES:
        return "bs-hl-danger"
    if category in WARN_SEVERITY_CATEGORIES:
        return "bs-hl-warn"
    return "bs-hl-info"


def render_highlighted_text(text: str, highlights: List[HighlightSpan], lang: str) -> str:
    """Safely escape user input and wrap detected fraud phrases with styled marks."""
    if not highlights:
        return html.escape(text)
    parts: List[str] = []
    cursor = 0
    for span in highlights:
        if span.start > cursor:
            parts.append(html.escape(text[cursor : span.start]))
        cat_label = CATEGORY_INFO.get(span.category, {}).get(lang, {}).get("label", span.category)
        css_cls = _highlight_class(span.category)
        parts.append(
            f'<mark class="bs-hl {css_cls}" title="{html.escape(cat_label)}">'
            f"{html.escape(text[span.start : span.end])}</mark>"
        )
        cursor = span.end
    if cursor < len(text):
        parts.append(html.escape(text[cursor:]))
    return "".join(parts)


def render_risk_banner(score: int, risk_level: str, t: dict) -> None:
    if risk_level == "High":
        css, title, summary, icon = "bs-risk-high", t["risk_high"], t["risk_high_summary"], "🚨"
    elif risk_level == "Medium":
        css, title, summary, icon = "bs-risk-medium", t["risk_medium"], t["risk_medium_summary"], "⚠️"
    else:
        css, title, summary, icon = "bs-risk-low", t["risk_low"], t["risk_low_summary"], "✅"

    st.markdown(
        f"""
        <div class="bs-risk-card {css}">
            <div style="flex: 1 1 260px;">
                <div class="bs-risk-badge">{html.escape(t['risk_label'])}</div>
                <div class="bs-risk-title">{icon} {html.escape(title)}</div>
                <p class="bs-risk-summary">{html.escape(summary)}</p>
            </div>
            <div class="bs-score-box">
                <div class="bs-risk-badge">{html.escape(t['score_label'])}</div>
                <div class="bs-score-num">{score}</div>
                <div class="bs-score-cap">/ 100</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.progress(max(0, min(100, score)))


def render_score_breakdown(steps, final_score: int, label_lookup, t: dict, lang: str = "en") -> None:
    st.markdown(f"#### {t['score_calc_heading']}")
    if not steps:
        st.info(t["no_highlights"])
        return
    rows = []
    running = 0
    col_ind = "संकेत" if lang == "hi" else "Indicator"
    col_det = "मिले शब्द / विवरण" if lang == "hi" else "Matched / Detail"
    for step in steps:
        label = label_lookup(step.key)
        running += step.points
        rows.append(
            {
                col_ind: label,
                col_det: step.detail,
                t["points_unit"].upper(): f"+{step.points}",
            }
        )
    raw_note = (
        (f" (कुल जोड़: {running} → अधिकतम 100)" if lang == "hi" else f" (raw sum: {running} → capped at 100)")
        if running > 100
        else ""
    )
    rows.append(
        {
            col_ind: t["score_total_label"] + raw_note,
            col_det: "",
            t["points_unit"].upper(): f"{final_score} / 100",
        }
    )
    st.dataframe(rows, width="stretch", hide_index=True)


def render_url_result(result: URLAnalysisResult, lang: str, t: dict, show_header: bool = True) -> None:
    if result.error == "empty_url":
        st.warning(t["url_empty_error"])
        return
    if result.error == "url_too_long":
        st.error(t["url_too_long_error"])
        return
    if result.error == "invalid_url":
        st.error(t["url_invalid_error"])
        return

    if show_header:
        st.markdown(f"### {t['result_heading']}")
    render_risk_banner(result.score, result.risk_level, t)

    c1, c2 = st.columns(2)
    with c1:
        st.metric(t["url_parsed_label"], result.hostname or "—")
    with c2:
        st.metric(t["url_scheme_label"], result.scheme or "—")

    st.caption(f"🔒 {t['url_never_visited']}  |  ℹ️ {t['url_disclaimer']}")

    st.markdown(f"#### {t['url_findings_heading']}")
    if not result.findings:
        st.success(t["url_no_findings"])
    else:
        for f in result.findings:
            info_text = URL_FINDING_INFO.get(f.code, {}).get(lang, f.code)
            sev_cls = (
                "bs-signal-high"
                if f.severity == "high"
                else ("bs-signal-warn" if f.severity == "warn" else "bs-signal-info")
            )
            pts_label = f"+{f.points} {t['points_unit']}" if f.points > 0 else "INFO"
            st.markdown(
                f"""
                <div class="bs-signal {sev_cls}">
                    <div class="bs-signal-head">
                        <span>{html.escape(f.detail)}</span>
                        <span class="bs-pts">{html.escape(pts_label)}</span>
                    </div>
                    <p class="bs-signal-why">{html.escape(info_text)}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )

    if result.score_breakdown:
        render_score_breakdown(
            result.score_breakdown,
            result.score,
            lambda k: URL_FINDING_INFO.get(k, {}).get(lang, k),
            t,
            lang=lang,
        )


def render_message_result(result: MessageAnalysisResult, lang: str, t: dict) -> None:
    if result.error == "empty_message":
        st.warning(t["msg_empty_error"])
        return
    if result.error == "message_too_long":
        st.error(t["msg_too_long_error"])
        return

    st.markdown(f"### {t['result_heading']}")
    render_risk_banner(result.score, result.risk_level, t)

    # Highlighted text
    st.markdown(f"#### {t['highlighted_heading']}")
    if result.highlights:
        highlighted_html = render_highlighted_text(result.text, result.highlights, lang)
        st.markdown(f'<div class="bs-highlight-box">{highlighted_html}</div>', unsafe_allow_html=True)
    else:
        st.info(t["no_highlights"])

    # Detected signals & plain-language explanations
    if result.signals:
        st.markdown(f"#### {t['why_heading']}")
        for sig in result.signals:
            meta = CATEGORY_INFO.get(sig.category, {}).get(lang, {"label": sig.category, "why": ""})
            sev_cls = (
                "bs-signal-high"
                if sig.category in HIGH_SEVERITY_CATEGORIES
                else ("bs-signal-warn" if sig.category in WARN_SEVERITY_CATEGORIES else "bs-signal-info")
            )
            matched_escaped = html.escape(", ".join(sig.matches))
            st.markdown(
                f"""
                <div class="bs-signal {sev_cls}">
                    <div class="bs-signal-head">
                        <span>{html.escape(meta['label'])}</span>
                        <span class="bs-pts">+{sig.points} {html.escape(t['points_unit'])}</span>
                    </div>
                    <p class="bs-signal-why">{html.escape(meta['why'])}</p>
                    <p class="bs-signal-match"><strong>{html.escape(t['matched_label'])}:</strong> {matched_escaped}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Score breakdown table
    render_score_breakdown(
        result.score_breakdown,
        result.score,
        lambda k: CATEGORY_INFO.get(k, {}).get(lang, {}).get("label", k),
        t,
        lang=lang,
    )

    # Embedded URLs checked offline
    if result.embedded_urls:
        st.markdown(f"#### {t['embedded_links_heading']}")
        for idx, url_res in enumerate(result.embedded_urls, start=1):
            with st.expander(f"🔗 Link {idx}: {url_res.raw_url[:80]} — {url_res.risk_level} ({url_res.score}/100)"):
                render_url_result(url_res, lang, t, show_header=False)

    # Practical next steps
    st.markdown(f"#### {t['next_steps_heading']}")
    steps = get_next_steps([s.category for s in result.signals], result.risk_level, lang)
    for step in steps:
        st.markdown(f"- {step}")


# ---------------------------------------------------------------------------
# Sidebar: Language & Navigation & Emergency Quick Reference
# ---------------------------------------------------------------------------
if "msg_input" not in st.session_state:
    st.session_state["msg_input"] = ""
if "url_input" not in st.session_state:
    st.session_state["url_input"] = ""

with st.sidebar:
    st.markdown("## 🛡️ BharatShield AI")
    lang = st.selectbox(
        "Language / भाषा",
        options=list(SUPPORTED_LANGUAGES.keys()),
        format_func=lambda k: SUPPORTED_LANGUAGES[k],
        index=0,
    )
    t = UI[lang]

    st.markdown("---")
    nav_options = {
        "message": f"📩 {t['nav_message']}",
        "url": f"🔗 {t['nav_url']}",
        "safety": f"🆘 {t['nav_safety']}",
    }
    selected_page = st.radio(
        t["nav_label"],
        options=list(nav_options.keys()),
        format_func=lambda k: nav_options[k],
        index=0,
    )

    st.markdown("---")
    st.markdown(f"### 🚨 {t['helpline_title']}")
    st.markdown(f"**{t['helpline_number_label']}:** `1930`")
    st.markdown(f"**{t['helpline_portal_label']}:** [cybercrime.gov.in](https://cybercrime.gov.in/)")
    st.markdown("---")
    st.caption(f"🔒 {t['privacy_note']}")

# ---------------------------------------------------------------------------
# Main Hero Header
# ---------------------------------------------------------------------------
st.markdown(
    f"""
    <div class="bs-hero">
        <div class="bs-hero-top">
            <span class="bs-pill">🇮🇳 {html.escape(t['badge_hackathon'])}</span>
            <span class="bs-pill">🔒 {html.escape(t['badge_privacy'])}</span>
        </div>
        <h1>🛡️ {html.escape(t['brand'])}</h1>
        <p>{html.escape(t['tagline'])}</p>
    </div>
    """,
    unsafe_allow_html=True,
)

st.info(f"ℹ️ {t['disclaimer_short']}")

# ---------------------------------------------------------------------------
# Page 1: Message Scam Detector
# ---------------------------------------------------------------------------
if selected_page == "message":
    st.subheader(f"📩 {t['msg_header']}")
    st.write(t["msg_subtitle"])

    # Quick sample buttons for hackathon demos
    st.caption(t["msg_samples_label"])
    samples = SAMPLE_MESSAGES[lang]
    sample_cols = st.columns(len(samples))
    for col, sample in zip(sample_cols, samples):
        with col:
            if st.button(sample["label"], key=f"sample_msg_{lang}_{sample['label']}", width="stretch"):
                st.session_state["msg_input"] = sample["text"]
                st.session_state["auto_analyze_msg"] = True

    msg_text = st.text_area(
        t["msg_input_label"],
        key="msg_input",
        height=165,
        placeholder=t["msg_input_placeholder"],
        max_chars=5200,
    )

    btn_col1, btn_col2, _ = st.columns([1.4, 1, 2.6])
    with btn_col1:
        analyze_clicked = st.button(f"🔍 {t['msg_analyze_btn']}", type="primary", width="stretch")
    with btn_col2:
        if st.button(t["msg_clear_btn"], width="stretch"):
            st.session_state["msg_input"] = ""
            st.session_state["auto_analyze_msg"] = False
            st.rerun()

    should_analyze = analyze_clicked or st.session_state.pop("auto_analyze_msg", False)
    if should_analyze:
        try:
            result = analyze_message(msg_text)
            render_message_result(result, lang, t)
        except Exception as exc:  # Defensive UI boundary
            st.error(f"Unexpected analysis error: {exc}")

    with st.expander(f"📘 {t['methodology_title']}"):
        st.markdown(t["methodology_body"])
        checked_cats = [
            CATEGORY_INFO[k][lang]["label"]
            for k in (
                "otp_request",
                "upi_pin_request",
                "urgent_payment",
                "fake_kyc",
                "account_suspension",
                "suspicious_reward",
                "job_offer",
                "courier_scam",
                "electricity_disconnection",
                "govt_subsidy",
            )
        ]
        st.markdown(f"**{t['cat_summary_header']} (10):** " + " • ".join(checked_cats))

# ---------------------------------------------------------------------------
# Page 2: Suspicious Link Checker
# ---------------------------------------------------------------------------
elif selected_page == "url":
    st.subheader(f"🔗 {t['url_header']}")
    st.markdown(t["url_subtitle"])

    st.caption(t["url_samples_label"])
    url_samples = SAMPLE_URLS[lang]
    u_cols = st.columns(len(url_samples))
    for col, sample in zip(u_cols, url_samples):
        with col:
            if st.button(sample["label"], key=f"sample_url_{lang}_{sample['label']}", width="stretch"):
                st.session_state["url_input"] = sample["url"]
                st.session_state["auto_analyze_url"] = True

    url_text = st.text_input(
        t["url_input_label"],
        key="url_input",
        placeholder=t["url_input_placeholder"],
        max_chars=2100,
    )

    u_btn1, u_btn2, _ = st.columns([1.4, 1, 2.6])
    with u_btn1:
        check_url_clicked = st.button(f"🔎 {t['url_analyze_btn']}", type="primary", width="stretch")
    with u_btn2:
        if st.button(t["msg_clear_btn"], key="url_clear_btn", width="stretch"):
            st.session_state["url_input"] = ""
            st.session_state["auto_analyze_url"] = False
            st.rerun()

    should_check_url = check_url_clicked or st.session_state.pop("auto_analyze_url", False)
    if should_check_url:
        try:
            url_result = analyze_url(url_text)
            render_url_result(url_result, lang, t)
        except Exception as exc:  # Defensive UI boundary
            st.error(f"Unexpected URL analysis error: {exc}")

    with st.expander(f"📘 {t['methodology_title']}"):
        st.markdown(t["url_disclaimer"])
        st.markdown(t["privacy_note"])

# ---------------------------------------------------------------------------
# Page 3: Emergency Safety Tips & India Reporting
# ---------------------------------------------------------------------------
else:
    st.subheader(f"🆘 {t['safety_header']}")
    st.write(t["safety_intro"])

    st.markdown(
        f"""
        <div class="bs-helpline">
            <h3 style="color:#FFFFFF; margin:0 0 0.3rem 0;">🚨 {html.escape(t['helpline_title'])}</h3>
            <div class="bs-helpline-grid">
                <div class="bs-helpline-tile">
                    <div class="label">{html.escape(t['helpline_number_label'])}</div>
                    <div class="value">1930</div>
                </div>
                <div class="bs-helpline-tile">
                    <div class="label">{html.escape(t['helpline_portal_label'])}</div>
                    <div class="value"><a href="https://cybercrime.gov.in/" target="_blank" rel="noopener noreferrer">https://cybercrime.gov.in/</a></div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown(t["helpline_note"])

    col_left, col_right = st.columns(2)
    with col_left:
        st.markdown(f"### 🔐 {t['golden_rules_title']}")
        for (rule,) in t["golden_rules"]:
            st.markdown(f"- {rule}")
    with col_right:
        st.markdown(f"### ⚠️ {t['common_scams_title']}")
        for (scam,) in t["common_scams"]:
            st.markdown(f"- {scam}")

    with st.expander(f"🔒 {t['methodology_title']}"):
        st.markdown(t["methodology_body"])
        st.markdown(t["privacy_note"])

# ---------------------------------------------------------------------------
# Footer
# ---------------------------------------------------------------------------
st.markdown(f'<div class="bs-footer">{html.escape(t["footer_note"])}</div>', unsafe_allow_html=True)
