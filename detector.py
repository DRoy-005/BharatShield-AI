"""
BharatShield AI - Transparent Rule-Based Fraud Detection Engine.

IMPORTANT:
- This module uses deterministic, explainable heuristic rules — NOT a trained ML model.
- It performs ZERO network calls, NEVER opens or visits submitted URLs, and NEVER
  stores or logs submitted messages or URLs.
- Detection results are preliminary awareness indicators, not a 100% guarantee.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

MAX_MESSAGE_LENGTH = 5000
MAX_URL_LENGTH = 2048

# ---------------------------------------------------------------------------
# Risk threshold configuration
# ---------------------------------------------------------------------------
LOW_MAX = 24
MEDIUM_MAX = 54


def risk_level_from_score(score: int) -> str:
    """Map numeric risk score (0-100) to Low / Medium / High."""
    if score >= MEDIUM_MAX + 1:
        return "High"
    if score >= LOW_MAX + 1:
        return "Medium"
    return "Low"


# ---------------------------------------------------------------------------
# Message fraud categories (all 10 required + 3 supporting signals)
# ---------------------------------------------------------------------------
# Each entry: weight, is_primary, patterns (regex strings, case-insensitive)
MESSAGE_RULES: Dict[str, Dict] = {
    "otp_request": {
        "weight": 35,
        "is_primary": True,
        "patterns": [
            r"otp\s+(?:bhejo|bhej\s+do|batao|share\s+karo|send\s+karo)",
            r"(?:code|otp)\s+(?:bata\s+do|bhej\s+do)",

            r"\botp\b",
            r"one[\s-]?time[\s-]?password",
            r"verification\s+code",
            r"security\s+code",
            r"6[\s-]?digit\s+code",
            r"4[\s-]?digit\s+code",
            r"share\s+(?:the\s+|your\s+)?(?:otp|code)",
            r"send\s+(?:the\s+|your\s+)?(?:otp|code)",
            r"tell\s+(?:me\s+)?(?:the\s+|your\s+)?(?:otp|code)",
            r"ओटीपी",
            r"सत्यापन\s+कोड",
        ],
    },
    "upi_pin_request": {
        "weight": 38,
        "is_primary": True,
        "patterns": [
            r"upi\s+pin\s+(?:batao|bhejo|daalo|dalo|share\s+karo)",
            r"pin\s+(?:batao|bhejo|share\s+karo)\s+(?:to\s+)?(?:receive|payment)",

            r"\bupi\s*pin\b",
            r"\bm[\s-]?pin\b",
            r"\batm\s*pin\b",
            r"\bcvv\b",
            r"enter\s+(?:your\s+)?(?:upi\s+)?pin",
            r"share\s+(?:your\s+)?(?:upi\s+|atm\s+)?pin",
            r"approve\s+(?:the\s+)?(?:collect|payment|request)",
            r"collect\s+request",
            r"scan\s+(?:this\s+|the\s+)?qr(?:\s+code)?\s+(?:to\s+)?(?:receive|get|claim)",
            r"pin\s+to\s+receive",
            r"debit\s+card\s+number",
            r"banking\s+password",
            r"net[\s-]?banking\s+password",
            r"यूपीआई\s+पिन",
            r"पिन\s+दर्ज",
            r"सीवीवी",
        ],
    },
    "urgent_payment": {
        "weight": 26,
        "is_primary": True,
        "patterns": [
            r"paise\s+(?:bhejo|bhej\s+do|transfer\s+karo)",
            r"abhi\s+(?:payment|paisa|paise)\s+(?:karo|bhejo)",

            r"pay\s+(?:now|immediately|urgently|today)",
            r"transfer\s+(?:now|immediately|money|rs\.?|inr|₹)",
            r"send\s+(?:rs\.?|inr|₹)\s*\d+",
            r"processing\s+fee",
            r"registration\s+fee",
            r"refundable\s+(?:fee|deposit|amount)",
            r"security\s+deposit",
            r"pay\s+(?:a\s+|the\s+|your\s+|customs?\s+)?(?:fine|penalty|fee|tax|duty|charge)",
            r"customs?\s+duty",
            r"urgent\s+payment",
            r"advance\s+payment",
            r"pay\s+(?:rs\.?|inr|₹)\s*\d+",
            r"तुरंत\s+भुगतान",
            r"प्रोसेसिंग\s+फीस",
            r"पैसे\s+(?:भेजें|ट्रांसफर)",
        ],
    },
    "fake_kyc": {
        "weight": 30,
        "is_primary": True,
        "patterns": [
            r"kyc\s+(?:update|complete|verify)\s+kar(?:o|na)",
            r"(?:pan|aadhaar|aadhar)\s+(?:update|link)\s+kar(?:o|na)",

            r"\bkyc\b",
            r"\bre[\s-]?kyc\b",
            r"update\s+(?:your\s+)?(?:pan|aadhaar|aadhar|kyc)",
            r"verify\s+(?:your\s+)?(?:pan|aadhaar|aadhar|kyc|account)",
            r"pan\s+(?:card\s+)?(?:update|link|expired|blocked)",
            r"aadhaar?\s+(?:update|verification|link|expired)",
            r"kyc\s+(?:expired|pending|incomplete|suspended|update|verification)",
            r"केवाईसी",
            r"पैन\s+अपडेट",
            r"आधार\s+अपडेट",
        ],
    },
    "account_suspension": {
        "weight": 28,
        "is_primary": True,
        "patterns": [
            r"account\s+(?:band|block)\s+ho\s+(?:jayega|jaayega|gaya)",
            r"account\s+band\s+kar\s+diya\s+jayega",

            r"account\s+(?:has\s+been\s+|will\s+be\s+|is\s+)?(?:blocked|suspended|deactivated|frozen|closed|locked|restricted|hold|on\s+hold)",
            r"sim\s+(?:card\s+)?(?:will\s+be\s+)?(?:blocked|deactivated|disconnected|suspended)",
            r"card\s+(?:has\s+been\s+|will\s+be\s+)?(?:blocked|suspended|deactivated|expired)",
            r"(?:bank|sbi|hdfc|icici|axis|pnb|upi|paytm|phonepe)\s+account\s+.*?(?:block|suspend|deactivat|clos|freeze)",
            r"number\s+will\s+be\s+blocked",
            r"khata\s+band",
            r"खाता\s+(?:बंद|ब्लॉक|निलंबित)",
            r"सिम\s+(?:बंद|ब्लॉक)",
        ],
    },
    "suspicious_reward": {
        "weight": 26,
        "is_primary": True,
        "patterns": [
            r"\bcongratulations\b",
            r"\bcongrats\b",
            r"you\s+(?:have\s+)?won\b",
            r"\blottery\b",
            r"\bjackpot\b",
            r"\bkbc\b",
            r"lucky\s+(?:winner|draw)",
            r"cashback\s+(?:of\s+)?(?:rs\.?|inr|₹|\d)",
            r"claim\s+(?:your\s+)?(?:prize|reward|bonus|cashback|gift|refund|amount)",
            r"free\s+(?:gift|voucher|iphone|mobile|recharge)",
            r"scratch\s+card",
            r"बधाई\s+हो",
            r"इनाम",
            r"लॉटरी",
            r"कैशबैक",
        ],
    },
    "job_offer": {
        "weight": 25,
        "is_primary": True,
        "patterns": [
            r"ghar\s+baithe\s+(?:roz|daily)\s+(?:\d+\s*)?(?:rs|rupees|rupaye)?\s*(?:kamai|kamao|income)",

            r"work\s+from\s+home",
            r"part[\s-]?time\s+job",
            r"daily\s+(?:income|earning|payout|salary|wage)",
            r"earn\s+(?:rs\.?|inr|₹)?\s*\d[\d,\s]*(?:per\s+day|daily|/|a\s+day|every\s+day)",
            r"like\s+(?:and|&)\s+(?:subscribe|earn|comment|follow)",
            r"telegram\s+(?:task|job|group|channel)",
            r"prepaid\s+task",
            r"simple\s+(?:online\s+)?task",
            r"no\s+(?:experience|qualification)\s+(?:required|needed)",
            r"guaranteed\s+(?:income|return|profit)",
            r"घर\s+बैठे\s+(?:काम|कमाएं|कमाए)",
            r"पार्ट\s+टाइम\s+जॉब",
            r"रोजाना\s+कमाएं",
        ],
    },
    "courier_scam": {
        "weight": 28,
        "is_primary": True,
        "patterns": [
            r"parcel\s+(?:customs|airport|warehouse)\s+(?:mein|me)\s+(?:atka|rok|ruka)",
            r"parcel\s+(?:release|clear)\s+karne\s+ke\s+liye\s+(?:fee|payment)",

            r"\bcourier\b",
            r"\bparcel\b",
            r"\bcustoms\b",
            r"\bfedex\b",
            r"\bdhl\b",
            r"\bindia\s*post\b",
            r"delivery\s+(?:failed|attempted|pending|on\s+hold)",
            r"illegal\s+(?:item|substance|package|drugs|passport)",
            r"held\s+at\s+(?:customs|airport|warehouse)",
            r"update\s+(?:your\s+)?(?:delivery\s+)?address",
            r"redeliver",
            r"customs\s+(?:clearance|duty|fee)",
            r"arrest\s+warrant",
            r"digital\s+arrest",
            r"पार्सल",
            r"कूरियर",
            r"कस्टम",
            r"डिजिटल\s+अरेस्ट",
        ],
    },
    "electricity_disconnection": {
        "weight": 32,
        "is_primary": True,
        "patterns": [
            r"bijli\s+(?:aaj|kal)\s+(?:kat|band)\s+(?:jayegi|jaayegi)",
            r"bill\s+abhi\s+pay\s+karo\s+warna\s+bijli",

            r"electricity\s+(?:bill|supply|connection|power|office|officer)",
            r"(?:power|light|electricity)\s+(?:will\s+be\s+)?(?:disconnected|cut|stopped)",
            r"bill\s+(?:was\s+not|is\s+not|not|unpaid|pending)\s*(?:updated|paid)?",
            r"disconnected\s+(?:tonight|today|at\s+\d|within)",
            r"previous\s+month\s+bill",
            r"\bmseb\b|\bbescom\b|\bmsedcl\b|\btata\s+power\b|\bbspcl\b|\buppcl\b|\btneb\b|\bbses\b",
            r"\bbijli\b",
            r"electricity\s+officer",
            r"बिजली\s+(?:काट|कनेक्शन|बिल)",
        ],
    },
    "govt_subsidy": {
        "weight": 25,
        "is_primary": True,
        "patterns": [
            r"\bpm[\s-]?(?:kisan|awas|mudra|vishwakarma|surya\s*ghar|modi|yojana)\b",
            r"government\s+(?:subsidy|scheme|grant|benefit|bonus|free)",
            r"govt\.?\s+(?:subsidy|scheme|grant|benefit)",
            r"sarkari\s+yojana",
            r"free\s+(?:laptop|smartphone|mobile|tablet|solar|recharge|ration|gas)",
            r"gas\s+subsidy",
            r"lpg\s+subsidy",
            r"ayushman\s+(?:card|bharat)",
            r"subsidy\s+(?:approved|credited|pending|claim|amount)",
            r"सरकारी\s+योजना",
            r"सब्सिडी",
            r"पीएम\s+किसान",
            r"मुफ्त\s+(?:लैपटॉप|रिचार्ज|मोबाइल)",
        ],
    },
    "urgency_pressure": {
        "weight": 12,
        "is_primary": False,
        "patterns": [
            r"\burgent(?:ly)?\b",
            r"\bimmediately\b",
            r"\bright\s+now\b",
            r"within\s+\d+\s*(?:min|minute|minutes|hr|hrs|hour|hours)",
            r"last\s+(?:warning|chance|notice|reminder)",
            r"final\s+(?:warning|notice|reminder)",
            r"\btonight\b",
            r"\bact\s+(?:fast|now)\b",
            r"do\s+not\s+(?:ignore|delay|share|tell)",
            r"before\s+\d{1,2}(?::\d{2})?\s*(?:am|pm)",
            r"expire[sd]?\s+(?:today|soon|tonight|in\s+\d)",
            r"तुरंत",
            r"अंतिम\s+चेतावनी",
            r"जल्दी\s+करें",
            r"आज\s+रात",
        ],
    },
}

# Regex for finding URLs embedded in messages (including bare www. and common shorteners)
URL_IN_TEXT_RE = re.compile(
    r"(?:https?://[^\s<>'\"()\[\]{}]+|"
    r"www\.[^\s<>'\"()\[\]{}]+|"
    r"\b(?:bit\.ly|tinyurl\.com|rb\.gy|is\.gd|cutt\.ly|shorturl\.at|t\.co|goo\.gl|tiny\.cc|ow\.ly|rebrand\.ly)/[^\s<>'\"()\[\]{}]+)",
    re.IGNORECASE,
)

# Indian mobile number pattern (10 digits starting with 6-9, optional +91 / 91 prefix)
INDIAN_MOBILE_RE = re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")

OFFICIAL_IMPERSONATION_WORDS_RE = re.compile(
    r"(?:\b(?:bank|officer|manager|helpline|support|customs|electricity|kyc|sbi|hdfc|icici|axis|rbi|npci|uidai|police|cbi)\b|"
    r"अधिकारी|बैंक|बिजली|केवाईसी|कस्टम|पुलिस|कूरियर|हेल्पलाइन|खाता)",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# URL heuristic data (STRICTLY STATIC - NO NETWORK ACCESS)
# ---------------------------------------------------------------------------
URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "goo.gl",
    "ow.ly",
    "tiny.cc",
    "rebrand.ly",
    "s.id",
    "lnkd.in",
    "shorte.st",
    "adf.ly",
    "bc.vc",
    "cli.re",
    "v.gd",
    "buff.ly",
    "bl.ink",
    "linktr.ee",
}

SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".zip",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".work",
    ".support",
    ".buzz",
    ".rest",
    ".quest",
    ".loan",
    ".online",
    ".site",
    ".live",
    ".vip",
    ".shop",
    ".club",
    ".cfd",
    ".sbs",
    ".icu",
    ".cyou",
    ".monster",
    ".info",
    ".cc",
    ".pw",
    ".su",
}

DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file", "blob"}

SUSPICIOUS_EXTENSIONS = (".apk", ".exe", ".bat", ".scr", ".msi", ".cmd", ".ps1", ".zip", ".rar")

# Brand tokens and their legitimate root domains (used only to detect impersonation,
# NOT to certify safety!)
BRAND_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "sbi": ("onlinesbi.sbi", "sbi.co.in", "sbi.bank.in"),
    "hdfc": ("hdfcbank.com", "hdfcbank.bank.in"),
    "icici": ("icicibank.com", "icicibank.bank.in"),
    "axis": ("axisbank.com", "axisbank.bank.in"),
    "kotak": ("kotak.com", "kotak.bank.in"),
    "pnb": ("pnbindia.in", "netpnb.com"),
    "paytm": ("paytm.com", "paytmbank.com"),
    "phonepe": ("phonepe.com",),
    "gpay": ("pay.google.com", "google.com"),
    "npci": ("npci.org.in",),
    "bhim": ("bhimupi.org.in", "npci.org.in"),
    "uidai": ("uidai.gov.in",),
    "aadhaar": ("uidai.gov.in",),
    "aadhar": ("uidai.gov.in",),
    "incometax": ("incometax.gov.in", "incometaxindia.gov.in"),
    "epfo": ("epfindia.gov.in",),
    "irctc": ("irctc.co.in",),
    "indiapost": ("indiapost.gov.in",),
    "fedex": ("fedex.com",),
    "dhl": ("dhl.com", "dhl.co.in"),
    "amazon": ("amazon.in", "amazon.com"),
    "flipkart": ("flipkart.com",),
    "pmkisan": ("pmkisan.gov.in",),
    "cybercrime": ("cybercrime.gov.in",),
    "parivahan": ("parivahan.gov.in",),
    "echallan": ("echallan.parivahan.gov.in", "parivahan.gov.in"),
    "whatsapp": ("whatsapp.com", "wa.me"),
}

DECEPTIVE_DOMAIN_KEYWORDS = (
    "kyc",
    "verify",
    "update",
    "login",
    "signin",
    "secure",
    "account",
    "unlock",
    "suspend",
    "refund",
    "reward",
    "lottery",
    "prize",
    "cashback",
    "subsidy",
    "claim",
    "electricity",
    "bijli",
    "disconn",
    "customs",
    "parcel",
    "gov-in",
    "govin",
    "nic-in",
    "support-desk",
    "helpline",
)


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------
@dataclass
class HighlightSpan:
    start: int
    end: int
    category: str
    text: str


@dataclass
class SignalHit:
    category: str
    points: int
    matches: List[str] = field(default_factory=list)
    is_primary: bool = True


@dataclass
class ScoreStep:
    key: str
    points: int
    detail: str


@dataclass
class URLCheckFinding:
    code: str
    points: int
    severity: str  # "info" | "warn" | "high"
    detail: str


@dataclass
class URLAnalysisResult:
    raw_url: str
    normalized_url: str
    hostname: str
    scheme: str
    score: int
    risk_level: str
    findings: List[URLCheckFinding]
    score_breakdown: List[ScoreStep]
    error: Optional[str] = None


@dataclass
class MessageAnalysisResult:
    text: str
    score: int
    risk_level: str
    signals: List[SignalHit]
    highlights: List[HighlightSpan]
    score_breakdown: List[ScoreStep]
    embedded_urls: List[URLAnalysisResult]
    primary_category_count: int
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _merge_spans(spans: List[HighlightSpan]) -> List[HighlightSpan]:
    """Deduplicate and resolve overlapping spans (keep earliest, then longest)."""
    if not spans:
        return []
    ordered = sorted(spans, key=lambda s: (s.start, -(s.end - s.start)))
    merged: List[HighlightSpan] = []
    for span in ordered:
        if not merged or span.start >= merged[-1].end:
            merged.append(span)
        elif (span.end - span.start) > (merged[-1].end - merged[-1].start) and span.start == merged[-1].start:
            merged[-1] = span
    return merged


def _matches_domain_or_subdomain(hostname: str, domain: str) -> bool:
    return hostname == domain or hostname.endswith("." + domain)


def _is_ip_address(host: str) -> bool:
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _clean_extracted_url(url: str) -> str:
    return url.rstrip(".,;:!?\"')]>")


# ---------------------------------------------------------------------------
# Public API: URL Analysis (strictly offline static check)
# ---------------------------------------------------------------------------
def analyze_url(raw_url: str) -> URLAnalysisResult:
    """
    Perform a preliminary, offline static check of a URL string.
    NEVER opens, fetches, resolves DNS, or visits the submitted URL.
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return URLAnalysisResult(
            raw_url="",
            normalized_url="",
            hostname="",
            scheme="",
            score=0,
            risk_level="Low",
            findings=[],
            score_breakdown=[],
            error="empty_url",
        )
    if len(cleaned) > MAX_URL_LENGTH:
        return URLAnalysisResult(
            raw_url=cleaned[:200] + "...",
            normalized_url="",
            hostname="",
            scheme="",
            score=0,
            risk_level="Low",
            findings=[],
            score_breakdown=[],
            error="url_too_long",
        )

    findings: List[URLCheckFinding] = []
    breakdown: List[ScoreStep] = []

    # Check spaces / control characters inside raw string
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        findings.append(
            URLCheckFinding(
                code="control_or_space",
                points=20,
                severity="high",
                detail="whitespace/control chars",
            )
        )
        breakdown.append(ScoreStep(key="url_control_or_space", points=20, detail="whitespace/control chars"))

    # Inspect scheme carefully before normalizing
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+\-.]*):", cleaned)
    explicit_scheme = scheme_match.group(1).lower() if scheme_match else ""

    if explicit_scheme in DANGEROUS_SCHEMES:
        findings.append(
            URLCheckFinding(
                code="dangerous_scheme",
                points=70,
                severity="high",
                detail=f"{explicit_scheme}:",
            )
        )
        breakdown.append(ScoreStep(key="url_dangerous_scheme", points=70, detail=f"{explicit_scheme}:"))
        score = min(100, sum(f.points for f in findings))
        return URLAnalysisResult(
            raw_url=cleaned,
            normalized_url=cleaned,
            hostname="",
            scheme=explicit_scheme,
            score=score,
            risk_level=risk_level_from_score(score),
            findings=findings,
            score_breakdown=breakdown,
        )

    if explicit_scheme and explicit_scheme not in ("http", "https"):
        findings.append(
            URLCheckFinding(
                code="unusual_scheme",
                points=30,
                severity="high",
                detail=f"{explicit_scheme}:",
            )
        )
        breakdown.append(ScoreStep(key="url_unusual_scheme", points=30, detail=f"{explicit_scheme}:"))
        normalized = cleaned
    elif explicit_scheme:
        normalized = cleaned
    else:
        normalized = "http://" + cleaned

    try:
        parsed = urlsplit(normalized)
    except ValueError:
        return URLAnalysisResult(
            raw_url=cleaned,
            normalized_url="",
            hostname="",
            scheme=explicit_scheme,
            score=0,
            risk_level="Low",
            findings=[],
            score_breakdown=[],
            error="invalid_url",
        )

    hostname = (parsed.hostname or "").lower().rstrip(".")
    netloc = parsed.netloc or ""
    path_and_query = (parsed.path or "") + (("?" + parsed.query) if parsed.query else "")

    if not hostname or ("." not in hostname and not _is_ip_address(hostname)):
        return URLAnalysisResult(
            raw_url=cleaned,
            normalized_url=normalized,
            hostname=hostname,
            scheme=explicit_scheme,
            score=0,
            risk_level="Low",
            findings=[],
            score_breakdown=[],
            error="invalid_url",
        )

    # 1. Scheme check
    if explicit_scheme == "http":
        findings.append(
            URLCheckFinding(
                code="insecure_http",
                points=20,
                severity="warn",
                detail="http://",
            )
        )
        breakdown.append(ScoreStep(key="url_insecure_http", points=20, detail="http://"))
    elif not explicit_scheme:
        findings.append(
            URLCheckFinding(
                code="missing_scheme",
                points=5,
                severity="info",
                detail="no https://",
            )
        )
        breakdown.append(ScoreStep(key="url_missing_scheme", points=5, detail="no https://"))

    # 2. Userinfo '@' trick (e.g., https://sbi.co.in@evil.xyz)
    if "@" in netloc:
        findings.append(
            URLCheckFinding(
                code="at_symbol_trick",
                points=38,
                severity="high",
                detail=netloc.split("@")[0] + "@",
            )
        )
        breakdown.append(ScoreStep(key="url_at_symbol_trick", points=38, detail=netloc))

    # 3. Direct IP address host
    if _is_ip_address(hostname):
        findings.append(
            URLCheckFinding(
                code="ip_address",
                points=35,
                severity="high",
                detail=hostname,
            )
        )
        breakdown.append(ScoreStep(key="url_ip_address", points=35, detail=hostname))

    # 4. Punycode / non-ASCII homoglyph characters
    if "xn--" in hostname or any(ord(ch) > 127 for ch in hostname):
        findings.append(
            URLCheckFinding(
                code="homoglyph_punycode",
                points=35,
                severity="high",
                detail=hostname,
            )
        )
        breakdown.append(ScoreStep(key="url_homoglyph_punycode", points=35, detail=hostname))

    # 5. URL shortener
    if any(_matches_domain_or_subdomain(hostname, shortener) for shortener in URL_SHORTENERS):
        findings.append(
            URLCheckFinding(
                code="url_shortener",
                points=25,
                severity="warn",
                detail=hostname,
            )
        )
        breakdown.append(ScoreStep(key="url_shortener", points=25, detail=hostname))

    # 6. Suspicious TLD
    if not _is_ip_address(hostname):
        for tld in SUSPICIOUS_TLDS:
            if hostname.endswith(tld):
                findings.append(
                    URLCheckFinding(
                        code="suspicious_tld",
                        points=22,
                        severity="warn",
                        detail=tld,
                    )
                )
                breakdown.append(ScoreStep(key="url_suspicious_tld", points=22, detail=tld))
                break

    # 7. Brand impersonation in hostname (misleading domain pattern)
    if not _is_ip_address(hostname):
        impersonated: List[str] = []
        for brand, official_domains in BRAND_DOMAINS.items():
            if brand in hostname and not any(
                _matches_domain_or_subdomain(hostname, od) for od in official_domains
            ):
                impersonated.append(brand)
        if impersonated:
            detail_str = ", ".join(impersonated[:3])
            findings.append(
                URLCheckFinding(
                    code="brand_impersonation",
                    points=32,
                    severity="high",
                    detail=detail_str,
                )
            )
            breakdown.append(ScoreStep(key="url_brand_impersonation", points=32, detail=detail_str))

    # 8. Deceptive keywords in hostname (skip official .gov.in / .nic.in domains)
    is_gov_in = _matches_domain_or_subdomain(hostname, "gov.in") or _matches_domain_or_subdomain(
        hostname, "nic.in"
    )
    if not is_gov_in:
        found_keywords = [kw for kw in DECEPTIVE_DOMAIN_KEYWORDS if kw in hostname]
        if found_keywords:
            detail_str = ", ".join(found_keywords[:4])
            findings.append(
                URLCheckFinding(
                    code="deceptive_domain_words",
                    points=20,
                    severity="warn",
                    detail=detail_str,
                )
            )
            breakdown.append(ScoreStep(key="url_deceptive_domain_words", points=20, detail=detail_str))

    # 9. Excessive hyphens or deep subdomains
    labels = hostname.split(".") if hostname and not _is_ip_address(hostname) else []
    if hostname.count("-") >= 3:
        findings.append(
            URLCheckFinding(
                code="many_hyphens",
                points=15,
                severity="warn",
                detail=f"{hostname.count('-')} hyphens",
            )
        )
        breakdown.append(
            ScoreStep(key="url_many_hyphens", points=15, detail=f"{hostname.count('-')} hyphens")
        )
    if len(labels) >= 4:
        findings.append(
            URLCheckFinding(
                code="many_subdomains",
                points=15,
                severity="warn",
                detail=f"{len(labels)} labels",
            )
        )
        breakdown.append(
            ScoreStep(key="url_many_subdomains", points=15, detail=f"{len(labels)} labels")
        )

    # 10. Non-standard port
    try:
        port = parsed.port
    except ValueError:
        port = -1
    if port == -1:
        findings.append(
            URLCheckFinding(code="invalid_port", points=25, severity="high", detail="invalid port")
        )
        breakdown.append(ScoreStep(key="url_invalid_port", points=25, detail="invalid port"))
    elif port is not None and port not in (80, 443):
        findings.append(
            URLCheckFinding(code="unusual_port", points=18, severity="warn", detail=f":{port}")
        )
        breakdown.append(ScoreStep(key="url_unusual_port", points=18, detail=f":{port}"))

    # 11. Unusual characters / percent-encoding / executable download extensions
    pct_count = len(re.findall(r"%[0-9a-fA-F]{2}", path_and_query))
    has_unusual_chars = any(ord(ch) > 127 for ch in path_and_query) or pct_count >= 4
    if has_unusual_chars:
        findings.append(
            URLCheckFinding(
                code="unusual_chars",
                points=18,
                severity="warn",
                detail=f"{pct_count} encoded sequences" if pct_count >= 4 else "non-ASCII chars",
            )
        )
        breakdown.append(
            ScoreStep(
                key="url_unusual_chars",
                points=18,
                detail=f"{pct_count} encoded sequences" if pct_count >= 4 else "non-ASCII chars",
            )
        )

    path_lower = (parsed.path or "").lower()
    for ext in SUSPICIOUS_EXTENSIONS:
        if path_lower.endswith(ext):
            findings.append(
                URLCheckFinding(
                    code="suspicious_extension",
                    points=30,
                    severity="high",
                    detail=ext,
                )
            )
            breakdown.append(ScoreStep(key="url_suspicious_extension", points=30, detail=ext))
            break

    # 12. Excessive URL length
    if len(cleaned) > 100:
        findings.append(
            URLCheckFinding(
                code="very_long_url",
                points=10,
                severity="info",
                detail=f"{len(cleaned)} chars",
            )
        )
        breakdown.append(ScoreStep(key="url_very_long_url", points=10, detail=f"{len(cleaned)} chars"))

    # Note official-looking .gov.in / .nic.in domain without guaranteeing safety
    if is_gov_in and sum(f.points for f in findings) < 25:
        findings.append(
            URLCheckFinding(
                code="official_gov_tld_note",
                points=0,
                severity="info",
                detail=hostname,
            )
        )

    raw_total = sum(f.points for f in findings)
    score = min(100, raw_total)

    return URLAnalysisResult(
        raw_url=cleaned,
        normalized_url=normalized,
        hostname=hostname,
        scheme=explicit_scheme or "(none)",
        score=score,
        risk_level=risk_level_from_score(score),
        findings=findings,
        score_breakdown=breakdown,
    )


# ---------------------------------------------------------------------------
# Public API: Message Analysis
# ---------------------------------------------------------------------------
def analyze_message(text: str) -> MessageAnalysisResult:
    """
    Analyze a pasted SMS, WhatsApp, or email message using transparent
    rule-based fraud indicators. Never persists the submitted text.
    """
    cleaned = (text or "").strip()
    if not cleaned:
        return MessageAnalysisResult(
            text="",
            score=0,
            risk_level="Low",
            signals=[],
            highlights=[],
            score_breakdown=[],
            embedded_urls=[],
            primary_category_count=0,
            error="empty_message",
        )
    if len(cleaned) > MAX_MESSAGE_LENGTH:
        return MessageAnalysisResult(
            text="",
            score=0,
            risk_level="Low",
            signals=[],
            highlights=[],
            score_breakdown=[],
            embedded_urls=[],
            primary_category_count=0,
            error="message_too_long",
        )

    signals: List[SignalHit] = []
    spans: List[HighlightSpan] = []
    breakdown: List[ScoreStep] = []

    for cat_key, rule in MESSAGE_RULES.items():
        cat_matches: List[str] = []
        seen_lower = set()
        for pat in rule["patterns"]:
            for m in re.finditer(pat, cleaned, flags=re.IGNORECASE):
                matched_text = m.group(0)
                spans.append(HighlightSpan(m.start(), m.end(), cat_key, matched_text))
                norm = matched_text.lower()
                if norm not in seen_lower:
                    seen_lower.add(norm)
                    cat_matches.append(matched_text)
        if cat_matches:
            points = int(rule["weight"])
            is_primary = bool(rule["is_primary"])
            signals.append(
                SignalHit(
                    category=cat_key,
                    points=points,
                    matches=cat_matches[:6],
                    is_primary=is_primary,
                )
            )
            breakdown.append(
                ScoreStep(
                    key=cat_key,
                    points=points,
                    detail=", ".join(cat_matches[:3]),
                )
            )

    # Embedded URL check (static only)
    embedded_urls: List[URLAnalysisResult] = []
    url_matches: List[str] = []
    for m in URL_IN_TEXT_RE.finditer(cleaned):
        raw_u = _clean_extracted_url(m.group(0))
        if not raw_u:
            continue
        if raw_u.lower() not in [u.lower() for u in url_matches]:
            url_matches.append(raw_u)
            embedded_urls.append(analyze_url(raw_u))
        spans.append(HighlightSpan(m.start(), m.start() + len(raw_u), "embedded_link", raw_u))

    if embedded_urls:
        max_url_score = max(u.score for u in embedded_urls)
        base_url_pts = 10
        extra_url_pts = 0
        if max_url_score >= 55:
            extra_url_pts = 18
        elif max_url_score >= 25:
            extra_url_pts = 10
        total_url_pts = base_url_pts + extra_url_pts
        signals.append(
            SignalHit(
                category="embedded_link",
                points=total_url_pts,
                matches=url_matches[:3],
                is_primary=False,
            )
        )
        breakdown.append(
            ScoreStep(
                key="embedded_link",
                points=total_url_pts,
                detail=", ".join(url_matches[:2]),
            )
        )

    # Personal Indian mobile number combined with official/support/threat terms
    mobile_matches = [m.group(0) for m in INDIAN_MOBILE_RE.finditer(cleaned)]
    if mobile_matches and OFFICIAL_IMPERSONATION_WORDS_RE.search(cleaned):
        signals.append(
            SignalHit(
                category="suspicious_phone",
                points=10,
                matches=mobile_matches[:2],
                is_primary=False,
            )
        )
        breakdown.append(
            ScoreStep(
                key="suspicious_phone",
                points=10,
                detail=", ".join(mobile_matches[:2]),
            )
        )
        for m in INDIAN_MOBILE_RE.finditer(cleaned):
            spans.append(HighlightSpan(m.start(), m.end(), "suspicious_phone", m.group(0)))

    primary_count = sum(1 for s in signals if s.is_primary)

    # Multi-signal combination bonus (reflects layered social-engineering tactics)
    combo_bonus = 0
    if primary_count >= 3:
        combo_bonus = 14
        breakdown.append(
            ScoreStep(
                key="multi_signal_bonus",
                points=combo_bonus,
                detail=f"{primary_count} primary indicators",
            )
        )
    elif primary_count == 2:
        combo_bonus = 8
        breakdown.append(
            ScoreStep(
                key="multi_signal_bonus",
                points=combo_bonus,
                detail=f"{primary_count} primary indicators",
            )
        )

    raw_total = sum(s.points for s in signals) + combo_bonus
    final_score = min(100, raw_total)

    return MessageAnalysisResult(
        text=cleaned,
        score=final_score,
        risk_level=risk_level_from_score(final_score),
        signals=sorted(signals, key=lambda s: -s.points),
        highlights=_merge_spans(spans),
        score_breakdown=breakdown,
        embedded_urls=embedded_urls,
        primary_category_count=primary_count,
    )
