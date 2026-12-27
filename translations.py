"""
BharatShield AI - Bilingual UI Strings & Explanations (English & Hindi).
"""

from __future__ import annotations

from typing import Dict, List

SUPPORTED_LANGUAGES = {"en": "English", "hi": "हिन्दी (Hindi)"}

UI: Dict[str, Dict] = {
    "en": {
        "brand": "BharatShield AI",
        "tagline": "Your Everyday Digital Fraud Protection Assistant",
        "badge_hackathon": "Build for Bharat Hackathon MVP",
        "badge_privacy": "Zero Storage • Local Analysis",
        "lang_label": "Language / भाषा",
        "nav_label": "Choose a tool",
        "nav_message": "Message Scam Detector",
        "nav_url": "Suspicious Link Checker",
        "nav_safety": "Emergency Safety Tips",
        "disclaimer_short": (
            "Preliminary rule-based check only. No tool is 100% accurate — always verify through "
            "official bank, utility, or government channels."
        ),
        "privacy_note": (
            "Privacy: Messages and links you paste are analyzed only in memory during this session "
            "and are never stored, logged, or sent to any external AI or paid API."
        ),
        "methodology_title": "How BharatShield AI works (Transparent Logic)",
        "methodology_body": (
            "This MVP uses an **explainable, rule-based heuristic scoring engine** — not a black-box "
            "or claimed machine-learning model. Each detected fraud category adds a fixed weight "
            "(counted once per category), plus a small bonus when multiple primary scam tactics appear "
            "together. The score is capped at 100 and mapped to: **Low (0–24)**, **Medium (25–54)**, "
            "and **High (55–100)**. No accuracy percentage is claimed because no benchmark dataset was "
            "evaluated in this MVP."
        ),
        # Message Detector
        "msg_header": "Message Scam Detector",
        "msg_subtitle": (
            "Paste an SMS, WhatsApp message, or email below to check for common Indian digital fraud "
            "warning signs."
        ),
        "msg_samples_label": "Try a sample message:",
        "msg_input_label": "Paste the suspicious message here",
        "msg_input_placeholder": (
            "Example: Dear customer, your electricity will be disconnected tonight because your previous "
            "month bill was not updated. Call officer immediately at 98765XXXXX."
        ),
        "msg_analyze_btn": "Analyze Message",
        "msg_clear_btn": "Clear",
        "msg_empty_error": "Please paste a message before clicking Analyze.",
        "msg_too_long_error": "Message is too long (maximum 5,000 characters). Please shorten it.",
        "result_heading": "Risk Assessment",
        "risk_label": "Risk Level",
        "score_label": "Risk Score",
        "risk_low": "Low Risk",
        "risk_medium": "Medium Risk",
        "risk_high": "High Risk",
        "risk_low_summary": "No major scam keywords were found, but always stay cautious with unknown senders.",
        "risk_medium_summary": "Some warning signs were found. Do not act urgently—verify independently first.",
        "risk_high_summary": "Multiple strong scam indicators detected! Do NOT click links, share codes, or send money.",
        "highlighted_heading": "Highlighted Suspicious Phrases",
        "no_highlights": "No specific suspicious phrases matched our heuristic rules.",
        "why_heading": "Detected Fraud Indicators & Why They Matter",
        "score_calc_heading": "How This Score Was Calculated",
        "score_total_label": "Total (capped at 100)",
        "embedded_links_heading": "Links Found Inside This Message (Checked Offline)",
        "next_steps_heading": "Recommended Next Steps",
        "points_unit": "pts",
        "matched_label": "Matched",
        # URL Checker
        "url_header": "Suspicious Link Checker",
        "url_subtitle": (
            "Paste any URL to run a **safe, offline static check**. BharatShield AI **never opens, "
            "visits, or connects** to the link you submit."
        ),
        "url_samples_label": "Try a sample URL:",
        "url_input_label": "Paste the link (URL) here",
        "url_input_placeholder": "Example: http://sbi-kyc-update.xyz/verify-account",
        "url_analyze_btn": "Check Link",
        "url_empty_error": "Please enter a URL to check.",
        "url_too_long_error": "URL is too long (maximum 2,048 characters).",
        "url_invalid_error": "That does not look like a valid web URL (example: https://example.com).",
        "url_disclaimer": (
            "Preliminary check only — NOT a guarantee of safety. Even a link with a Low score can be "
            "unsafe (for example, a newly created phishing site)."
        ),
        "url_findings_heading": "Link Check Findings",
        "url_no_findings": "No obvious structural red flags were detected in this URL string.",
        "url_parsed_label": "Parsed Hostname",
        "url_scheme_label": "Protocol Scheme",
        "url_never_visited": "Safety verified: This link was NOT opened or contacted.",
        # Safety Tips
        "safety_header": "Emergency Safety Tips & Reporting (India)",
        "safety_intro": (
            "Keep these golden rules handy for yourself, parents, and friends. Real banks, police, "
            "electricity boards, and government departments will never threaten you for instant OTPs "
            "or UPI PINs."
        ),
        "helpline_title": "Report Cyber Fraud Immediately",
        "helpline_number_label": "National Cybercrime Helpline",
        "helpline_portal_label": "Official Reporting Portal",
        "helpline_note": (
            "If you lost money to a scam, call **1930** right away (the faster you report, the better "
            "the chance of freezing the fraudulent transfer) and file a complaint at "
            "https://cybercrime.gov.in/. Also contact your bank immediately to block cards or UPI."
        ),
        "golden_rules_title": "Never Share These With Anyone",
        "golden_rules": [
            ("**OTP (One-Time Password):** Not for canceling orders, KYC, refunds, or stopping electricity cuts.",),
            ("**UPI PIN / MPIN:** You ONLY enter your UPI PIN to **send** money — never to **receive** money or cashback.",),
            ("**ATM PIN, CVV & Card Expiry:** Never share these on phone calls, SMS, WhatsApp, or random links.",),
            ("**Passwords & Screen Sharing:** Never install remote apps (AnyDesk, TeamViewer, QuickSupport) for 'verification'.",),
        ],
        "common_scams_title": "Common Indian Scams to Watch Out For",
        "common_scams": [
            ("**Electricity Disconnection Threat:** Fake SMS asking you to call a personal number before power is cut tonight.",),
            ("**Fake KYC / Account Block:** Scare messages claiming your bank account or SIM will be blocked unless you open a link.",),
            ("**Digital Arrest / Courier Scam:** Calls or messages claiming a FedEx/DHL parcel has illegal items or a warrant.",),
            ("**Part-Time Task / Job Fraud:** Promises of daily income on Telegram for liking videos, followed by 'prepaid tasks'.",),
            ("**KBC / Lottery / Cashback:** Messages announcing big prizes or QR codes to 'claim' money.",),
            ("**Fake Government Subsidy:** Unofficial links promising PM-Kisan, free laptops, free recharge, or gas subsidies.",),
        ],
        "footer_note": (
            "BharatShield AI • Built for the Build for Bharat Hackathon • Educational & awareness MVP "
            "(rule-based heuristics, no paid APIs, no data stored)."
        ),
        "cat_summary_header": "Categories checked",
    },
    "hi": {
        "brand": "BharatShield AI",
        "tagline": "आपका रोज़मर्रा का डिजिटल धोखाधड़ी सुरक्षा सहायक",
        "badge_hackathon": "Build for Bharat हैकथॉन MVP",
        "badge_privacy": "कोई डेटा स्टोर नहीं • लोकल जाँच",
        "lang_label": "भाषा / Language",
        "nav_label": "टूल चुनें",
        "nav_message": "मैसेज स्कैम डिटेक्टर",
        "nav_url": "संदिग्ध लिंक चेकर",
        "nav_safety": "आपातकालीन सुरक्षा सुझाव",
        "disclaimer_short": (
            "यह केवल एक प्रारंभिक नियम-आधारित जाँच है। कोई भी टूल 100% सटीक नहीं होता — हमेशा आधिकारिक "
            "बैंक, बिजली विभाग या सरकारी वेबसाइट/ऐप से सत्यापन करें।"
        ),
        "privacy_note": (
            "गोपनीयता: आपके द्वारा पेस्ट किए गए मैसेज और लिंक केवल इसी सेशन में मेमोरी में जाँचे जाते हैं। "
            "इन्हें कहीं सेव नहीं किया जाता और किसी बाहरी AI या पेड API को नहीं भेजा जाता।"
        ),
        "methodology_title": "BharatShield AI कैसे काम करता है (पारदर्शी लॉजिक)",
        "methodology_body": (
            "यह MVP एक **पारदर्शी, नियम-आधारित (rule-based) स्कोरिंग इंजन** का उपयोग करता है — यह "
            "मशीन-लर्निंग मॉडल नहीं है। हर पकड़ी गई धोखाधड़ी श्रेणी एक तय अंक जोड़ती है (एक श्रेणी के लिए "
            "एक ही बार), और एक से अधिक मुख्य संकेत मिलने पर बोनस अंक जुड़ते हैं। स्कोर अधिकतम 100 तक "
            "सीमित है: **कम (0–24)**, **मध्यम (25–54)**, और **उच्च (55–100)**। इस MVP में किसी सटीकता "
            "प्रतिशत (accuracy %) का दावा नहीं किया गया है।"
        ),
        # Message Detector
        "msg_header": "मैसेज स्कैम डिटेक्टर",
        "msg_subtitle": (
            "सामान्य भारतीय डिजिटल धोखाधड़ी के संकेतों की जाँच के लिए नीचे SMS, WhatsApp मैसेज या ईमेल पेस्ट करें।"
        ),
        "msg_samples_label": "नमूना मैसेज आज़माएँ:",
        "msg_input_label": "संदिग्ध मैसेज यहाँ पेस्ट करें",
        "msg_input_placeholder": (
            "उदाहरण: आपका बिजली बिल अपडेट नहीं होने के कारण आज रात बिजली कनेक्शन काट दिया जाएगा। तुरंत कॉल करें..."
        ),
        "msg_analyze_btn": "मैसेज की जाँच करें",
        "msg_clear_btn": "साफ़ करें",
        "msg_empty_error": "कृपया जाँच करने से पहले कोई मैसेज पेस्ट करें।",
        "msg_too_long_error": "मैसेज बहुत लंबा है (अधिकतम 5,000 अक्षर)। कृपया इसे छोटा करें।",
        "result_heading": "जोखिम मूल्यांकन",
        "risk_label": "जोखिम स्तर",
        "score_label": "जोखिम स्कोर",
        "risk_low": "कम जोखिम (Low)",
        "risk_medium": "मध्यम जोखिम (Medium)",
        "risk_high": "उच्च जोखिम (High)",
        "risk_low_summary": "कोई बड़ा स्कैम शब्द नहीं मिला, लेकिन अनजान भेजने वालों से हमेशा सावधान रहें।",
        "risk_medium_summary": "कुछ चेतावनी संकेत मिले हैं। जल्दबाज़ी में कोई कदम न उठाएँ — पहले स्वतंत्र रूप से जाँच करें।",
        "risk_high_summary": "कई मजबूत स्कैम संकेत मिले हैं! किसी लिंक पर क्लिक न करें, कोड साझा न करें और पैसे न भेजें।",
        "highlighted_heading": "चिह्नित संदिग्ध वाक्यांश",
        "no_highlights": "हमारे नियमों के अनुसार कोई विशेष संदिग्ध वाक्यांश नहीं मिला।",
        "why_heading": "मिले धोखाधड़ी संकेत और वे क्यों खतरनाक हैं",
        "score_calc_heading": "यह स्कोर कैसे गिना गया",
        "score_total_label": "कुल स्कोर (अधिकतम 100)",
        "embedded_links_heading": "इस मैसेज में मिले लिंक (ऑफ़लाइन जाँच)",
        "next_steps_heading": "सुझाए गए अगले कदम",
        "points_unit": "अंक",
        "matched_label": "मिले शब्द",
        # URL Checker
        "url_header": "संदिग्ध लिंक चेकर",
        "url_subtitle": (
            "किसी भी लिंक की **सुरक्षित, ऑफ़लाइन जाँच** के लिए नीचे URL पेस्ट करें। BharatShield AI "
            "आपके दिए गए लिंक को **कभी नहीं खोलता या विज़िट नहीं करता**।"
        ),
        "url_samples_label": "नमूना लिंक आज़माएँ:",
        "url_input_label": "लिंक (URL) यहाँ पेस्ट करें",
        "url_input_placeholder": "उदाहरण: http://sbi-kyc-update.xyz/verify-account",
        "url_analyze_btn": "लिंक की जाँच करें",
        "url_empty_error": "कृपया जाँच के लिए एक URL दर्ज करें।",
        "url_too_long_error": "लिंक बहुत लंबा है (अधिकतम 2,048 अक्षर)।",
        "url_invalid_error": "यह एक मान्य वेब लिंक जैसा नहीं लग रहा है (उदाहरण: https://example.com)।",
        "url_disclaimer": (
            "यह केवल प्रारंभिक जाँच है — सुरक्षा की गारंटी नहीं। कम स्कोर वाला लिंक भी असुरक्षित हो सकता है।"
        ),
        "url_findings_heading": "लिंक जाँच के निष्कर्ष",
        "url_no_findings": "इस URL में कोई स्पष्ट बनावटी चेतावनी संकेत नहीं मिला।",
        "url_parsed_label": "डोमेन (Hostname)",
        "url_scheme_label": "प्रोटोकॉल",
        "url_never_visited": "सुरक्षा पुष्टि: यह लिंक खोला या विज़िट नहीं किया गया है।",
        # Safety Tips
        "safety_header": "आपातकालीन सुरक्षा सुझाव और रिपोर्टिंग (भारत)",
        "safety_intro": (
            "इन सुनहरे नियमों को खुद, अपने परिवार और दोस्तों के लिए याद रखें। असली बैंक, पुलिस, बिजली बोर्ड "
            "या सरकारी विभाग कभी भी तुरंत OTP या UPI PIN नहीं माँगते।"
        ),
        "helpline_title": "साइबर धोखाधड़ी की तुरंत रिपोर्ट करें",
        "helpline_number_label": "राष्ट्रीय साइबर क्राइम हेल्पलाइन",
        "helpline_portal_label": "आधिकारिक रिपोर्टिंग पोर्टल",
        "helpline_note": (
            "अगर आपके साथ पैसों की ठगी हो गई है, तो तुरंत **1930** पर कॉल करें (जितनी जल्दी रिपोर्ट करेंगे, "
            "पैसे फ़्रीज़ होने की संभावना उतनी अधिक होती है) और https://cybercrime.gov.in/ पर शिकायत दर्ज करें। "
            "साथ ही तुरंत अपने बैंक से संपर्क कर कार्ड या UPI ब्लॉक करवाएँ।"
        ),
        "golden_rules_title": "ये चीज़ें कभी किसी को न बताएँ",
        "golden_rules": [
            ("**OTP (वन-टाइम पासवर्ड):** ऑर्डर कैंसिल, KYC, रिफंड या बिजली कटौती रोकने के लिए कभी OTP न दें।",),
            ("**UPI PIN / MPIN:** UPI PIN केवल पैसे **भेजने** के लिए डाला जाता है — पैसे या कैशबैक **पाने** के लिए कभी नहीं।",),
            ("**ATM PIN, CVV और कार्ड जानकारी:** कॉल, SMS, WhatsApp या किसी लिंक पर इन्हें कभी साझा न करें।",),
            ("**पासवर्ड और स्क्रीन शेयरिंग:** 'वेरिफिकेशन' के लिए AnyDesk या TeamViewer जैसे ऐप कभी इंस्टॉल न करें।",),
        ],
        "common_scams_title": "भारत में होने वाले आम स्कैम से सावधान रहें",
        "common_scams": [
            ("**बिजली कटने की धमकी:** आज रात बिजली कटने का डर दिखाकर निजी नंबर पर कॉल करने के लिए कहना।",),
            ("**फर्जी KYC / खाता बंद:** लिंक न खोलने पर बैंक खाता या सिम बंद होने की चेतावनी देना।",),
            ("**डिजिटल अरेस्ट / कूरियर स्कैम:** पार्सल में अवैध सामान होने या वारंट का डर दिखाकर पैसे माँगना।",),
            ("**पार्ट-टाइम टास्क / जॉब फ्रॉड:** Telegram पर वीडियो लाइक करके रोज़ाना कमाई का लालच और प्रीपेड टास्क।",),
            ("**KBC / लॉटरी / कैशबैक:** बड़ा इनाम जीतने या QR कोड से पैसे 'क्लेम' करने के मैसेज।",),
            ("**फर्जी सरकारी सब्सिडी:** PM-Kisan, मुफ़्त लैपटॉप, रिचार्ज या गैस सब्सिडी के अनधिकृत लिंक।",),
        ],
        "footer_note": (
            "BharatShield AI • Build for Bharat हैकथॉन के लिए निर्मित • जागरूकता MVP "
            "(नियम-आधारित जाँच, कोई पेड API नहीं, कोई डेटा सेव नहीं)।"
        ),
        "cat_summary_header": "जाँची गई श्रेणियाँ",
    },
}

# Category names and plain-language explanations
CATEGORY_INFO: Dict[str, Dict[str, Dict[str, str]]] = {
    "otp_request": {
        "en": {
            "label": "OTP / Verification Code Request",
            "why": "Scammers ask for your OTP to log into your account, steal money, or complete unauthorized payments. No legitimate service needs you to share an OTP.",
        },
        "hi": {
            "label": "OTP / सत्यापन कोड की माँग",
            "why": "ठग आपका OTP लेकर आपके खाते में लॉगिन करते हैं या पैसे निकाल लेते हैं। कोई भी असली संस्था OTP नहीं माँगती।",
        },
    },
    "upi_pin_request": {
        "en": {
            "label": "UPI PIN / Card Credentials / QR Scam",
            "why": "Your UPI PIN, ATM PIN, or CVV is ONLY used to authorize money leaving your account — never to receive refunds, cashback, or prizes.",
        },
        "hi": {
            "label": "UPI PIN / कार्ड जानकारी / QR स्कैम",
            "why": "UPI PIN या CVV केवल पैसे **भेजने** के लिए होता है — पैसे या रिफंड **पाने** के लिए कभी नहीं।",
        },
    },
    "urgent_payment": {
        "en": {
            "label": "Urgent Payment / Fee Demand",
            "why": "Fraudsters demand upfront 'processing fees', 'refundable deposits', 'fines', or immediate transfers before you have time to verify.",
        },
        "hi": {
            "label": "तुरंत भुगतान / फीस की माँग",
            "why": "ठग सोचने-समझने का मौका दिए बिना 'प्रोसेसिंग फीस', 'डिपॉजिट' या जुर्माने के नाम पर पैसे माँगते हैं।",
        },
    },
    "fake_kyc": {
        "en": {
            "label": "Fake KYC / PAN / Aadhaar Warning",
            "why": "Scammers send fake KYC update alerts to steal personal documents, banking details, or install malicious apps via phishing links.",
        },
        "hi": {
            "label": "फर्जी KYC / PAN / Aadhaar चेतावनी",
            "why": "फर्जी KYC मैसेज के ज़रिए ठग आपकी निजी जानकारी, बैंक डिटेल या फोन का कंट्रोल चुराने की कोशिश करते हैं।",
        },
    },
    "account_suspension": {
        "en": {
            "label": "Account / SIM Suspension Threat",
            "why": "Threats that your bank account, UPI, card, or SIM will be blocked are designed to create panic so you act without checking.",
        },
        "hi": {
            "label": "खाता / सिम बंद होने की धमकी",
            "why": "बैंक खाता, UPI या सिम बंद होने का डर दिखाकर ठग आपको घबराहट में गलत कदम उठाने पर मजबूर करते हैं।",
        },
    },
    "suspicious_reward": {
        "en": {
            "label": "Suspicious Reward / Lottery / Cashback",
            "why": "Unexpected prize, lottery, KBC, or cashback messages are classic lures to collect fees or trick you into scanning a payment QR code.",
        },
        "hi": {
            "label": "संदिग्ध इनाम / लॉटरी / कैशबैक",
            "why": "अचानक इनाम, लॉटरी या KBC जीतने के मैसेज अक्सर फीस ठगने या QR कोड से पैसे कटवाने के लिए होते हैं।",
        },
    },
    "job_offer": {
        "en": {
            "label": "Too-Good-To-Be-True Job / Task Offer",
            "why": "High daily pay for simple 'like & subscribe' or Telegram tasks is a widespread prepaid-task fraud pattern in India.",
        },
        "hi": {
            "label": "संदिग्ध जॉब / घर बैठे कमाई का ऑफ़र",
            "why": "आसान ऑनलाइन टास्क या Telegram से रोज़ाना भारी कमाई का वादा भारत में आम प्रीपेड-टास्क फ्रॉड है।",
        },
    },
    "courier_scam": {
        "en": {
            "label": "Courier / Parcel / Digital Arrest Scam",
            "why": "Fraudsters claim a parcel is stuck at customs or contains illegal items to scare victims into paying money or joining fake video 'interrogations'.",
        },
        "hi": {
            "label": "कूरियर / पार्सल / डिजिटल अरेस्ट स्कैम",
            "why": "ठग पार्सल में अवैध सामान या कस्टम ड्यूटी का डर दिखाकर पैसे ऐंठते हैं या फर्जी 'डिजिटल अरेस्ट' करते हैं।",
        },
    },
    "electricity_disconnection": {
        "en": {
            "label": "Electricity Disconnection Threat",
            "why": "Electricity boards do not ask you to call a random personal mobile number or install APKs to stop same-night power cuts.",
        },
        "hi": {
            "label": "बिजली कनेक्शन काटने की धमकी",
            "why": "बिजली विभाग कभी भी रातों-रात बिजली काटने की धमकी देकर निजी नंबर पर कॉल करने या ऐप डाउनलोड करने को नहीं कहता।",
        },
    },
    "govt_subsidy": {
        "en": {
            "label": "Government Subsidy / Free Scheme Lure",
            "why": "Scammers misuse names of popular schemes (PM-Kisan, subsidies, free laptops/recharge) to push fake links that steal data or money.",
        },
        "hi": {
            "label": "सरकारी सब्सिडी / मुफ़्त योजना का लालच",
            "why": "ठग लोकप्रिय सरकारी योजनाओं के नाम पर फर्जी लिंक भेजकर निजी डेटा और पैसे चुराते हैं।",
        },
    },
    "urgency_pressure": {
        "en": {
            "label": "Urgency / Pressure Tactics",
            "why": "Artificial deadlines like 'within 2 hours', 'tonight', or 'final warning' stop you from pausing and checking with family or official sources.",
        },
        "hi": {
            "label": "जल्दबाज़ी / दबाव बनाने की रणनीति",
            "why": "'आज रात', 'अंतिम चेतावनी' या 'तुरंत' जैसे शब्द आपको सोचने और जाँच करने से रोकने के लिए होते हैं।",
        },
    },
    "embedded_link": {
        "en": {
            "label": "Embedded Link in Message",
            "why": "Scam messages often push you to tap an external link that mimics an official website or downloads a harmful APK file.",
        },
        "hi": {
            "label": "मैसेज में संदिग्ध लिंक मौजूद",
            "why": "धोखाधड़ी वाले मैसेज में अक्सर नकली वेबसाइट या खतरनाक ऐप (APK) डाउनलोड कराने वाला लिंक होता है।",
        },
    },
    "suspicious_phone": {
        "en": {
            "label": "Personal Mobile Number With Official Claim",
            "why": "Government offices, banks, and utility companies do not resolve account or billing issues through personal 10-digit mobile numbers.",
        },
        "hi": {
            "label": "आधिकारिक दावे के साथ निजी मोबाइल नंबर",
            "why": "बैंक, सरकारी विभाग और बिजली कंपनियाँ निजी 10-अंकीय मोबाइल नंबर से ऐसी समस्याएँ हल नहीं करतीं।",
        },
    },
    "multi_signal_bonus": {
        "en": {
            "label": "Multiple Fraud Tactics Combined",
            "why": "Real-world scams typically mix several pressure tactics (for example, fake KYC + suspension threat + link), which raises overall risk.",
        },
        "hi": {
            "label": "एक से अधिक धोखाधड़ी संकेतों का मेल",
            "why": "असली स्कैम अक्सर कई चालें एक साथ मिलाते हैं (जैसे फर्जी KYC + खाता बंद होने की धमकी + लिंक), जिससे जोखिम बढ़ता है।",
        },
    },
}

# URL finding descriptions
URL_FINDING_INFO: Dict[str, Dict[str, str]] = {
    "dangerous_scheme": {
        "en": "Uses a dangerous URI scheme (such as `javascript:` or `data:`) that can run unwanted actions.",
        "hi": "खतरनाक स्कीम (जैसे `javascript:` या `data:`) का उपयोग करता है जो असुरक्षित हो सकती है।",
    },
    "unusual_scheme": {
        "en": "Uses an unusual non-web protocol scheme instead of standard `https://`.",
        "hi": "सामान्य `https://` के बजाय असामान्य प्रोटोकॉल का उपयोग करता है।",
    },
    "control_or_space": {
        "en": "Contains unexpected spaces or hidden control characters.",
        "hi": "लिंक में असामान्य खाली स्थान या छिपे हुए अक्षर हैं।",
    },
    "insecure_http": {
        "en": "Uses insecure `http://` instead of encrypted `https://`. Avoid entering sensitive data here.",
        "hi": "असुरक्षित `http://` का उपयोग करता है (`https://` नहीं)। यहाँ निजी जानकारी न डालें।",
    },
    "missing_scheme": {
        "en": "No `https://` prefix was supplied; the protocol could not be confirmed from the text alone.",
        "hi": "लिंक में `https://` नहीं लिखा है; केवल टेक्स्ट से प्रोटोकॉल की पुष्टि नहीं हो सकी।",
    },
    "at_symbol_trick": {
        "en": "Contains an `@` symbol in the domain section — a known trick that hides the real destination website.",
        "hi": "डोमेन हिस्से में `@` चिह्न है — यह असली वेबसाइट को छिपाने की जानी-मानी चाल है।",
    },
    "ip_address": {
        "en": "Points directly to a numeric IP address instead of a recognizable domain name.",
        "hi": "सामान्य वेबसाइट नाम के बजाय सीधे IP नंबर का उपयोग कर रहा है।",
    },
    "homoglyph_punycode": {
        "en": "Contains punycode (`xn--`) or non-ASCII characters that may imitate a trusted brand's spelling.",
        "hi": "इसमें punycode (`xn--`) या गैर-ASCII अक्षर हैं जो असली वेबसाइट जैसा दिखने की नकल कर सकते हैं।",
    },
    "url_shortener": {
        "en": "Uses a URL shortener that hides the true destination website. Never trust shortened links in unsolicited messages.",
        "hi": "यह छोटा (shortened) लिंक है जो असली वेबसाइट को छिपाता है। अनजान मैसेज में ऐसे लिंक पर भरोसा न करें।",
    },
    "suspicious_tld": {
        "en": "Uses a top-level domain (TLD) that is frequently abused in phishing campaigns.",
        "hi": "इस डोमेन का एक्सटेंशन (TLD) फ़िशिंग स्कैम में अक्सर दुरुपयोग किया जाता है।",
    },
    "brand_impersonation": {
        "en": "Mentions a known bank, payment, courier, or government name on a domain that does NOT match its known official domain.",
        "hi": "इसमें किसी प्रसिद्ध बैंक, पेमेंट, कूरियर या सरकारी नाम का ज़िक्र है, लेकिन डोमेन उसके आधिकारिक डोमेन से मेल नहीं खाता।",
    },
    "deceptive_domain_words": {
        "en": "Contains action/lure words (like kyc, verify, update, reward, subsidy) directly inside the domain name.",
        "hi": "डोमेन नाम में सीधे लुभावने या दबाव वाले शब्द (जैसे kyc, verify, update, reward, subsidy) शामिल हैं।",
    },
    "many_hyphens": {
        "en": "Uses many hyphens (`-`) in the domain name, which is common in lookalike scam domains.",
        "hi": "डोमेन नाम में बहुत अधिक हाइफ़न (`-`) हैं, जो नकली वेबसाइटों में आम है।",
    },
    "many_subdomains": {
        "en": "Has unusually many subdomain levels, which can hide the real root domain at the end.",
        "hi": "इसमें कई सब-डोमेन स्तर हैं, जिनसे असली डोमेन नाम छिप सकता है।",
    },
    "invalid_port": {
        "en": "Contains a malformed port number in the URL.",
        "hi": "लिंक में अमान्य पोर्ट नंबर है।",
    },
    "unusual_port": {
        "en": "Uses a non-standard port number instead of normal web ports (80/443).",
        "hi": "सामान्य वेब पोर्ट (80/443) के बजाय असामान्य पोर्ट नंबर का उपयोग करता है।",
    },
    "unusual_chars": {
        "en": "Contains non-ASCII characters or heavy URL encoding (`%xx`) that can disguise the real path.",
        "hi": "इसमें गैर-ASCII अक्षर या बहुत अधिक एन्कोडिंग (`%xx`) है जो असली पता छिपा सकती है।",
    },
    "suspicious_extension": {
        "en": "Appears to point directly to an app/executable or archive download (e.g., `.apk`, `.exe`, `.zip`). Never install APKs from messages.",
        "hi": "यह सीधे किसी ऐप/फ़ाइल डाउनलोड (जैसे `.apk`, `.exe`, `.zip`) की ओर इशारा करता है। मैसेज से APK कभी इंस्टॉल न करें।",
    },
    "very_long_url": {
        "en": "The URL is unusually long (over 100 characters), which can make the real domain harder to read on mobile screens.",
        "hi": "यह URL असामान्य रूप से लंबा है (100+ अक्षर), जिससे मोबाइल पर असली डोमेन पढ़ना कठिन हो जाता है।",
    },
    "official_gov_tld_note": {
        "en": "Note: Uses an Indian `.gov.in` / `.nic.in` domain suffix. Still double-check exact spelling manually before entering any personal data.",
        "hi": "नोट: यह `.gov.in` / `.nic.in` डोमेन है। फिर भी कोई जानकारी देने से पहले स्पेलिंग ध्यान से जांच लें।",
    },
    # Used in score breakdown mapping
    "url_control_or_space": {"en": "Control/space characters", "hi": "असामान्य स्थान/अक्षर"},
    "url_dangerous_scheme": {"en": "Dangerous URI scheme", "hi": "खतरनाक स्कीम"},
    "url_unusual_scheme": {"en": "Unusual protocol scheme", "hi": "असामान्य प्रोटोकॉल"},
    "url_insecure_http": {"en": "Insecure HTTP protocol", "hi": "असुरक्षित HTTP"},
    "url_missing_scheme": {"en": "Missing https:// prefix", "hi": "https:// अनुपस्थित"},
    "url_at_symbol_trick": {"en": "'@' redirect trick in domain", "hi": "डोमेन में '@' चाल"},
    "url_ip_address": {"en": "Direct IP address used", "hi": "सीधा IP पता"},
    "url_homoglyph_punycode": {"en": "Punycode / non-ASCII domain", "hi": "Punycode / नकली अक्षर"},
    "url_shortener": {"en": "URL shortener hides target", "hi": "शॉर्ट लिंक सेवा"},
    "url_suspicious_tld": {"en": "Frequently abused domain TLD", "hi": "संदिग्ध डोमेन TLD"},
    "url_brand_impersonation": {"en": "Possible brand impersonation", "hi": "ब्रांड की नकल का संकेत"},
    "url_deceptive_domain_words": {"en": "Deceptive keywords in domain", "hi": "डोमेन में संदिग्ध शब्द"},
    "url_many_hyphens": {"en": "Excessive hyphens in domain", "hi": "अधिक हाइफ़न"},
    "url_many_subdomains": {"en": "Many nested subdomains", "hi": "कई सब-डोमेन"},
    "url_invalid_port": {"en": "Invalid port number", "hi": "अमान्य पोर्ट"},
    "url_unusual_port": {"en": "Unusual port number", "hi": "असामान्य पोर्ट"},
    "url_unusual_chars": {"en": "Unusual / encoded characters", "hi": "असामान्य / एन्कोडेड अक्षर"},
    "url_suspicious_extension": {"en": "Risky download extension", "hi": "जोखिम भरा फ़ाइल लिंक"},
    "url_very_long_url": {"en": "Very long URL", "hi": "बहुत लंबा URL"},
}


def get_next_steps(categories: List[str], risk_level: str, lang: str = "en") -> List[str]:
    """Generate practical, simple-language next steps based on detected signals."""
    steps: List[str] = []
    cats = set(categories)

    if lang == "hi":
        if risk_level == "Low":
            steps.append("असली दिखने वाले मैसेज की भी पुष्टि आधिकारिक ऐप या वेबसाइट पर जाकर करें।")
            steps.append("कभी भी अनजान लिंक पर तुरंत क्लिक न करें और न ही OTP/UPI PIN साझा करें।")
            return steps

        steps.append("इस मैसेज का जवाब न दें, दिए गए लिंक पर क्लिक न करें और किसी को पैसे न भेजें।")
        if "otp_request" in cats or "upi_pin_request" in cats:
            steps.append("याद रखें: OTP या UPI PIN किसी से साझा न करें — पैसे पाने के लिए PIN की ज़रूरत नहीं होती।")
        if "electricity_disconnection" in cats:
            steps.append("अपने असली बिजली बोर्ड ऐप/वेबसाइट पर बिल की स्थिति स्वयं जाँचें; निजी नंबर पर कॉल न करें।")
        if "fake_kyc" in cats or "account_suspension" in cats:
            steps.append("बैंक खाते या KYC की जानकारी के लिए सीधे बैंक शाखा या आधिकारिक बैंक ऐप से संपर्क करें।")
        if "courier_scam" in cats:
            steps.append("पार्सल की जाँच केवल कूरियर कंपनी की आधिकारिक वेबसाइट पर ट्रैकिंग नंबर से करें। असली पुलिस 'डिजिटल अरेस्ट' नहीं करती।")
        if "job_offer" in cats:
            steps.append("ऐसी किसी भी नौकरी या टास्क से दूर रहें जिसमें पहले पैसे जमा करने (prepaid task) को कहा जाए।")
        if "govt_subsidy" in cats:
            steps.append("सरकारी योजनाओं की जानकारी केवल `.gov.in` वाली आधिकारिक वेबसाइट पर ही जाँचें।")
        if "suspicious_reward" in cats:
            steps.append("इनाम, लॉटरी या कैशबैक लेने के लिए कोई फीस न दें और कोई QR कोड स्कैन न करें।")
        steps.append("भेजने वाले का नंबर ब्लॉक करें और अगर ठगी हो गई है तो तुरंत **1930** पर कॉल करें या https://cybercrime.gov.in/ पर रिपोर्ट करें।")
        return steps

    # English
    if risk_level == "Low":
        steps.append("Even when risk looks low, verify unexpected requests through official apps or websites.")
        steps.append("Never share OTPs, UPI PINs, or passwords with anyone who contacts you unexpectedly.")
        return steps

    steps.append("Do not reply, do not tap any links or phone numbers inside the message, and do not send money.")
    if "otp_request" in cats or "upi_pin_request" in cats:
        steps.append("Never share an OTP, CVV, or UPI PIN. Remember: a UPI PIN is only needed to SEND money, never to RECEIVE money.")
    if "electricity_disconnection" in cats:
        steps.append("Check your bill status directly inside your official electricity provider app or website — never call a personal mobile number from an SMS.")
    if "fake_kyc" in cats or "account_suspension" in cats:
        steps.append("Contact your bank using the number on the back of your debit card or inside your official bank app.")
    if "courier_scam" in cats:
        steps.append("Track parcels only on the courier's official website. Law enforcement never conducts 'digital arrest' or demands transfers over video calls.")
    if "job_offer" in cats:
        steps.append("Walk away from any job or Telegram task that asks for upfront deposits, 'prepaid tasks', or security fees.")
    if "govt_subsidy" in cats:
        steps.append("Check government schemes only on official `.gov.in` portals — not forwarded WhatsApp messages.")
    if "suspicious_reward" in cats:
        steps.append("Legitimate prizes and cashback never ask you to pay a fee or scan a QR code to claim.")
    steps.append("Block and report the sender. If you shared credentials or lost money, call **1930** immediately and report at https://cybercrime.gov.in/.")
    return steps


SAMPLE_MESSAGES: Dict[str, List[Dict[str, str]]] = {
    "en": [
        {
            "label": "Electricity Cutoff",
            "text": (
                "Dear consumer, your electricity supply will be disconnected tonight at 9:30 PM "
                "because your previous month bill was not updated. Immediately contact electricity "
                "officer at 9876543210 or pay now at http://bijli-bill-update.xyz/pay"
            ),
        },
        {
            "label": "Fake Bank KYC",
            "text": (
                "URGENT: Your SBI bank account will be blocked within 24 hours because your KYC "
                "and PAN update is pending. Verify immediately at https://sbi-kyc-update.top/login "
                "and share the 6 digit OTP to avoid suspension."
            ),
        },
        {
            "label": "Part-Time Job Task",
            "text": (
                "Congratulations! Work from home part time job opportunity. Earn Rs 3000 per day by "
                "simple like and subscribe Telegram task. Small refundable processing fee required "
                "to unlock daily payout!"
            ),
        },
        {
            "label": "Courier / Customs",
            "text": (
                "FedEx alert: Your parcel is held at customs with illegal items. Pay customs duty "
                "immediately to avoid arrest warrant and digital arrest. Contact support officer "
                "at +91 9123456789."
            ),
        },
        {
            "label": "Safe Everyday SMS",
            "text": (
                "Hi, we are meeting at 6 PM today near the metro station. Please bring the project "
                "slides on your laptop. See you soon!"
            ),
        },
    ],
    "hi": [
        {
            "label": "बिजली कटौती स्कैम",
            "text": (
                "प्रिय ग्राहक, आपका बिजली बिल अपडेट नहीं हुआ है इसलिए आज रात बिजली कनेक्शन काट दिया जाएगा। "
                "तुरंत अधिकारी को 9876543210 पर कॉल करें या http://bijli-bill-update.xyz/pay पर तुरंत भुगतान करें।"
            ),
        },
        {
            "label": "फर्जी KYC मैसेज",
            "text": (
                "अंतिम चेतावनी: केवाईसी पूरा न होने के कारण आपका खाता बंद हो जाएगा। तुरंत "
                "https://sbi-kyc-update.top/login खोलें और अपना ओटीपी और यूपीआई पिन दर्ज करें।"
            ),
        },
        {
            "label": "सामान्य संदेश",
            "text": "नमस्ते, आज शाम 6 बजे मेट्रो स्टेशन पर मिलते हैं। कृपया प्रोजेक्ट की स्लाइड्स साथ लाना।",
        },
    ],
}

SAMPLE_URLS: Dict[str, List[Dict[str, str]]] = {
    "en": [
        {"label": "Fake SBI KYC URL", "url": "http://sbi-kyc-update.xyz/verify-account"},
        {"label": "Shortened Link", "url": "https://bit.ly/3xClaimNow"},
        {"label": "APK Download", "url": "http://198.51.100.12/bill-update.apk"},
        {"label": "Official Portal", "url": "https://cybercrime.gov.in/"},
    ],
    "hi": [
        {"label": "नकली SBI लिंक", "url": "http://sbi-kyc-update.xyz/verify-account"},
        {"label": "छोटा लिंक (Shortener)", "url": "https://bit.ly/3xClaimNow"},
        {"label": "APK डाउनलोड लिंक", "url": "http://198.51.100.12/bill-update.apk"},
        {"label": "आधिकारिक पोर्टल", "url": "https://cybercrime.gov.in/"},
    ],
}
