import email.utils
import ipaddress
import re
from typing import Dict, Any, List, Tuple, Optional
from urllib.parse import urlsplit
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB

# Top targeted brand domains for lookalike/typosquatting detection
TARGETED_BRANDS = [
    "paypal", "microsoft", "google", "apple", "amazon", "netflix", 
    "chase", "bankofamerica", "wellsfargo", "dhl", "fedex", "dropbox", 
    "office365", "outlook", "facebook", "instagram", "sbi"
]

BRAND_EMAIL_DOMAINS = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "office.com"),
    "google": ("google.com", "gmail.com"),
    "apple": ("apple.com",),
    "amazon": ("amazon.com",),
    "netflix": ("netflix.com",),
    "chase": ("chase.com",),
    "bankofamerica": ("bankofamerica.com",),
    "wellsfargo": ("wellsfargo.com",),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "dropbox": ("dropbox.com",),
    "office365": ("microsoft.com", "office.com"),
    "outlook": ("microsoft.com", "outlook.com", "office.com"),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "sbi": ("sbi.co.in", "onlinesbi.sbi")
}

BRAND_NAME_ALIASES = {
    "statebankofindia": "sbi",
    "bankofamerica": "bankofamerica",
    "wellsfargo": "wellsfargo",
    "office365": "office365"
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly", "adf.ly", "tiny.cc"
}

DANGEROUS_EXTENSIONS = {
    "exe", "scr", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", 
    "wsh", "hta", "cpl", "iso", "img", "vhd", "dll", "msi"
}

MACRO_EXTENSIONS = {
    "docm", "xlsm", "pptm", "dotm", "xltm"
}

# Training corpus for lightweight in-memory ML model
TRAIN_CORPUS = [
    # Phishing / BEC / Malicious Attack Samples
    ("urgent account suspension verify your credentials immediately within 24 hours or account will be terminated", 1),
    ("your paypal account has been locked click here to update your billing information and verify identity", 1),
    ("unauthorized transaction of 850 detected login now to dispute charges and secure account immediately", 1),
    ("action required update password immediately security violation detected sign in here to restore", 1),
    ("wire transfer invoice payment details attached please process urgently to vendor account as discussed", 1),
    ("payroll direct deposit information update required click link to sign in and confirm bank routing details", 1),
    ("it helpdesk notice your email quota exceeded re-authenticate to prevent mailbox deletion", 1),
    ("dhl package delivery failed tracking label attached download and open document to reschedule", 1),
    ("ceo wire request confidential transaction initiate bank transfer immediately to external account", 1),
    ("crypto bitcoin payment received confirm wallet transfer or cancel transaction within 1 hour", 1),
    ("office 365 password expiring today click to keep your current password and avoid disruption", 1),
    ("irs tax refund notice claim your payment now by submitting identity details and ssn", 1),
    ("invoice 9482 overdue please open attached macro file to view wire instructions and account details", 1),
    ("urgent request are you at your desk need you to purchase apple gift cards immediately for client", 1),
    ("executive shared confidential document click here to login to secure portal to view document", 1),
    ("account deletion warning verify your login credentials now or service will be discontinued", 1),
    ("security alert unauthorized login from unknown device click link to verify your password immediately", 1),
    ("bank notice unusual wire withdrawal detected click to freeze account and authenticate identity", 1),
    ("urgent payment remittance slip attached please remit balance to new account details", 1),
    ("critical update mandatory authentication token upgrade login to keep account active", 1),
    ("federal tax payment failed submit personal identification and bank routing to avoid penalty", 1),
    ("suspicious activity detected in your crypto wallet transfer funds to safe wallet immediately", 1),
    ("your order confirmation invoice 3920 attached please enable macros to decrypt document", 1),
    ("dear employee your hr benefits portal has migrated please re-enter social security and password", 1),
    ("server storage capacity 99 percent full click here to authenticate and purge messages", 1),

    # Benign / Legitimate Notifications / Operational Communications
    ("Security alert for user. A new sign-in on Windows device was detected. If this was you no action is needed. Check activity in your Google Account notifications.", 0),
    ("Your Google verification code is 849201. Use this code to complete sign in.", 0),
    ("Microsoft account password reset confirmation. Your password was successfully updated.", 0),
    ("GitHub: New sign-in from Chrome on Windows detected for your account repository access.", 0),
    ("Room Service confirmation: Your dinner order has been received and will be delivered to room 402. Enjoy your stay.", 0),
    ("Hotel reservation confirmed for 2 nights check-in friday at 3pm with king room.", 0),
    ("Your Amazon order has shipped and will arrive tomorrow via courier tracking.", 0),
    ("Your Uber ride receipt for your trip downtown with driver rating and fare breakdown.", 0),
    ("Order confirmed: Your food delivery is being prepared and is on the way to your address.", 0),
    ("Monthly subscription receipt for your cloud storage plan has been processed successfully.", 0),
    ("weekly engineering standup notes and sprint review agenda attached for discussion", 0),
    ("invitation to quarterly team lunch on friday please rsvp by tomorrow afternoon", 0),
    ("git commit pull request approved and merged to main production branch", 0),
    ("project documentation update and architectural diagrams reviewed with team members", 0),
    ("reminder open enrollment for company health insurance ends this month", 0),
    ("release notes for version 2.4.0 with bug fixes and performance improvements", 0),
    ("thanks for submitting your report we will review it and get back to you soon", 0),
    ("flight confirmation and boarding pass for your upcoming trip to chicago", 0),
    ("meeting minutes from today product design sync with customer feedback notes", 0),
    ("automated cloud backup completed successfully with zero error logs", 0),
    ("Hey are we still meeting for lunch or coffee tomorrow afternoon?", 0),
    ("Great catching up yesterday let us schedule dinner sometime next week.", 0),
    ("Photos from the family weekend trip attached, let me know what you think!", 0),
    ("Cloud Security Weekly digest: latest research on distributed systems and zero trust architecture", 0),
    ("Thank you for contacting customer support. Your ticket has been resolved.", 0),
    ("Here is the contract draft for review, please let me know your feedback.", 0),
    ("Happy birthday to our teammate, wishing you a great day ahead!", 0),
    ("Daily weather forecast and commute traffic update for your metropolitan area", 0),
    ("Your appointment with Dr Smith is scheduled for Monday at 10:30 AM", 0),
    ("Library reminder: The books you checked out are due for renewal in 3 days", 0)
]

class MLThreatClassifier:
    def __init__(self):
        self.vectorizer = TfidfVectorizer(
            ngram_range=(1, 2), 
            stop_words='english',
            sublinear_tf=True
        )
        texts = [x[0] for x in TRAIN_CORPUS]
        labels = [x[1] for x in TRAIN_CORPUS]
        X = self.vectorizer.fit_transform(texts)
        self.model = MultinomialNB(alpha=0.3)
        self.model.fit(X, labels)

    def predict(self, text: str) -> Dict[str, Any]:
        if not text or len(text.strip()) < 10:
            return {
                "predicted_label": "INSUFFICIENT_TEXT",
                "phishing_probability": 0.05,
                "confidence": 0.50,
                "model_type": "TF-IDF + Multinomial Naive Bayes (small in-memory corpus)",
                "top_features": [],
                "top_phishing_signals": [],
                "top_benign_signals": [],
                "explainable_reasoning": "Insufficient message body text (< 10 characters) for reliable NLP token analysis.",
                "limitation_disclaimer": "This small demonstration model is not calibrated and is advisory only. It does not affect the deterministic risk score."
            }

        vec = self.vectorizer.transform([text.lower()])
        prob = float(self.model.predict_proba(vec)[0][1])
        predicted_label = "PHISHING_CORRELATED" if prob >= 0.5 else "BENIGN_CORRELATED"

        # Extract active feature contributions using log-likelihood ratio between phishing (1) and benign (0)
        feature_names = self.vectorizer.get_feature_names_out()
        non_zero = vec.nonzero()[1]
        log_odds = self.model.feature_log_prob_[1] - self.model.feature_log_prob_[0]
        weighted_terms = []
        for idx in non_zero:
            tfidf_val = float(vec[0, idx])
            contribution = float(tfidf_val * log_odds[idx])
            weighted_terms.append((feature_names[idx], contribution))

        phishing_signals = [
            term for term, contrib in sorted(weighted_terms, key=lambda item: item[1], reverse=True)
            if contrib > 0
        ][:6]
        benign_signals = [
            term for term, contrib in sorted(weighted_terms, key=lambda item: item[1])
            if contrib < 0
        ][:6]
        active_terms = [
            term for term, _ in sorted(weighted_terms, key=lambda item: abs(item[1]), reverse=True)
        ]

        if prob >= 0.70:
            reasoning = (
                f"Advisory NLP model leans toward phishing ({round(prob * 100, 1)}% probability) driven by tokens: "
                f"{', '.join(phishing_signals[:5]) or 'overall token distribution'}."
            )
        elif prob <= 0.30:
            reasoning = (
                f"Advisory NLP model leans toward benign ({round((1 - prob) * 100, 1)}% benign confidence) driven by tokens: "
                f"{', '.join(benign_signals[:5]) or 'overall token distribution'}."
            )
        else:
            reasoning = (
                f"Advisory NLP model is borderline ({round(prob * 100, 1)}% phishing probability) with mixed phishing "
                f"({', '.join(phishing_signals[:3]) or 'none'}) and benign ({', '.join(benign_signals[:3]) or 'none'}) terms."
            )

        return {
            "predicted_label": predicted_label,
            "phishing_probability": round(prob, 4),
            "confidence": round(max(prob, 1 - prob), 4),
            "model_type": "TF-IDF + Multinomial Naive Bayes (small in-memory corpus)",
            "top_features": active_terms[:8],
            "top_phishing_signals": phishing_signals,
            "top_benign_signals": benign_signals,
            "explainable_reasoning": reasoning,
            "limitation_disclaimer": "This small demonstration model is not calibrated and is advisory only. It does not affect the deterministic risk score."
        }

ml_classifier = MLThreatClassifier()

def extract_domain(email_or_url: str) -> str:
    address = email.utils.parseaddr(email_or_url)[1]
    if "@" in address:
        return address.rsplit("@", 1)[-1].strip().strip("<>()[]\".").lower()
    try:
        parsed = urlsplit(email_or_url)
    except ValueError:
        return ""
    return (parsed.hostname or "").rstrip(".").lower()

def _edit_distance_at_most_one(left: str, right: str) -> bool:
    if left == right or abs(len(left) - len(right)) > 1:
        return False

    left_index = 0
    right_index = 0
    differences = 0
    while left_index < len(left) and right_index < len(right):
        if left[left_index] == right[right_index]:
            left_index += 1
            right_index += 1
            continue
        differences += 1
        if differences > 1:
            return False
        if len(left) >= len(right):
            left_index += 1
        if len(right) >= len(left):
            right_index += 1
    if left_index < len(left) or right_index < len(right):
        differences += 1
    return differences == 1

MULTI_PART_PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "co.in", "net.in", "org.in", "ac.in", "gov.in",
    "com.au", "net.au", "org.au", "co.za", "com.br"
}

HOMOGLYPH_TRANSLATION = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "α": "a", "ε": "e", "ι": "i", "ο": "o", "ρ": "p", "τ": "t", "υ": "y", "χ": "x",
    "０": "0", "１": "1"
})


def _registrable_label(host: str) -> str:
    labels = [part for part in host.lower().rstrip(".").split(".") if part]
    if not labels:
        return ""
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_PUBLIC_SUFFIXES:
        return labels[-3]
    return labels[-2] if len(labels) > 1 else labels[0]


def _normalize_lookalike_text(value: str) -> str:
    decoded = value
    if "xn--" in decoded:
        try:
            decoded = decoded.encode("ascii").decode("idna")
        except UnicodeError:
            decoded = value
    decoded = decoded.lower().translate(HOMOGLYPH_TRANSLATION)
    return decoded.replace("0", "o").replace("1", "l").replace("rn", "m").replace("vv", "w")


def check_lookalike_domain(domain: str) -> Tuple[bool, Optional[str]]:
    normalized_host = domain.lower().rstrip(".")
    normalized = _normalize_lookalike_text(normalized_host)
    domain_label = _registrable_label(normalized_host)
    normalized_label = _normalize_lookalike_text(domain_label)

    for brand in TARGETED_BRANDS:
        if brand in normalized and brand not in normalized_host:
            return True, brand
        if brand in normalized_label and brand not in domain_label:
            return True, brand
        if len(brand) >= 5 and _edit_distance_at_most_one(domain_label, brand):
            return True, brand
        if domain_label.startswith(f"{brand}-"):
            return True, brand

        # A trusted brand embedded in a subdomain of a different registrable domain.
        if f"{brand}.com." in normalized_host:
            return True, brand
    return False, None

def describe_brand_similarity(domain: str, brand: str) -> Dict[str, Any]:
    host = domain.lower().rstrip(".")
    comparison_label = _registrable_label(host)
    normalized_label = _normalize_lookalike_text(comparison_label)
    official_domains = list(BRAND_EMAIL_DOMAINS.get(brand, (f"{brand}.com",)))

    if "xn--" in host and normalized_label != comparison_label:
        method = "Punycode/Unicode homoglyph label matches targeted brand after confusable normalization"
    elif normalized_label != comparison_label:
        method = "candidate domain label matches after 0→o, 1→l, rn→m, vv→w normalization"
    elif comparison_label.startswith(f"{brand}-"):
        method = "candidate domain label starts with the brand token followed by a hyphen"
    elif _edit_distance_at_most_one(comparison_label, brand):
        method = "candidate domain label is one character edit from the brand token"
    else:
        method = "brand token appears in a non-official hostname"

    return {
        "matched_brand": brand,
        "hostname": host,
        "compared_label": comparison_label,
        "official_domains": official_domains,
        "method": method,
        "is_similarity_heuristic": True
    }

def find_display_name_impersonation(sender_name: str, sender_domain: str) -> Optional[str]:
    compact_name = re.sub(r"[^a-z0-9]", "", sender_name.lower())
    if not compact_name or not sender_domain:
        return None

    for alias, brand in BRAND_NAME_ALIASES.items():
        if alias in compact_name:
            official_domains = BRAND_EMAIL_DOMAINS[brand]
            if not any(
                sender_domain == official or sender_domain.endswith("." + official)
                for official in official_domains
            ):
                return brand

    for brand in TARGETED_BRANDS:
        if brand not in compact_name:
            continue
        official_domains = BRAND_EMAIL_DOMAINS.get(brand, (f"{brand}.com",))
        if not any(
            sender_domain == official or sender_domain.endswith("." + official)
            for official in official_domains
        ):
            return brand
    return None

def classify_score(score: int) -> Tuple[str, str]:
    if score >= 70:
        return "CRITICAL", "CRITICAL RISK / IMMEDIATE SECURITY REVIEW REQUIRED"
    if score >= 40:
        return "HIGH", "HIGH RISK / ANALYST REVIEW REQUIRED"
    if score >= 20:
        return "MEDIUM", "MEDIUM RISK / REVIEW RECOMMENDED"
    if score > 0:
        return "LOW", "LOW RISK / MINOR ANOMALIES"
    return "SAFE", "CLEAN / BENIGN"

def plain_language_summary(score: int) -> str:
    severity, _ = classify_score(score)
    if severity == "SAFE":
        return "No suspicious indicators were identified in the available evidence. Continue normal security practices."
    if severity == "LOW":
        return "A small number of warning signs were detected. Verify the sender before clicking links, opening attachments, or sharing information."
    if severity == "MEDIUM":
        return "This email has evidence-backed warning signs. Do not follow links or provide credentials until you verify the sender independently."
    if severity == "HIGH":
        return "Several significant warning signs were detected. Avoid interacting with this email and ask your security team to review it."
    return "Multiple serious warning signs were detected. Do not interact with this email and escalate it to your security team promptly."

def get_reported_auth_status(protocol: str, auth: Dict[str, Any]) -> str:
    reported = auth.get("reported_status", {})
    status = reported.get(protocol) if isinstance(reported, dict) else None
    if isinstance(status, str) and status not in {"NOT_RECORDED", "NOT EVALUATED"}:
        return status.upper()

    allowed = "pass|fail|softfail|neutral|none|temperror|permerror"
    auth_header = str(auth.get("authentication_results", ""))
    match = re.search(
        rf"(?:^|[\s;]){re.escape(protocol)}\s*=\s*({allowed})(?=[\s;]|$)",
        auth_header,
        re.IGNORECASE
    )
    if match:
        return match.group(1).upper()

    if protocol == "spf":
        received_spf = str(auth.get("received_spf", ""))
        match = re.match(rf"\s*({allowed})(?=[\s;]|$)", received_spf, re.IGNORECASE)
        if match:
            return match.group(1).upper()

    return "NOT EVALUATED"

def evaluate_threat(parsed_data: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    total_score = 0

    metadata = parsed_data.get("metadata", {})
    sender = metadata.get("sender", "")
    sender_name = metadata.get("sender_name") or email.utils.parseaddr(sender)[0]
    sender_email = metadata.get("sender_email") or email.utils.parseaddr(sender)[1] or sender
    reply_to = metadata.get("reply_to", "")
    return_path = metadata.get("return_path", "")
    subject = metadata.get("subject", "")
    
    sender_domain = extract_domain(sender_email)
    reply_to_domain = extract_domain(reply_to) if reply_to else ""
    return_path_domain = extract_domain(return_path) if return_path else ""

    content = parsed_data.get("content", {})
    plain_text = content.get("plain_text", "")
    html_text = content.get("html_text", "")
    full_text = f"{subject} {plain_text}"
    full_body = full_text.lower()

    auth = parsed_data.get("auth_headers", {})
    urls = parsed_data.get("urls", [])
    attachments = parsed_data.get("attachments", [])

    # 1. AUTHENTICATION & SPOOFING CHECKS
    impersonated_brand = find_display_name_impersonation(sender_name, sender_domain)
    if impersonated_brand:
        points = 15
        total_score += points
        official_domains = ", ".join(BRAND_EMAIL_DOMAINS[impersonated_brand])
        findings.append({
            "category": "Authentication & Spoofing",
            "signal": f"Possible {impersonated_brand.upper()} Display-Name Impersonation",
            "severity": "LOW",
            "points": points,
            "evidence": f"From display name '{sender_name}'; sender address domain '{sender_domain}'.",
            "description": f"The display name references {impersonated_brand.upper()}, but the sender address does not use a known official domain ({official_domains}). This mismatch warrants independent verification; it does not by itself prove malicious intent."
        })

    # Reply-To mismatch
    if reply_to and reply_to_domain and sender_domain and reply_to_domain != sender_domain:
        points = 25
        total_score += points
        findings.append({
            "category": "Authentication & Spoofing",
            "signal": "Reply-To Domain Mismatch",
            "severity": "HIGH",
            "points": points,
            "evidence": f"From domain: {sender_domain}; Reply-To domain: {reply_to_domain}.",
            "description": f"The Return/Reply-To address (@{reply_to_domain}) differs from the sender domain (@{sender_domain}). This is a classic tactic used to redirect victim responses to attacker-controlled inboxes."
        })

    # Return-Path mismatch
    if return_path and return_path_domain and sender_domain and return_path_domain != sender_domain:
        points = 15
        total_score += points
        findings.append({
            "category": "Authentication & Spoofing",
            "signal": "Return-Path Inconsistency",
            "severity": "MEDIUM",
            "points": points,
            "evidence": f"From domain: {sender_domain}; Return-Path domain: {return_path_domain}.",
            "description": f"Envelope Return-Path domain (@{return_path_domain}) does not match From header domain (@{sender_domain})."
        })

    # SPF Verification
    received_hops = parsed_data.get("received_hops", [])
    has_transport_telemetry = len(received_hops) > 0 or bool(auth.get("authentication_results"))
    spf_status = get_reported_auth_status("spf", auth)
    dkim_status = get_reported_auth_status("dkim", auth)
    dmarc_status = get_reported_auth_status("dmarc", auth)
    
    if spf_status == "FAIL":
        points = 25
        total_score += points
        findings.append({
            "category": "Authentication & Spoofing",
            "signal": "SPF Hard Failure",
            "severity": "CRITICAL",
            "points": points,
            "evidence": str(auth.get("received_spf") or auth.get("authentication_results") or "SPF=FAIL"),
            "description": "The message reports an SPF fail result. This header result is not independently verified by this analyzer."
        })
    elif spf_status == "SOFTFAIL":
        points = 15
        total_score += points
        findings.append({
            "category": "Authentication & Spoofing",
            "signal": "SPF Softfail",
            "severity": "MEDIUM",
            "points": points,
            "evidence": str(auth.get("received_spf") or auth.get("authentication_results") or "SPF=SOFTFAIL"),
            "description": "The message reports an SPF softfail result. This header result is not independently verified by this analyzer."
        })
    elif has_transport_telemetry and spf_status == "NOT_RECORDED":
        findings.append({
            "category": "Authentication & Spoofing",
            "signal": "SPF Result Not Recorded",
            "severity": "LOW",
            "points": 0,
            "evidence": "No SPF result was present in the available message headers.",
            "description": "No SPF result was found in the available message headers. SPF was not independently evaluated."
        })

    # DKIM Verification
    if not auth.get("dkim_signature") and dkim_status == "NONE":
        points = 10
        total_score += points
        findings.append({
            "category": "Authentication & Spoofing",
            "signal": "Missing Cryptographic DKIM Signature",
            "severity": "LOW",
            "points": points,
            "evidence": "No DKIM-Signature header was present in the submitted message.",
            "description": "The message reports no DKIM signature. DKIM was not independently evaluated by this analyzer."
        })
    elif dkim_status == "FAIL":
        points = 25
        total_score += points
        findings.append({
            "category": "Authentication & Spoofing",
            "signal": "DKIM Signature Verification Failed",
            "severity": "HIGH",
            "points": points,
            "evidence": str(auth.get("authentication_results") or "DKIM=FAIL"),
            "description": "The message reports a DKIM fail result. This header result is not independently verified by this analyzer."
        })

    # DMARC Verification
    if dmarc_status == "FAIL":
        points = 30
        total_score += points
        findings.append({
            "category": "Authentication & Spoofing",
            "signal": "DMARC Alignment Policy Failure",
            "severity": "CRITICAL",
            "points": points,
            "evidence": str(auth.get("authentication_results") or "DMARC=FAIL"),
            "description": "The message reports a DMARC fail result. This header result is not independently verified by this analyzer."
        })

    # 2. URL & DOMAIN INTELLIGENCE
    seen_urls = set()
    for u in urls:
        u["heuristic_indicators"] = []
        u["suspicious_patterns"] = list(u.get("suspicious_patterns") or [])

        def add_url_pattern(pattern: str) -> None:
            if pattern not in u["suspicious_patterns"]:
                u["suspicious_patterns"].append(pattern)

        raw_url = u.get("url", "")
        normalized_url = u.get("normalized_url") or raw_url
        if not raw_url or normalized_url in seen_urls:
            continue
        seen_urls.add(normalized_url)
        try:
            parsed_url = urlsplit(normalized_url)
        except ValueError:
            continue
        host = (parsed_url.hostname or "").lower().rstrip(".")
        u["protocol"] = parsed_url.scheme.lower()
        u["hostname"] = host
        u["domain"] = host

        # IP host in URL
        try:
            ipaddress.ip_address(host)
            is_ip_host = True
        except ValueError:
            is_ip_host = False
        if is_ip_host:
            u["heuristic_indicators"].append("URL host is an IP address")
            add_url_pattern("URL host is an IP address")
            points = 25
            total_score += points
            findings.append({
                "category": "URL & Domain Intelligence",
                "signal": "IP Address in URL Host",
                "severity": "MEDIUM",
                "points": points,
                "evidence": raw_url,
                "description": f"URL '{raw_url}' uses the IP address '{host}' instead of a domain name. This obscures domain-based reputation context but does not by itself prove the destination is malicious."
            })

        # Punycode / IDN
        if any(label.startswith("xn--") for label in host.split(".")):
            u["heuristic_indicators"].append("URL host contains a Punycode label")
            add_url_pattern("URL host contains a Punycode label")
            points = 20
            total_score += points
            findings.append({
                "category": "URL & Domain Intelligence",
                "signal": "Punycode / Homograph Domain Detected",
                "severity": "MEDIUM",
                "points": points,
                "evidence": raw_url,
                "description": f"URL '{raw_url}' contains a Punycode-encoded hostname ('{host}'). This can represent legitimate international text or a lookalike and needs review."
            })

        # Lookalike brand check
        is_lookalike, matched_brand = check_lookalike_domain(host)
        if is_lookalike:
            u["heuristic_indicators"].append(f"URL host resembles the targeted brand '{matched_brand}'")
            add_url_pattern(
                f"Domain similarity heuristic matched {matched_brand}; this does not establish ownership or maliciousness"
            )
            u["brand_similarity"] = describe_brand_similarity(host, matched_brand)
            points = 30
            total_score += points
            findings.append({
                "category": "URL & Domain Intelligence",
                "signal": f"Lookalike Typosquatting Domain ({matched_brand})",
                "severity": "MEDIUM",
                "points": points,
                "evidence": f"URL host: {host}; matched brand token: {matched_brand}.",
                "description": f"Hostname '{host}' resembles the targeted brand token '{matched_brand}'. This similarity is a risk indicator and should be checked against the legitimate domain."
            })

        # URL Shortener
        if any(host == shortener or host.endswith("." + shortener) for shortener in SHORTENER_DOMAINS):
            u["heuristic_indicators"].append("URL uses a known shortening service")
            add_url_pattern("URL uses a known shortening service")
            points = 12
            total_score += points
            findings.append({
                "category": "URL & Domain Intelligence",
                "signal": "Obfuscated URL Shortener Service",
                "severity": "LOW",
                "points": points,
                "evidence": f"URL host: {host}.",
                "description": f"Link uses the known shortening service '{host}', which hides its final destination until followed. This is not proof that the destination is malicious."
            })

        # Anchor text mismatch
        if u.get("is_mismatched"):
            u["heuristic_indicators"].append("Displayed anchor text differs from the URL destination")
            add_url_pattern("Displayed anchor text differs from the URL destination")
            points = 22
            total_score += points
            findings.append({
                "category": "URL & Domain Intelligence",
                "signal": "Deceptive Anchor Text Mismatch",
                "severity": "HIGH",
                "points": points,
                "evidence": f"Displayed link: {u.get('display_text')}; actual href: {raw_url}.",
                "description": f"The hyperlink text displayed to user '{u.get('display_text')}' misleads users about the real destination URL '{raw_url}'."
            })

    # 3. ATTACHMENT FORENSICS
    seen_attachments = set()
    for att in attachments:
        ext = att.get("extension", "").lower()
        filename = att.get("filename", "")
        attachment_key = att.get("sha256") or (filename.lower(), att.get("size"))
        if attachment_key in seen_attachments:
            continue
        seen_attachments.add(attachment_key)

        # Double extension
        if re.search(r'\.[a-zA-Z0-9]{2,4}\.(exe|scr|bat|vbs|js|ps1|hta)$', filename, re.IGNORECASE):
            points = 35
            total_score += points
            findings.append({
                "category": "Attachment Forensics",
                "signal": "Double Extension Camouflage",
                "severity": "CRITICAL",
                "points": points,
                "evidence": filename,
                "description": f"Attachment '{filename}' disguises an executable or script payload under a secondary extension."
            })
        elif ext in DANGEROUS_EXTENSIONS:
            points = 30
            total_score += points
            findings.append({
                "category": "Attachment Forensics",
                "signal": "High-Risk Executable/Script Attachment",
                "severity": "CRITICAL",
                "points": points,
                "evidence": filename,
                "description": f"Attachment '{filename}' has dangerous extension '.{ext}' capable of executing arbitrary code on client workstations."
            })
        elif ext in MACRO_EXTENSIONS:
            points = 20
            total_score += points
            findings.append({
                "category": "Attachment Forensics",
                "signal": "Macro-Enabled Office Document",
                "severity": "HIGH",
                "points": points,
                "evidence": filename,
                "description": f"Attachment '{filename}' is a macro-enabled format ('.{ext}') frequently weaponized to download second-stage malware."
            })
        elif att.get("magic_mismatch"):
            points = 30
            total_score += points
            findings.append({
                "category": "Attachment Forensics",
                "signal": "Executable Payload Disguised as Safe File (Magic-Byte Mismatch)",
                "severity": "CRITICAL",
                "points": points,
                "evidence": f"{filename} ({att.get('magic_type', 'executable header')})",
                "description": f"Attachment '{filename}' has file-header signature '{att.get('magic_type', 'executable')}' that contradicts its extension."
            })
        elif att.get("nested_dangerous_files"):
            points = 25
            total_score += points
            nested = ", ".join(att.get("nested_dangerous_files", [])[:5])
            findings.append({
                "category": "Attachment Forensics",
                "signal": "Archive Contains Executable or Script Payload",
                "severity": "HIGH",
                "points": points,
                "evidence": f"{filename} -> [{nested}]",
                "description": f"Archive '{filename}' contains potentially executable or script entries ({nested})."
            })
        elif att.get("html_smuggling_indicators"):
            points = 20
            total_score += points
            cues = ", ".join(att.get("html_smuggling_indicators", []))
            findings.append({
                "category": "Attachment Forensics",
                "signal": "Potential HTML Smuggling Attachment",
                "severity": "MEDIUM",
                "points": points,
                "evidence": f"{filename} ({cues})",
                "description": f"Attachment '{filename}' contains active scripting/blob constructs ({cues}) often used in HTML smuggling."
            })

    # 4. CONTENT & BEHAVIORAL PATTERNS
    urgency_pattern = re.compile(
        r"\b(?:immediate(?:ly)? action|within 24 hours|urgent(?:ly)?|account (?:is )?(?:suspended|locked|terminated)|account suspension|unauthorized access|unusual activity)\b",
        re.IGNORECASE
    )
    urgency_match = urgency_pattern.search(full_text)
    if urgency_match:
        points = 15
        total_score += points
        findings.append({
            "category": "Content & Psychology",
            "signal": "Urgent & Coercive Psychological Pressure",
            "severity": "LOW",
            "points": points,
            "evidence": urgency_match.group(0),
            "description": f"Message contains urgency or coercion language: '{urgency_match.group(0)}'."
        })

    credential_pattern = re.compile(
        r"\b(?:(?:verify|confirm|enter|submit|provide|update|re-enter) (?:your )?(?:account|identity|password|credentials|login details|sign-in details)|sign in to restore|re-authenticate|login immediately|click here to verify)\b",
        re.IGNORECASE
    )
    credential_match = credential_pattern.search(full_text)
    if credential_match:
        points = 18
        total_score += points
        findings.append({
            "category": "Content & Psychology",
            "signal": "Credential Harvesting Call-to-Action",
            "severity": "LOW",
            "points": points,
            "evidence": credential_match.group(0),
            "description": f"Message instructs the recipient to verify credentials or sign in: '{credential_match.group(0)}'."
        })

    financial_pattern = re.compile(
        r"\b(?:wire transfer|direct deposit|bank transfer|invoice payment|swift code|bitcoin|wallet address|gift card|crypto payment|remittance)\b",
        re.IGNORECASE
    )
    financial_match = financial_pattern.search(full_text)
    if financial_match:
        context_start = max(0, financial_match.start() - 70)
        context_end = min(len(full_text), financial_match.end() + 70)
        financial_context = full_text[context_start:context_end]
        financial_action = re.search(
            r"\b(?:process|initiate|complete|execute|send|pay|remit|transfer|change|update|confirm|provide)\b",
            financial_context,
            re.IGNORECASE
        )
        if financial_action:
            points = 15
            total_score += points
            findings.append({
                "category": "Content & Psychology",
                "signal": "Financial Transaction / BEC Indicator",
                "severity": "LOW",
                "points": points,
                "evidence": financial_context.strip(),
                "description": f"Financial instructions combine an action request with the phrase '{financial_match.group(0)}'. Verify payment requests independently."
            })

    # 5. MACHINE LEARNING SEMANTIC ANALYSIS
    ml_result = ml_classifier.predict(full_body)
    phish_prob = ml_result.get("phishing_probability", 0.0)
    
    if phish_prob >= 0.85:
        points = 0
        findings.append({
            "category": "Machine Learning Intelligence",
            "signal": "High Semantic Correlation (ML Advisory)",
            "severity": "HIGH",
            "points": points,
            "evidence": f"Advisory model features: {', '.join(ml_result['top_features'][:5]) or 'none returned'}.",
            "description": f"The lightweight NLP model found a {round(phish_prob * 100, 1)}% correlation with its small training corpus (Key tokens: {', '.join(ml_result['top_features'][:5])}). This advisory does not change the risk score."
        })
    elif phish_prob >= 0.70:
        points = 0
        findings.append({
            "category": "Machine Learning Intelligence",
            "signal": "Moderate Semantic Correlation (ML Advisory)",
            "severity": "MEDIUM",
            "points": points,
            "evidence": f"Advisory model features: {', '.join(ml_result['top_features'][:5]) or 'none returned'}.",
            "description": f"The lightweight NLP model found a {round(phish_prob * 100, 1)}% correlation with its small training corpus. This advisory does not change the risk score."
        })
    elif phish_prob <= 0.25 and len(full_body.strip()) > 30:
        findings.append({
            "category": "Machine Learning Intelligence",
            "signal": "Benign Semantic Profile (ML Classifier)",
            "severity": "LOW",
            "points": 0,
            "evidence": f"Advisory model features: {', '.join(ml_result['top_features'][:5]) or 'none returned'}.",
            "description": f"NLP model evaluated high benign correlation ({round((1 - phish_prob) * 100, 1)}% benign confidence) matching trusted operational and notification communications."
        })

    # Score only deterministic rule evidence; the small NLP corpus is advisory telemetry.
    uncapped_score = total_score
    capped_score = min(100, uncapped_score)
    
    severity, verdict = classify_score(capped_score)
    for finding in findings:
        if finding["category"] == "Machine Learning Intelligence":
            finding["advisory_level"] = finding["severity"]
            finding["advisory_confidence"] = round(phish_prob, 4)
            finding["severity"] = "ADVISORY"
        else:
            finding["severity"] = classify_score(finding["points"])[0]

    scored_findings = [f for f in findings if f.get("points", 0) > 0]
    categories_triggered = sorted({f["category"] for f in scored_findings if f.get("category")})
    single_indicator_only = len(scored_findings) == 1
    keyword_only_warning = (
        len(scored_findings) > 0
        and set(categories_triggered) == {"Content & Psychology"}
    )

    if capped_score >= 40 and phish_prob >= 0.7:
        ml_alignment = "ALIGNED_HIGH_RISK"
    elif capped_score == 0 and phish_prob < 0.5:
        ml_alignment = "ALIGNED_BENIGN"
    elif capped_score == 0 and phish_prob >= 0.7:
        ml_alignment = "ML_HIGHER_THAN_DETERMINISTIC"
    elif capped_score >= 40 and phish_prob < 0.3:
        ml_alignment = "ML_LOWER_THAN_DETERMINISTIC"
    else:
        ml_alignment = "ADVISORY_INDEPENDENT"

    if not scored_findings:
        fp_summary = (
            "No deterministic phishing or malware rules fired. Even if advisory NLP confidence varies, "
            "the email is not flagged as malicious without concrete header, URL, attachment, or behavioral evidence."
        )
    elif keyword_only_warning and single_indicator_only:
        fp_summary = (
            "Caution (single keyword/phrase indicator): only one content-language signal triggered without supporting "
            "header, URL, or attachment anomalies. Single phrases are scored conservatively (LOW) to reduce false positives."
        )
    elif keyword_only_warning:
        fp_summary = (
            "Language-only indicators triggered without technical header, URL, or attachment anomalies. "
            "Verify sender identity out-of-band before treating as confirmed phishing."
        )
    else:
        fp_summary = (
            f"Multi-signal corroboration across {len(categories_triggered)} category/categories "
            f"({', '.join(categories_triggered)}) with {len(scored_findings)} scored rule(s). "
            "Each signal cites observed message evidence; ML advisory confidence remains strictly separate."
        )

    social_engineering_matches = re.findall(
        r"\b(?:confidential|do not discuss|embargo|secrecy|chief executive|ceo|cfo|helpdesk|hr department|security team|dispute center)\b",
        full_text,
        re.IGNORECASE
    )
    phishing_indicators = {
        "urgent_language": {
            "detected": bool(urgency_match),
            "evidence": [urgency_match.group(0)] if urgency_match else []
        },
        "credential_harvesting": {
            "detected": bool(credential_match),
            "evidence": [credential_match.group(0)] if credential_match else []
        },
        "suspicious_links": {
            "detected": any(f["category"] == "URL & Domain Intelligence" and f["points"] > 0 for f in findings),
            "evidence": [f["evidence"] for f in findings if f["category"] == "URL & Domain Intelligence" and f["points"] > 0]
        },
        "sender_spoofing": {
            "detected": any(f["category"] == "Authentication & Spoofing" and f["points"] > 0 for f in findings),
            "evidence": [f["signal"] for f in findings if f["category"] == "Authentication & Spoofing" and f["points"] > 0]
        },
        "social_engineering": {
            "detected": bool(social_engineering_matches) or bool(urgency_match) or bool(impersonated_brand),
            "evidence": sorted({m.strip() for m in social_engineering_matches})[:6]
        },
        "payment_fraud": {
            "detected": any(f["signal"] == "Financial Transaction / BEC Indicator" for f in findings),
            "evidence": [f["evidence"] for f in findings if f["signal"] == "Financial Transaction / BEC Indicator"]
        }
    }

    return {
        "threat_score": capped_score,
        "uncapped_threat_score": uncapped_score,
        "score_cap": 100,
        "scoring_model": "deterministic-rules-v3",
        "score_explanation": "Risk points come only from the listed deterministic evidence rules; ML confidence is advisory and contributes zero points. Severity thresholds: 0 SAFE, 1-19 LOW, 20-39 MEDIUM, 40-69 HIGH, 70-100 CRITICAL.",
        "plain_language_summary": plain_language_summary(capped_score),
        "severity": severity,
        "verdict": verdict,
        "findings_count": len(findings),
        "findings": findings,
        "phishing_indicators": phishing_indicators,
        "false_positive_assessment": {
            "categories_triggered": categories_triggered,
            "scored_signal_count": len(scored_findings),
            "single_indicator_only": single_indicator_only,
            "keyword_only_warning": keyword_only_warning,
            "ml_deterministic_alignment": ml_alignment,
            "assessment_summary": fp_summary
        },
        "ml_telemetry": ml_result,
        "scoring_weights": {
            "authentication_and_spoofing": sum(f["points"] for f in findings if f["category"] == "Authentication & Spoofing"),
            "url_and_domain_intel": sum(f["points"] for f in findings if f["category"] == "URL & Domain Intelligence"),
            "attachment_forensics": sum(f["points"] for f in findings if f["category"] == "Attachment Forensics"),
            "content_and_psychology": sum(f["points"] for f in findings if f["category"] == "Content & Psychology"),
            "machine_learning": sum(f["points"] for f in findings if f["category"] == "Machine Learning Intelligence")
        },
        "recommendations": generate_recommendations(
            severity,
            findings,
            capped_score,
            f"{sender_name} {sender_email} {subject} {plain_text}"
        )
    }

def generate_recommendations(
    severity: str,
    findings: List[Dict[str, Any]],
    score: int,
    context: str = ""
) -> List[str]:
    scored_findings = [finding for finding in findings if finding.get("points", 0) > 0]
    if score == 0 or not scored_findings:
        return [
            "No suspicious indicators were identified in the available evidence.",
            "Continue normal security practices."
        ]

    finding_text = " ".join(
        f"{finding.get('signal', '')} {finding.get('evidence', '')} {finding.get('description', '')}"
        for finding in scored_findings
    )
    credential_indicator = bool(re.search(r"credential|password|login|sign.?in", finding_text, re.IGNORECASE))
    bank_context = bool(re.search(r"\b(?:bank|sbi|state bank of india)\b", f"{context} {finding_text}", re.IGNORECASE))
    url_indicator = any(finding.get("category") == "URL & Domain Intelligence" for finding in scored_findings)

    recommendations = [
        "Do not click suspicious links or other links in this email until the sender is independently verified."
    ]
    if credential_indicator:
        recommendations.append("Do not submit passwords, verification codes, or account credentials in response to this email.")
        if bank_context:
            recommendations.extend([
                "Verify account-related messages through the bank's independently obtained official website or contact channel.",
                "If credentials were already entered, change them through the bank's official channel and contact the bank."
            ])
        else:
            recommendations.extend([
                "Verify account-related requests through the service provider's independently obtained official website or contact channel.",
                "If credentials were already entered, change them through the provider's official channel and contact its support team."
            ])
    else:
        recommendations.append("Do not submit passwords, verification codes, or payment details in response to this email.")

    if url_indicator:
        recommendations.append("Report the suspicious link and email using your organization's security reporting process.")
    else:
        recommendations.append("Report this email as suspicious using your organization's security reporting process.")

    recommendations.append("Preserve the original email and its headers for follow-up review.")

    if severity in {"CRITICAL", "HIGH"}:
        recommendations.append(
            "Escalate to a forensic analyst or security operations team promptly; do not treat header-reported authentication results as independently verified."
        )
    elif severity == "MEDIUM":
        recommendations.append(
            "Escalate to an analyst if the request involves account access, sensitive information, or a payment."
        )
    else:
        recommendations.append(
            "If the sender or request cannot be verified independently, ask your security team to review it."
        )

    if any(finding.get("category") == "Attachment Forensics" for finding in scored_findings):
        recommendations.append("Do not open or execute the flagged attachment; retain it for controlled analyst examination.")

    return recommendations
