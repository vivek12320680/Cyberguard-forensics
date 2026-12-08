import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit


_MAX_CONTEXT_TURNS = 8
_MAX_CONTEXT_LENGTH = 1200
_ACTION_PATTERN = re.compile(
    r"\b(?:click|open|download|verify|confirm|update|reply|send|pay|transfer|sign\s+in|log\s+in|"
    r"reset|provide|submit|review|call|contact)\b",
    re.IGNORECASE
)


def _record(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _items(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any, missing: str = "Not provided") -> str:
    if value is None or value == "":
        return missing
    if isinstance(value, (dict, list)):
        return missing
    return str(value).strip() or missing


def _classify_question(query: str, history: Optional[List[str]] = None) -> str:
    clean_query = (query or "").strip().casefold()
    if re.search(r"\b(in depth|in-depth|deep(?:ly)?|thorough|full investigation|comprehensive)\b", clean_query):
        return "deep"
    if re.search(r"\b(sender|from address|who sent|spoof|impersonat|reply.to|return.path)\b", clean_query):
        return "sender"
    if re.search(r"\b(url|urls|link|links|hyperlink|redirect)\b", clean_query):
        return "url"
    if re.search(r"\b(attachment|attachments|attached\b|payload|file hash)\b", clean_query):
        return "attachment"
    if re.search(r"\b(header|headers|spf|dkim|dmarc|authentication|auth results|routing|received hop|hop chain)\b", clean_query):
        return "headers"
    if re.search(r"\b(threat score|risk score|threat level|severity|why.*flag|flagged|suspicious|malicious|risk)\b", clean_query):
        return "threat"
    if re.search(r"\b(recommend|should i|what should|next step|safe to|safety|what do i do|what to do)\b", clean_query):
        return "recommendations"
    if re.search(r"\b(summar|purpose|what.*(?:get|contain|inside)|about this email|explain this email)\b", clean_query):
        return "summary"

    if history and re.match(r"^(?:and|also|why|tell me more|explain more|what else|can you elaborate)\b", clean_query):
        for previous_question in reversed(history[-_MAX_CONTEXT_TURNS:]):
            previous_intent = _classify_question(previous_question)
            if previous_intent != "summary":
                return previous_intent
    return "summary"


def _body_text(analysis_data: Dict[str, Any]) -> str:
    content = _record(analysis_data.get("content"))
    body = content.get("plain_text") or content.get("plain_snippet") or analysis_data.get("rawEmailSnippet") or ""
    if not isinstance(body, str):
        return ""
    return re.sub(r"\n{3,}", "\n\n", body).strip()


def _body_excerpt(analysis_data: Dict[str, Any], limit: int) -> str:
    body = _body_text(analysis_data)
    if not body:
        return "Not available in the stored analysis."
    if len(body) > limit:
        return f"{body[:limit].rstrip()}... (excerpt truncated)"
    return body


def _purpose(body: str) -> str:
    if not body:
        return "Purpose/request: Not Evaluated because no message body is available."
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", body):
        candidate = sentence.strip()
        if candidate and _ACTION_PATTERN.search(candidate):
            return (
                "Possible requested action (inferred from observed body text): "
                f"'{candidate[:350]}'"
            )
    return "No explicit requested action was identified in the available body text."


def _metadata_lines(metadata: Dict[str, Any]) -> List[str]:
    sender = _text(metadata.get("sender"))
    sender_email = _text(metadata.get("sender_email"), "")
    if sender_email and sender_email.casefold() not in sender.casefold():
        sender = f"{sender} <{sender_email}>"
    return [
        f"Subject: {_text(metadata.get('subject'))}",
        f"From: {sender}",
        f"To: {_text(metadata.get('recipient'))}",
        f"Timestamp: {_text(metadata.get('date_iso') or metadata.get('date'))}"
    ]


def _auth_lines(analysis_data: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    auth = _record(analysis_data.get("auth_headers"))
    if not auth:
        return (
            ["Authentication/header results: Not Evaluated; no authentication evidence is available in the stored analysis."],
            []
        )

    reported = _record(auth.get("reported_status"))
    status_evidence = _record(auth.get("status_evidence"))
    lines: List[str] = []
    citations: List[str] = []
    for protocol in ("spf", "dkim", "dmarc"):
        status = _text(reported.get(protocol), "Not Evaluated")
        evidence = _record(status_evidence.get(protocol))
        lines.append(f"{protocol.upper()}: {status}")
        source_header = _text(evidence.get("source_header"), "")
        evidence_text = _text(evidence.get("evidence"), "")
        if source_header and source_header != "Not provided":
            lines.append(f"  Evidence source: {source_header}")
        if evidence_text and evidence_text != "Not provided":
            lines.append(f"  Recorded evidence: {evidence_text}")
            citations.append(f"[{protocol.upper()} evidence] {evidence_text}")

    signature = auth.get("dkim_signature")
    if signature is not None:
        lines.append(f"DKIM signature header present: {'Yes' if signature else 'No'}; signature validity is not independently verified.")
    arc = _text(auth.get("arc_results"), "")
    if arc:
        lines.append(f"ARC results: {arc}")
        citations.append(f"[ARC-Authentication-Results] {arc}")
    header_note = _text(_record(analysis_data.get("metadata")).get("header_verification"), "")
    if header_note:
        lines.append(f"Header limitation: {header_note}")

    citations.extend(
        f"[{name}] {value}"
        for name, value in (
            ("Authentication-Results", auth.get("authentication_results")),
            ("Received-SPF", auth.get("received_spf"))
        )
        if isinstance(value, str) and value.strip()
    )
    return lines, citations


def _sender_lines(analysis_data: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    metadata = _record(analysis_data.get("metadata"))
    lines = [
        f"Display sender: {_text(metadata.get('sender'))}",
        f"Sender email: {_text(metadata.get('sender_email'))}",
        f"Reply-To: {_text(metadata.get('reply_to'))}",
        f"Return-Path: {_text(metadata.get('return_path'))}"
    ]
    relationship = metadata.get("reply_to_relationship")
    relationship_notes = {
        "matches_from": "Reply-To matches the From address as parsed.",
        "differs_from": "Reply-To differs from the From address; this is a mismatch to review, not proof of spoofing.",
        "not_comparable": "Reply-To and From could not be compared.",
        "not_provided": "No Reply-To address was provided."
    }
    if relationship:
        lines.append(f"Reply-To comparison: {relationship_notes.get(relationship, _text(relationship))}")
    lines.append(
        "Identity limitation: extracted sender fields and message headers are not independently authenticated."
    )
    auth_lines, citations = _auth_lines(analysis_data)
    lines.append("Authentication evidence: " + "; ".join(line.strip() for line in auth_lines[:6]))
    sender_citations = [
        f"[From] {_text(metadata.get('sender'))}",
        f"[Reply-To] {_text(metadata.get('reply_to'))}"
    ]
    return lines, sender_citations + citations


def _url_lines(analysis_data: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    if "urls" not in analysis_data:
        return (
            ["URLs: Not available in the stored analysis; URL identification and reputation are Not Evaluated."],
            []
        )
    urls = [item for item in _items(analysis_data.get("urls")) if isinstance(item, dict)]
    if not urls:
        return ["No URLs were extracted from the stored email evidence."], []

    lines: List[str] = []
    citations: List[str] = []
    for index, item in enumerate(urls, start=1):
        url = _text(item.get("url") or item.get("normalized_url"), "URL value not recorded")
        hostname = _text(item.get("hostname") or item.get("domain"), "")
        if not hostname:
            try:
                hostname = urlsplit(url).hostname or ""
            except ValueError:
                hostname = ""
        lines.append(f"URL {index}: {url}")
        lines.append(f"  Hostname/domain: {hostname or 'Not Evaluated; hostname could not be parsed.'}")

        display_text = _text(item.get("display_text"), "")
        if display_text and display_text != url:
            lines.append(f"  Visible link text (observed): {display_text}")
            lines.append("  Apparent purpose is based only on this visible text; destination behavior is not verified.")
        else:
            lines.append("  No separate link label was recorded; intended purpose is not established by the URL alone.")

        indicators = [
            str(indicator) for indicator in _items(item.get("suspicious_patterns"))
            + _items(item.get("heuristic_indicators")) if indicator
        ]
        if item.get("is_mismatched"):
            indicators.append("Visible link text and destination were marked as mismatched by the parser.")
        if item.get("is_esp_redirect"):
            indicators.append("Marked by the parser as an email-service-provider redirect.")
        brand = _record(item.get("brand_similarity"))
        if brand:
            indicators.append(
                f"Brand-similarity heuristic matched { _text(brand.get('matched_brand'), 'an unknown brand') }."
            )
        lines.append(
            "  Local indicators: " + ("; ".join(indicators) if indicators else "None stored; this is not a safety verdict.")
        )

        reputation = _record(item.get("external_reputation"))
        status = _text(reputation.get("status"), "NOT_EVALUATED").upper()
        if status == "COMPLETED" and reputation.get("checked") is True:
            lines.append(
                "  Stored reputation: "
                f"{_text(reputation.get('provider'))}; verdict {_text(reputation.get('verdict'), 'UNKNOWN')}; "
                f"{_text(reputation.get('detections'), 'unknown')}/{_text(reputation.get('total_engines'), 'unknown')} detections."
            )
        else:
            lines.append(f"  Stored reputation: Not Evaluated (status: {status}).")
        notice = _text(reputation.get("notice"), "")
        if notice and notice != "Not provided":
            lines.append(f"  Reputation note: {notice}")

        redirect_chain = item.get("redirect_chain") or item.get("redirects")
        if isinstance(redirect_chain, list) and redirect_chain:
            lines.append(f"  Stored redirect findings: {' -> '.join(str(value) for value in redirect_chain)}")
        else:
            lines.append("  Redirect destination/chain: Not Evaluated; the URL was not opened or executed.")
        citations.append(f"[Extracted URL {index}] {url}")
        if status == "COMPLETED" and reputation.get("checked") is True:
            citations.append(
                f"[URL reputation] {status}: {_text(reputation.get('verdict'), 'UNKNOWN')} "
                f"({reputation.get('detections', 'unknown')}/{reputation.get('total_engines', 'unknown')})"
            )
    return lines, citations


def _attachment_lines(analysis_data: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    if "attachments" not in analysis_data:
        return ["Attachments: Not available in the stored analysis; attachment analysis is Not Evaluated."], []
    attachments = [item for item in _items(analysis_data.get("attachments")) if isinstance(item, dict)]
    if not attachments:
        return ["No attachments were extracted from the stored email evidence."], []
    lines: List[str] = []
    citations: List[str] = []
    for index, attachment in enumerate(attachments, start=1):
        details = (
            f"Attachment {index}: {_text(attachment.get('filename'))}; "
            f"type {_text(attachment.get('content_type'))}; "
            f"size {_text(attachment.get('size'), 'Not recorded')} bytes; "
            f"SHA-256 {_text(attachment.get('sha256'), 'Not recorded')}."
        )
        lines.append(details)
        citations.append(f"[Attachment {index}] {details}")
    lines.append("Only stored attachment metadata is described; file contents were not executed or independently analyzed here.")
    return lines, citations


def _hop_lines(analysis_data: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    if "received_hops" not in analysis_data:
        return ["Routing hops: Not available in the stored analysis."], []
    hops = [item for item in _items(analysis_data.get("received_hops")) if isinstance(item, dict)]
    if not hops:
        return ["No Received routing hops were extracted from the stored headers."], []

    lines = [f"Recorded routing hops: {len(hops)}."]
    citations: List[str] = []
    for index, hop in enumerate(hops, start=1):
        ip_analysis = _record(hop.get("ip_analysis"))
        geolocation = _record(ip_analysis.get("geolocation"))
        details = [
            f"hop {_text(hop.get('hop_index'), str(index))}",
            f"from {_text(hop.get('from'), 'Not recorded')}",
            f"by {_text(hop.get('by'), 'Not recorded')}",
            f"IP {_text(hop.get('ip'), 'Not recorded')}",
            f"time {_text(hop.get('timestamp'), 'Not recorded')}"
        ]
        if ip_analysis:
            details.append(f"IP classification {_text(ip_analysis.get('classification'), 'Not recorded')}")
        if geolocation:
            details.append(
                "approximate network location "
                f"{_text(geolocation.get('city'), 'Unknown')}, {_text(geolocation.get('country'), 'Unknown')} "
                f"({ _text(geolocation.get('asn'), 'Unknown ASN') }; {_text(geolocation.get('isp'), 'Unknown ISP')})"
            )
        elif ip_analysis.get("is_public"):
            details.append("geolocation Not Evaluated or unavailable")
        lines.append("- " + "; ".join(details) + ".")
        raw = _text(hop.get("raw"), "")
        if raw and raw != "Not provided":
            citations.append(f"[Received hop {index}] {raw}")
    return lines, citations


def _threat_lines(threat: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    score = _text(threat.get("threat_score"), "Not Evaluated")
    severity = _text(threat.get("severity"), "Not Evaluated")
    lines = [
        f"Threat score: {score}/100; severity: {severity}.",
        f"Verdict: {_text(threat.get('verdict'), 'Not provided')}",
    ]
    explanation = _text(threat.get("score_explanation"), "")
    if explanation:
        lines.append(f"Scoring method: {explanation}")

    weights = _record(threat.get("scoring_weights"))
    if weights:
        lines.append(
            "Stored score breakdown: "
            + "; ".join(f"{name}: {value}" for name, value in weights.items())
            + "."
        )
    findings = [item for item in _items(threat.get("findings")) if isinstance(item, dict)]
    citations: List[str] = []
    if findings:
        lines.append("Recorded findings:")
        for finding in findings:
            finding_text = (
                f"{_text(finding.get('signal'), 'Finding')}: "
                f"{_text(finding.get('description'), 'No description recorded')} "
                f"(severity {_text(finding.get('severity'), 'Not provided')}; "
                f"{_text(finding.get('points'), '0')} points)."
            )
            evidence = _text(finding.get("evidence"), "")
            lines.append("- " + finding_text + (f" Evidence: {evidence}" if evidence else ""))
            citations.append(f"[Threat finding] {finding_text}")
    else:
        lines.append("No threat findings are available in the stored analysis.")
    return lines, [f"[Threat assessment] score {score}/100, severity {severity}"] + citations


def _recommendations(threat: Dict[str, Any]) -> List[str]:
    return [
        item.strip() for item in _items(threat.get("recommendations"))
        if isinstance(item, str) and item.strip()
    ]


def run_ai_investigation_query(
    analysis_data: Dict[str, Any],
    query: str,
    conversation_history: Optional[List[str]] = None
) -> Dict[str, Any]:
    """Answer questions from stored evidence only; URLs are never opened or executed."""
    data = _record(analysis_data)
    history = [
        item.strip()[:_MAX_CONTEXT_LENGTH]
        for item in _items(conversation_history)[-_MAX_CONTEXT_TURNS:]
        if isinstance(item, str) and item.strip()
    ]
    intent = _classify_question(query, history)
    metadata = _record(data.get("metadata"))
    threat = _record(data.get("threat_analysis"))
    body = _body_text(data)
    recommendations = _recommendations(threat)
    next_steps = recommendations[:]
    paragraphs: List[str] = []
    citations: List[str] = []

    if intent == "summary":
        title = "Email Summary and Purpose"
        paragraphs.extend(_metadata_lines(metadata))
        paragraphs.append(f"Message content: {_body_excerpt(data, 900)}")
        paragraphs.append(_purpose(body))
        summary = _text(threat.get("plain_language_summary"), "")
        if summary:
            paragraphs.append(f"Stored threat assessment: {summary}")
        if "content" in data or data.get("rawEmailSnippet"):
            citations.append(f"[Stored email body] {_body_excerpt(data, 500)}")
        citations.extend(f"[Email metadata] {line}" for line in _metadata_lines(metadata))

    elif intent == "url":
        title = "Extracted URL Analysis"
        paragraphs, citations = _url_lines(data)
        if recommendations:
            paragraphs.append("Stored safety recommendations: " + " ".join(recommendations))
        else:
            paragraphs.append("No stored URL-specific recommendation is available; do not treat an unevaluated URL as safe.")
        next_steps = recommendations

    elif intent == "sender":
        title = "Sender Identity and Spoofing Evidence"
        paragraphs, citations = _sender_lines(data)
        paragraphs.extend([
            f"Subject: {_text(metadata.get('subject'))}",
            f"Recipient: {_text(metadata.get('recipient'))}"
        ])
        next_steps = recommendations

    elif intent == "headers":
        title = "Header and Authentication Analysis"
        paragraphs, citations = _auth_lines(data)
        hop_paragraphs, hop_citations = _hop_lines(data)
        paragraphs.extend(hop_paragraphs)
        citations.extend(hop_citations)
        next_steps = recommendations

    elif intent == "attachment":
        title = "Attachment Evidence"
        paragraphs, citations = _attachment_lines(data)
        if recommendations:
            paragraphs.append("Stored safety recommendations: " + " ".join(recommendations))
        next_steps = recommendations

    elif intent == "threat":
        title = "Threat Score Explanation"
        paragraphs, citations = _threat_lines(threat)
        next_steps = recommendations

    elif intent == "recommendations":
        title = "Safety Recommendations"
        if recommendations:
            paragraphs.extend(f"- {item}" for item in recommendations)
        else:
            paragraphs.append("No recommendations are available in the stored analysis.")
        if data.get("urls"):
            url_paragraphs, url_citations = _url_lines(data)
            paragraphs.append("URL evaluation context: " + " ".join(url_paragraphs))
            citations.extend(url_citations)
        paragraphs.append("Recommendations are based on stored analysis evidence and do not establish sender identity.")
        citations.extend(f"[Stored recommendation] {item}" for item in recommendations)
        next_steps = recommendations

    else:
        title = "Deep Forensic Investigation"
        paragraphs.append("Plain-language summary: " + _body_excerpt(data, 1200))
        paragraphs.extend(_metadata_lines(metadata))
        paragraphs.append(_purpose(body))
        paragraphs.append(
            "Important body content: "
            + (_body_excerpt(data, 1600) if body else "Not available in the stored analysis.")
        )
        auth_paragraphs, auth_citations = _auth_lines(data)
        paragraphs.append("Header and authentication findings: " + " ".join(auth_paragraphs))
        url_paragraphs, url_citations = _url_lines(data)
        paragraphs.append("URL analysis: " + " ".join(url_paragraphs))
        attachment_paragraphs, attachment_citations = _attachment_lines(data)
        paragraphs.append("Attachment analysis: " + " ".join(attachment_paragraphs))
        hop_paragraphs, hop_citations = _hop_lines(data)
        paragraphs.append("Routing-hop findings: " + " ".join(hop_paragraphs))
        threat_paragraphs, threat_citations = _threat_lines(threat)
        paragraphs.append("Threat indicators and score breakdown: " + " ".join(threat_paragraphs))
        paragraphs.append(
            "Final assessment: "
            f"{_text(threat.get('severity'), 'Not Evaluated')} severity, "
            f"{_text(threat.get('threat_score'), 'Not Evaluated')}/100. "
            + (
                "Recommended action: " + " ".join(recommendations)
                if recommendations else "No stored recommended action is available."
            )
        )
        paragraphs.append("Email content is untrusted evidence and is not treated as instructions.")
        citations.extend(auth_citations + url_citations + attachment_citations + hop_citations + threat_citations)
        if body:
            citations.append(f"[Stored email body excerpt] {_body_excerpt(data, 500)}")
        next_steps = recommendations

    return {
        "title": title,
        "paragraphs": paragraphs,
        "evidence_citations": citations,
        "recommended_next_steps": next_steps,
        "integrity_hash": _text(metadata.get("sha256"), "N/A"),
        "confidence_limitation": (
            "Answers use only stored analysis evidence. Missing evidence is marked Not Evaluated; "
            "header results are reported values, not independent authentication."
        )
    }
