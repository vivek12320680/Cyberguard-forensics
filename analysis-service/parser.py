import email
from email import policy
from email.parser import BytesParser, Parser
import hashlib
import io
import ipaddress
import re
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit
import zipfile
from bs4 import BeautifulSoup
from typing import Dict, Any, List, Tuple
import email.utils

# Known legitimate Email Service Provider (ESP) and marketing click-tracking domains
ESP_DOMAINS = {
    "sendgrid.net", "sendgrid.com", "ct.sendgrid.net",
    "mailchimp.com", "mandrillapp.com", "list-manage.com", "mcsv.net",
    "mailgun.org", "mailgun.net",
    "hubspot.com", "hubspotlinks.com", "hs-sites.com", "hubspotemail.net",
    "marketo.com", "mktomail.com",
    "amazonses.com", "awstrack.me",
    "salesforce.com", "pardot.com",
    "braze.com", "appboy.com",
    "customeriomail.com", "customer.io",
    "constantcontact.com", "r20.rs6.net",
    "campaignmonitor.com", "createsend.com",
    "brevo.com", "sendinblue.com",
    "sparkpostmail.com", "spgo.io",
    "klaviyo.com", "klclick.com",
    "linkedin.com", "lnkd.in",
    "google.com", "youtube.com", "googleusercontent.com",
    "microsoft.com", "office.com"
}

SAFE_EMAIL_HTML_TAGS = {
    "a", "abbr", "b", "blockquote", "br", "caption", "code", "col", "colgroup",
    "dd", "div", "dl", "dt", "em", "h1", "h2", "h3", "h4", "h5", "h6",
    "hr", "i", "img", "li", "ol", "p", "pre", "s", "small", "span", "strong",
    "sub", "sup", "table", "tbody", "td", "tfoot", "th", "thead", "tr", "u", "ul"
}
SAFE_EMAIL_HTML_ATTRIBUTES = {"alt", "align", "colspan", "height", "rowspan", "title", "width"}
SAFE_DATA_IMAGE = re.compile(r"^data:image/(?:png|jpeg|gif|webp);base64,[a-zA-Z0-9+/]+=*$", re.IGNORECASE)


def sanitize_email_html(html: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    for node in soup(["script", "style", "iframe", "frame", "object", "embed", "form", "input",
                      "button", "link", "meta", "base", "video", "audio", "source", "track"]):
        node.decompose()

    for tag in list(soup.find_all(True)):
        if tag.name not in SAFE_EMAIL_HTML_TAGS:
            tag.unwrap()
            continue

        for attribute in list(tag.attrs):
            if attribute not in SAFE_EMAIL_HTML_ATTRIBUTES and attribute != "src":
                del tag[attribute]
                continue
            if attribute in {"width", "height", "colspan", "rowspan"}:
                value = str(tag.get(attribute, ""))
                if not value.isdigit() or int(value) > 2000:
                    del tag[attribute]
            elif attribute == "align" and str(tag.get(attribute, "")).lower() not in {
                "left", "center", "right", "justify"
            }:
                del tag[attribute]

        if tag.name == "img":
            source = str(tag.get("src", ""))
            if not SAFE_DATA_IMAGE.fullmatch(source):
                tag.attrs.pop("src", None)
        else:
            tag.attrs.pop("src", None)

    return str(soup)


def is_esp_domain(host: str) -> bool:
    host = host.lower()
    for esp in ESP_DOMAINS:
        if host == esp or host.endswith("." + esp):
            return True
    return False

def is_same_site_domain(left: str, right: str) -> bool:
    return (
        left == right
        or left.endswith("." + right)
        or right.endswith("." + left)
    )

def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def compute_md5(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()

def normalize_url(url: str) -> str:
    value = url.strip()
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return value

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not hostname:
        return value

    try:
        hostname = hostname.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        hostname = hostname.lower().rstrip(".")

    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"

    userinfo = parsed.netloc.rsplit("@", 1)[0] if "@" in parsed.netloc else ""
    netloc = f"{userinfo}@{hostname}" if userinfo else hostname
    if port and not (scheme == "http" and port == 80) and not (scheme == "https" and port == 443):
        netloc = f"{netloc}:{port}"

    return urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))

def url_hostname(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""

def decode_punycode_hostname(hostname: str) -> str:
    if not hostname:
        return ""
    if "xn--" not in hostname.lower():
        return hostname
    try:
        return hostname.encode("ascii").decode("idna")
    except UnicodeError:
        return hostname


def url_details(url: str) -> Dict[str, Any]:
    try:
        parsed = urlsplit(url)
        hostname = (parsed.hostname or "").lower().rstrip(".")
        decoded_hostname = decode_punycode_hostname(hostname)
        patterns = []
        redirect_targets: List[str] = []
        if parsed.username or parsed.password:
            patterns.append("URL authority contains user information before the hostname")
        try:
            if parsed.port and parsed.port not in {80, 443}:
                patterns.append(f"URL uses non-default port {parsed.port}")
        except ValueError:
            patterns.append("URL contains an invalid port")

        redirect_parameters = {
            "continue", "dest", "destination", "next", "redirect", "redirect_uri",
            "redirect_url", "return", "return_to", "target", "url"
        }
        for key, value in parse_qsl(parsed.query, keep_blank_values=True):
            if key.casefold() in redirect_parameters:
                patterns.append(f"URL contains redirect-style query parameter '{key}'")
                decoded_val = unquote(value or "").strip()
                if re.match(r"^https?://", decoded_val, re.IGNORECASE) and decoded_val not in redirect_targets:
                    redirect_targets.append(decoded_val)

        if any(segment.casefold() in {"redirect", "redirect.php", "out", "away"} for segment in parsed.path.split("/")):
            patterns.append("URL path contains a redirect-style endpoint name")

        return {
            "protocol": parsed.scheme.lower() or "",
            "hostname": hostname,
            "decoded_hostname": decoded_hostname,
            "domain": hostname,
            "uses_https": parsed.scheme.lower() == "https",
            "redirect_targets": redirect_targets,
            "suspicious_patterns": patterns
        }
    except ValueError:
        return {
            "protocol": "",
            "hostname": "",
            "decoded_hostname": "",
            "domain": "",
            "uses_https": False,
            "redirect_targets": [],
            "suspicious_patterns": []
        }

def extract_urls(text: str, html: str) -> List[Dict[str, Any]]:
    urls: List[Dict[str, Any]] = []
    seen: Dict[str, Dict[str, Any]] = {}

    def add_url(
        raw_url: str,
        source: str,
        display_text: str,
        is_mismatched: bool = False,
        is_esp_redirect: bool = False
    ) -> None:
        normalized_url = normalize_url(raw_url)
        existing = seen.get(normalized_url)
        if existing:
            if source not in existing["sources"]:
                existing["sources"].append(source)
            existing["is_mismatched"] = existing["is_mismatched"] or is_mismatched
            if source == "html_anchor":
                existing["display_text"] = display_text
                existing["is_esp_redirect"] = is_esp_redirect
            return

        entry = {
            "url": raw_url,
            "normalized_url": normalized_url,
            **url_details(normalized_url),
            "source": source,
            "sources": [source],
            "display_text": display_text,
            "is_mismatched": is_mismatched,
            "is_esp_redirect": is_esp_redirect,
            "heuristic_indicators": [],
            "brand_similarity": None
        }
        seen[normalized_url] = entry
        urls.append(entry)
    
    # Extract from plain text
    url_pattern = re.compile(
        r'https?://(?:[a-zA-Z0-9-._~:/?#\[\]@!$&\'()*+,;=]|%[0-9a-fA-F]{2})+',
        re.IGNORECASE
    )
    for match in url_pattern.finditer(text or ""):
        raw_url = match.group(0).rstrip(".,;:!?)]}")
        add_url(raw_url, "plain_text", raw_url)
            
    # Extract from HTML anchors
    if html:
        soup = BeautifulSoup(html, "html.parser")
        for anchor in soup.find_all("a", href=True):
            href = anchor["href"].strip()
            if not re.match(r"^https?://", href, re.IGNORECASE):
                continue

            display_text = anchor.get_text(strip=True) or href
            href_host = url_hostname(href)
            is_esp = is_esp_domain(href_host)
            is_mismatched = False

            if re.match(r"^https?://", display_text, re.IGNORECASE):
                display_host = url_hostname(display_text)
                same_base_domain = (
                    display_host
                    and href_host
                    and is_same_site_domain(display_host, href_host)
                )
                if display_host and href_host and not is_esp and not same_base_domain:
                    is_mismatched = True

            add_url(href, "html_anchor", display_text, is_mismatched, is_esp)
            
    return urls

def parse_received_headers(received_headers: List[str]) -> List[Dict[str, Any]]:
    hops = []

    def find_ip(header_value: str) -> str:
        candidates = []
        for bracketed in re.findall(r"\[([^\]]+)\]", header_value):
            candidate = re.sub(r"^IPv6:", "", bracketed.strip(), flags=re.IGNORECASE)
            candidates.append(candidate)
        candidates.extend(re.findall(
            r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])",
            header_value
        ))
        candidates.extend(re.findall(
            r"(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Fa-f0-9:])",
            header_value
        ))
        for candidate in candidates:
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
        return ""

    # RFC trace fields are prepended by each receiving server; reverse them to
    # present the observed route from its oldest listed hop to its newest.
    for idx, header in enumerate(reversed(received_headers)):
        hop_info: Dict[str, Any] = {
            "hop_index": idx + 1,
            "raw": header.strip().replace('\r', ' ').replace('\n', ' '),
            "from": None,
            "by": None,
            "with": None,
            "ip": None,
            "timestamp": None
        }
        
        # Extract from
        from_match = re.search(r'from\s+([^\s;]+)', header, re.IGNORECASE)
        if from_match:
            hop_info["from"] = from_match.group(1)
            
        # Extract by
        by_match = re.search(r'by\s+([^\s;]+)', header, re.IGNORECASE)
        if by_match:
            hop_info["by"] = by_match.group(1)
            
        # Extract with
        with_match = re.search(r'with\s+([^\s;]+)', header, re.IGNORECASE)
        if with_match:
            hop_info["with"] = with_match.group(1)
            
        # Extract IP
        ip = find_ip(header)
        if ip:
            hop_info["ip"] = ip
            
        # Extract timestamp
        if ';' in header:
            date_part = header.split(';')[-1].strip()
            try:
                parsed_date = email.utils.parsedate_to_datetime(date_part)
                hop_info["timestamp"] = parsed_date.isoformat()
            except (TypeError, ValueError, OverflowError):
                hop_info["timestamp"] = date_part
                
        hops.append(hop_info)
        
    return hops

def reported_auth_status(protocol: str, authentication_results: str, received_spf: str = "") -> str:
    allowed = "pass|fail|softfail|neutral|none|temperror|permerror"
    match = re.search(
        rf"(?:^|[\s;]){re.escape(protocol)}\s*=\s*({allowed})(?=[\s;]|$)",
        authentication_results,
        re.IGNORECASE
    )
    if match:
        return match.group(1).upper()

    if protocol == "spf":
        match = re.match(rf"\s*({allowed})(?=[\s;]|$)", received_spf, re.IGNORECASE)
        if match:
            return match.group(1).upper()

    return "NOT EVALUATED"

ARCHIVE_DANGEROUS_EXTENSIONS = {
    "exe", "scr", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf",
    "wsh", "hta", "cpl", "iso", "img", "vhd", "dll", "msi", "lnk"
}


def inspect_attachment_bytes(
    filename: str,
    content_type: str,
    extension: str,
    payload: bytes
) -> Dict[str, Any]:
    suspicious_indicators: List[str] = []
    magic_type = "Unknown / Unclassified"
    magic_mismatch = False
    nested_dangerous_files: List[str] = []
    html_smuggling_indicators: List[str] = []

    head = payload[:16]
    ext_lower = (extension or "").lower()
    is_pe_executable = head.startswith(b"MZ")
    is_elf_executable = head.startswith(b"\x7fELF")
    is_pdf = head.startswith(b"%PDF-")
    is_zip = head.startswith((b"PK\x03\x04", b"PK\x05\x06"))
    is_ole_office = head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")

    if is_pe_executable:
        magic_type = "Windows PE Executable (MZ)"
        if ext_lower not in {"exe", "dll", "scr", "cpl", "msi"}:
            magic_mismatch = True
            suspicious_indicators.append(
                f"File header is a Windows PE executable (MZ), contradicting '.{ext_lower or 'none'}' extension"
            )
    elif is_elf_executable:
        magic_type = "ELF Binary Executable"
        magic_mismatch = True
        suspicious_indicators.append("File header is an ELF executable binary")
    elif is_pdf:
        magic_type = "PDF Document (%PDF)"
    elif is_zip:
        magic_type = "ZIP / OOXML Container (PK)"
        if ext_lower in {"zip", "jar"}:
            try:
                with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                    for member_name in archive.namelist()[:100]:
                        member_ext = member_name.rsplit(".", 1)[-1].lower() if "." in member_name else ""
                        if member_ext in ARCHIVE_DANGEROUS_EXTENSIONS:
                            nested_dangerous_files.append(member_name)
                    if nested_dangerous_files:
                        suspicious_indicators.append(
                            f"Archive contains executable/script entries: {', '.join(nested_dangerous_files[:5])}"
                        )
            except (zipfile.BadZipFile, RuntimeError, OSError):
                suspicious_indicators.append("ZIP container could not be parsed cleanly (corrupted or malformed archive)")
    elif is_ole_office:
        magic_type = "OLE2 Office Compound Document"
    elif head.startswith(b"#!"):
        magic_type = "Script Shebang (#!)"
        if ext_lower not in {"sh", "py", "pl", "rb"}:
            magic_mismatch = True
            suspicious_indicators.append("File begins with script shebang despite non-script extension")

    if ext_lower in {"html", "htm", "svg"} or (content_type or "").lower() in {"text/html", "image/svg+xml"}:
        magic_type = "HTML / SVG Document"
        sample_text = payload[:32768].decode("utf-8", errors="replace")
        for label, pattern in (
            ("Embedded <script> tag", r"<script\b"),
            ("Base64 atob() decoding", r"\batob\s*\("),
            ("Dynamic Blob() construction", r"\bnew\s+Blob\s*\("),
            ("Object URL download trigger", r"URL\.createObjectURL"),
            ("Auto-redirect window.location", r"window\.location")
        ):
            if re.search(pattern, sample_text, re.IGNORECASE):
                html_smuggling_indicators.append(label)
        if html_smuggling_indicators:
            suspicious_indicators.append(
                f"Potential HTML smuggling constructs: {', '.join(html_smuggling_indicators)}"
            )

    if re.search(r"\.[a-zA-Z0-9]{2,4}\.(exe|scr|bat|vbs|js|ps1|hta)$", filename, re.IGNORECASE):
        suspicious_indicators.append("Double extension masquerading as a benign document")

    return {
        "magic_type": magic_type,
        "magic_mismatch": magic_mismatch,
        "nested_dangerous_files": nested_dangerous_files,
        "html_smuggling_indicators": html_smuggling_indicators,
        "suspicious_indicators": suspicious_indicators,
        "malware_scan": {
            "provider": "VirusTotal v3",
            "status": "NOT_CHECKED",
            "checked": False,
            "verdict": "UNKNOWN",
            "detections": 0,
            "total_engines": 0,
            "notice": "Malware hash scan was not performed locally; configure VIRUSTOTAL_API_KEY on the server to enable hash lookup."
        }
    }


def explain_auth_status(
    protocol: str,
    status: str,
    input_type: str,
    source_header: str,
    evidence: str,
    dkim_sig_present: bool = False
) -> str:
    upper_status = (status or "NOT EVALUATED").upper()
    proto_name = protocol.upper()
    if input_type == "body_only":
        return f"Not evaluated: input contains body text only without RFC 5322 headers, so {proto_name} cannot be assessed."
    if upper_status in {"NOT EVALUATED", "NOT_RECORDED"}:
        if protocol == "dkim" and dkim_sig_present:
            return (
                "Not evaluated: a DKIM-Signature header is present, but no receiving-server Authentication-Results "
                "verdict was supplied, and this offline analyzer does not perform live DNS cryptographic key verification."
            )
        return (
            f"Not evaluated: no {proto_name} result was recorded in Authentication-Results or Received-SPF headers "
            "(headers may have been stripped during forwarding or webmail DOM extraction). Missing results are not PASS or FAIL."
        )
    if upper_status == "PASS":
        return f"Reported PASS in {source_header} ({evidence}). Note: header-reported value only; not independently verified via DNS."
    if upper_status == "FAIL":
        return f"Reported FAIL in {source_header} ({evidence}). The receiving server recorded an authentication failure."
    if upper_status == "SOFTFAIL":
        return f"Reported SOFTFAIL in {source_header} ({evidence}). Sending host was not authorized under strict policy."
    if upper_status == "NONE":
        return f"Reported NONE in {source_header} ({evidence}). No {proto_name} policy or signature applied at evaluation time."
    return f"Reported {upper_status} in {source_header} ({evidence})."


def parse_email_content(raw_bytes: bytes) -> Dict[str, Any]:
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    except Exception:
        # Fallback to string parser
        raw_str = raw_bytes.decode('utf-8', errors='replace')
        msg = Parser(policy=policy.default).parsestr(raw_str)

    headers: Dict[str, Any] = {}
    received_headers = []
    
    for k, v in msg.items():
        if k.lower() == 'received':
            received_headers.append(str(v))
        else:
            if k in headers:
                if isinstance(headers[k], list):
                    headers[k].append(str(v))
                else:
                    headers[k] = [headers[k], str(v)]
            else:
                headers[k] = str(v)

    def header_value(name: str) -> str:
        values = msg.get_all(name, [])
        return ", ".join(str(value) for value in values).strip()

    def field_status(
        value: str,
        required: bool = False,
        parsed: bool = True
    ) -> Dict[str, str]:
        if not value:
            status = "missing" if required else "not_provided"
        elif not parsed:
            status = "not_parsed"
        else:
            status = "present"
        return {"status": status, "verification": "not_verified"}

    def address_values(name: str) -> Tuple[str, List[Dict[str, str]]]:
        raw_values = msg.get_all(name, [])
        raw_value = ", ".join(str(value) for value in raw_values).strip()
        parsed_values = email.utils.getaddresses([str(value) for value in raw_values])
        addresses = [
            {"display_name": display_name.strip(), "email": address.strip()}
            for display_name, address in parsed_values
            if display_name.strip() or address.strip()
        ]
        return raw_value, addresses

    sender, from_addresses = address_values("From")
    recipient, to_addresses = address_values("To")
    cc, cc_addresses = address_values("Cc")
    bcc, bcc_addresses = address_values("Bcc")
    reply_to, reply_to_addresses = address_values("Reply-To")
    subject = header_value("Subject")
    date_str = header_value("Date")
    message_id = header_value("Message-ID")
    return_path = header_value("Return-Path")
    in_reply_to = header_value("In-Reply-To")
    references = header_value("References")
    thread_topic = header_value("Thread-Topic")
    x_originating_ip = header_value("X-Originating-IP").strip("[]() ")
    x_mailer = header_value("X-Mailer") or header_value("User-Agent")

    sender_name = from_addresses[0]["display_name"] if from_addresses else ""
    sender_email = from_addresses[0]["email"] if from_addresses else ""
    reply_to_relationship = "not_provided"
    if reply_to:
        reply_to_emails = [address["email"].casefold() for address in reply_to_addresses if address["email"]]
        if sender_email and reply_to_emails:
            reply_to_relationship = (
                "matches_from"
                if all(address == sender_email.casefold() for address in reply_to_emails)
                else "differs_from"
            )
        else:
            reply_to_relationship = "not_comparable"

    is_gmail_dom = header_value("X-CyberGuard-Source").lower() == "gmail_dom_scan"
    input_type = "gmail_dom_scan" if is_gmail_dom else ("rfc5322_email" if msg.keys() else "body_only")
    metadata_status = {
        "sender_name": field_status(sender_name, required=not bool(sender), parsed=bool(sender_name)),
        "sender_email": field_status(sender, required=True, parsed=bool(sender_email)),
        "recipient": field_status(recipient, required=True, parsed=bool(to_addresses)),
        "cc": field_status(cc, parsed=bool(cc_addresses)),
        "bcc": field_status(bcc, parsed=bool(bcc_addresses)),
        "reply_to": field_status(reply_to, parsed=bool(reply_to_addresses)),
        "return_path": field_status(return_path),
        "date": field_status(date_str, required=True),
        "message_id": field_status(message_id, required=True),
        "subject": field_status(header_value("Subject"), required=True)
    }

    date_iso = ""
    if date_str:
        try:
            parsed_date = email.utils.parsedate_to_datetime(date_str)
            if parsed_date is None:
                metadata_status["date"]["status"] = "not_parsed"
            else:
                date_iso = parsed_date.isoformat()
        except (TypeError, ValueError, OverflowError):
            metadata_status["date"]["status"] = "not_parsed"
    
    # Body extraction
    plain_body = ""
    html_body = ""
    attachments: List[Dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition", ""))
            
            if "attachment" in content_disposition or part.get_filename():
                filename = part.get_filename() or f"attachment_{len(attachments) + 1}.bin"
                payload = part.get_payload(decode=True) or b""
                ext = filename.split('.')[-1].lower() if '.' in filename else ""
                byte_inspection = inspect_attachment_bytes(filename, content_type, ext, payload)
                attachments.append({
                    "filename": filename,
                    "content_type": content_type,
                    "size": len(payload),
                    "sha256": compute_sha256(payload),
                    "md5": compute_md5(payload),
                    "extension": ext,
                    **byte_inspection
                })
            elif content_type == "text/plain" and not plain_body:
                payload = part.get_payload(decode=True)
                if payload:
                    plain_body = payload.decode(part.get_content_charset() or 'utf-8', errors='replace')
            elif content_type == "text/html" and not html_body:
                payload = part.get_payload(decode=True)
                if payload:
                    html_body = payload.decode(part.get_content_charset() or 'utf-8', errors='replace')
    else:
        content_type = msg.get_content_type()
        payload = msg.get_payload(decode=True) or b""
        charset = msg.get_content_charset() or 'utf-8'
        decoded = payload.decode(charset, errors='replace')
        if content_type == "text/html":
            html_body = decoded
            plain_body = BeautifulSoup(decoded, "html.parser").get_text(separator="\n")
        else:
            plain_body = decoded

    sanitized_html_body = sanitize_email_html(html_body) if html_body else ""
    if not plain_body and sanitized_html_body:
        plain_body = BeautifulSoup(sanitized_html_body, "html.parser").get_text(separator="\n")

    urls = extract_urls(plain_body, html_body)
    hops = parse_received_headers(received_headers)

    # Auth headers
    auth_results_values = [str(value) for value in msg.get_all("Authentication-Results", [])]
    received_spf_values = [str(value) for value in msg.get_all("Received-SPF", [])]
    dkim_signatures = [str(value) for value in msg.get_all("DKIM-Signature", [])]
    auth_results = "\n".join(auth_results_values)
    received_spf = "\n".join(received_spf_values)
    dkim_sig = "\n".join(dkim_signatures)
    arc_results = str(msg.get("ARC-Authentication-Results", ""))
    auth_status = {
        "spf": reported_auth_status("spf", auth_results, received_spf),
        "dkim": reported_auth_status("dkim", auth_results),
        "dmarc": reported_auth_status("dmarc", auth_results),
        "source": "message headers; results are reported, not independently verified"
    }
    auth_status_evidence: Dict[str, Dict[str, str]] = {}
    for protocol in ("spf", "dkim", "dmarc"):
        evidence = next(
            (
                value for value in auth_results_values
                if re.search(
                    rf"(?:^|[\s;]){protocol}\s*=\s*(?:pass|fail|softfail|neutral|none|temperror|permerror)(?=[\s;]|$)",
                    value,
                    re.IGNORECASE
                )
            ),
            ""
        )
        source_header = "Authentication-Results" if evidence else ""
        if protocol == "spf" and not evidence:
            evidence = next(
                (
                    value for value in received_spf_values
                    if re.match(
                        r"\s*(?:pass|fail|softfail|neutral|none|temperror|permerror)(?=[\s;]|$)",
                        value,
                        re.IGNORECASE
                    )
                ),
                ""
            )
            if evidence:
                source_header = "Received-SPF"
        auth_status_evidence[protocol] = {
            "source_header": source_header or "Not present in supplied headers",
            "evidence": evidence or "No result header supplied; this protocol was not evaluated."
        }

    auth_status_explanations = {
        protocol: explain_auth_status(
            protocol,
            auth_status[protocol],
            input_type,
            auth_status_evidence[protocol]["source_header"],
            auth_status_evidence[protocol]["evidence"],
            dkim_sig_present=bool(dkim_sig)
        )
        for protocol in ("spf", "dkim", "dmarc")
    }

    originating_ip = ""
    originating_ip_source = "Not recorded in supplied headers"
    sending_server = ""
    for hop in hops:
        if not sending_server and (hop.get("from") or hop.get("by")):
            sending_server = hop.get("from") or hop.get("by") or ""
        if not originating_ip and hop.get("ip"):
            originating_ip = hop["ip"]
            originating_ip_source = f"Earliest Received hop (#{hop.get('hop_index', 1)})"
            break
    if not originating_ip and x_originating_ip:
        try:
            originating_ip = str(ipaddress.ip_address(x_originating_ip))
            originating_ip_source = "X-Originating-IP header"
        except ValueError:
            originating_ip = ""

    return {
        "metadata": {
            "sender": sender,
            "sender_name": sender_name,
            "sender_email": sender_email,
            "recipient": recipient,
            "cc": cc,
            "bcc": bcc,
            "subject": subject,
            "date": date_str,
            "date_iso": date_iso,
            "message_id": message_id,
            "in_reply_to": in_reply_to,
            "references": references,
            "thread_topic": thread_topic,
            "x_mailer": x_mailer,
            "originating_ip": originating_ip,
            "originating_ip_source": originating_ip_source,
            "sending_server": sending_server,
            "reply_to": reply_to,
            "reply_to_relationship": reply_to_relationship,
            "return_path": return_path,
            "input_type": input_type,
            "metadata_status": metadata_status,
            "header_verification": (
                "No RFC 5322 headers were present; this input was parsed as body-only text."
                if input_type == "body_only"
                else (
                    "Extracted from Gmail web page DOM. Gmail hides Received hops, Return-Path, Message-ID, and Authentication-Results in the web view; upload the downloaded .eml from Gmail for complete header forensics."
                    if input_type == "gmail_dom_scan"
                    else "Header values are extracted from the submitted message and are not independently verified."
                )
            ),
            "size_bytes": len(raw_bytes),
            "sha256": compute_sha256(raw_bytes),
            "md5": compute_md5(raw_bytes)
        },
        "headers": headers,
        "received_hops": hops,
        "auth_headers": {
            "authentication_results": auth_results,
            "received_spf": received_spf,
            "dkim_signature": bool(dkim_sig),
            "dkim_header": dkim_sig,
            "arc_results": arc_results,
            "reported_status": auth_status,
            "status_evidence": auth_status_evidence,
            "status_explanations": auth_status_explanations
        },
        "content": {
            "plain_text": plain_body,
            "html_text": sanitized_html_body,
            "plain_snippet": plain_body[:400] if plain_body else "",
            "has_html": bool(html_body)
        },
        "urls": urls,
        "attachments": attachments
    }
