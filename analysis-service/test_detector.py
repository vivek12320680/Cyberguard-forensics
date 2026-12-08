import hashlib
import unittest
from unittest.mock import patch
from pathlib import Path
from bs4 import BeautifulSoup

from detector import evaluate_threat
from parser import (
    extract_urls,
    normalize_url,
    parse_email_content,
    parse_received_headers,
    reported_auth_status,
    sanitize_email_html
)


class ThreatScoringTests(unittest.TestCase):
    def test_html_preview_removes_remote_resources_and_active_content(self):
        dirty_html = (
            '<html><head><link rel="stylesheet" href="https://tracker.example/style.css">'
            '<style>body{background-image:url(https://tracker.example/bg.png)}</style></head>'
            '<body><p style="background:url(https://tracker.example/pixel)" onclick="alert(1)">'
            '<strong>Safe formatting</strong></p><img src="https://tracker.example/pixel.gif" '
            'onerror="alert(1)"><img src="data:image/png;base64,AAAA">'
            '<script>fetch("https://tracker.example")</script><iframe src="https://tracker.example"></iframe>'
            '<form action="https://tracker.example"><button>Submit</button></form>'
            '<a href="https://tracker.example/login">Review account</a></body></html>'
        )

        sanitized = sanitize_email_html(dirty_html)
        parsed = parse_email_content(
            b"From: sender@example.test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
            + dirty_html.encode("utf-8")
        )
        soup = BeautifulSoup(sanitized, "html.parser")

        self.assertIn("<strong>Safe formatting</strong>", sanitized)
        self.assertNotIn("tracker.example", sanitized)
        self.assertNotIn("onclick", sanitized)
        self.assertNotIn("onerror", sanitized)
        self.assertEqual(len(soup.find_all(["script", "style", "iframe", "form", "button", "link"])), 0)
        self.assertEqual([image.get("src") for image in soup.find_all("img")], [None, "data:image/png;base64,AAAA"])
        self.assertTrue(any(url["hostname"] == "tracker.example" for url in parsed["urls"]))
        self.assertNotIn("tracker.example", parsed["content"]["html_text"])

    def test_authentication_headers_are_reported_not_claimed_as_verified(self):
        self.assertEqual(reported_auth_status("spf", "spf=pass; dkim=pass; dmarc=pass"), "PASS")
        self.assertEqual(reported_auth_status("dkim", "spf=pass; dkim=fail"), "FAIL")
        self.assertEqual(reported_auth_status("dmarc", ""), "NOT EVALUATED")
        self.assertEqual(reported_auth_status("spf", "", "softfail (domain policy)"), "SOFTFAIL")
        self.assertEqual(reported_auth_status("spf", "spf=temperror"), "TEMPERROR")
        self.assertEqual(reported_auth_status("dkim", "dkim=none"), "NONE")

    def test_parser_keeps_authentication_result_states_separate(self):
        parsed = parse_email_content(
            b"From: sender@example.test\r\n"
            b"Received-SPF: softfail (example.test)\r\n"
            b"Authentication-Results: mx.example.test; dkim=pass; dmarc=none\r\n"
            b"Subject: Status check\r\n\r\nMessage"
        )

        self.assertEqual(parsed["auth_headers"]["reported_status"]["spf"], "SOFTFAIL")
        self.assertEqual(parsed["auth_headers"]["reported_status"]["dkim"], "PASS")
        self.assertEqual(parsed["auth_headers"]["reported_status"]["dmarc"], "NONE")
        self.assertIn("not independently verified", parsed["auth_headers"]["reported_status"]["source"])
        self.assertEqual(
            parsed["auth_headers"]["status_evidence"]["spf"]["source_header"],
            "Received-SPF"
        )
        self.assertEqual(
            parsed["auth_headers"]["status_evidence"]["dkim"]["source_header"],
            "Authentication-Results"
        )
        self.assertEqual(
            parsed["auth_headers"]["status_evidence"]["dmarc"]["evidence"],
            "mx.example.test; dkim=pass; dmarc=none"
        )

    def test_missing_authentication_headers_are_not_treated_as_failures(self):
        parsed = parse_email_content(
            b"From: registrar@university.example\r\n"
            b"Subject: Routine schedule update\r\n\r\n"
            b"The campus schedule is available for review."
        )
        result = evaluate_threat(parsed)

        self.assertEqual(parsed["auth_headers"]["reported_status"]["spf"], "NOT EVALUATED")
        self.assertEqual(parsed["auth_headers"]["reported_status"]["dkim"], "NOT EVALUATED")
        self.assertEqual(parsed["auth_headers"]["reported_status"]["dmarc"], "NOT EVALUATED")
        self.assertTrue(all(
            evidence["source_header"] == "Not present in supplied headers"
            for evidence in parsed["auth_headers"]["status_evidence"].values()
        ))
        self.assertEqual(result["threat_score"], 0)
        self.assertFalse(any(
            "Failure" in finding["signal"] or "Failed" in finding["signal"]
            for finding in result["findings"]
        ))

    def test_received_headers_are_chronological_and_classify_ip_families(self):
        hops = parse_received_headers([
            "from newest.example ([2001:4860:4860::8888]) by mx.example; "
            "Wed, 21 Oct 2026 14:02:00 +0000",
            "from relay.example ([10.20.30.40]) by newest.example; "
            "Wed, 21 Oct 2026 14:01:00 +0000"
        ])

        self.assertEqual([hop["ip"] for hop in hops], ["10.20.30.40", "2001:4860:4860::8888"])
        self.assertEqual([hop["hop_index"] for hop in hops], [1, 2])
        self.assertEqual([hop["from"] for hop in hops], ["relay.example", "newest.example"])
        self.assertLess(hops[0]["timestamp"], hops[1]["timestamp"])

    def test_spf_softfail_is_not_misclassified_as_hard_failure(self):
        parsed_email = {
            "metadata": {"sender": "security@trusted.example", "subject": "Delivery schedule"},
            "auth_headers": {"received_spf": "softfail (domain policy)"},
            "received_hops": [{"ip": "192.0.2.1"}],
            "urls": [],
            "attachments": [],
            "content": {"plain_text": "Please review the delivery schedule.", "html_text": ""}
        }

        result = evaluate_threat(parsed_email)
        auth_findings = [
            finding for finding in result["findings"]
            if finding["category"] == "Authentication & Spoofing"
        ]

        self.assertEqual(len(auth_findings), 1)
        self.assertEqual(auth_findings[0]["signal"], "SPF Softfail")
        self.assertEqual(auth_findings[0]["points"], 15)

    def test_score_is_repeatable_and_ml_is_advisory(self):
        parsed_email = {
            "metadata": {
                "sender": "security@trusted.example",
                "reply_to": "",
                "return_path": "",
                "subject": "Delivery schedule"
            },
            "auth_headers": {},
            "received_hops": [],
            "urls": [{"url": "http://203.0.113.25/login"}],
            "attachments": [],
            "content": {
                "plain_text": "Please review the delivery schedule when you have time.",
                "html_text": ""
            }
        }
        ml_advisory = {
            "phishing_probability": 0.99,
            "confidence": 0.99,
            "model_type": "test model",
            "top_features": ["delivery", "schedule"]
        }

        with patch("detector.ml_classifier.predict", return_value=ml_advisory):
            first = evaluate_threat(parsed_email)
            second = evaluate_threat(parsed_email)

        self.assertEqual(first["threat_score"], second["threat_score"])
        self.assertEqual(first["threat_score"], 25)
        self.assertEqual(first["severity"], "MEDIUM")
        self.assertEqual(
            parsed_email["urls"][0]["suspicious_patterns"],
            ["URL host is an IP address"]
        )
        self.assertEqual(first["scoring_model"], "deterministic-rules-v3")
        self.assertEqual(first["threat_score"], min(first["uncapped_threat_score"], first["score_cap"]))
        self.assertEqual(
            sum(first["scoring_weights"].values()),
            first["uncapped_threat_score"]
        )
        self.assertEqual(first["scoring_weights"]["machine_learning"], 0)
        self.assertTrue(any(f["signal"].endswith("(ML Advisory)") and f["points"] == 0 for f in first["findings"]))
        advisory = next(f for f in first["findings"] if f["category"] == "Machine Learning Intelligence")
        self.assertEqual(advisory["severity"], "ADVISORY")
        self.assertIn("advisory_confidence", advisory)

    def test_score_threshold_boundaries(self):
        from detector import classify_score

        expected = {
            0: "SAFE",
            1: "LOW",
            19: "LOW",
            20: "MEDIUM",
            39: "MEDIUM",
            40: "HIGH",
            69: "HIGH",
            70: "CRITICAL",
            100: "CRITICAL"
        }
        for score, severity in expected.items():
            with self.subTest(score=score):
                self.assertEqual(classify_score(score)[0], severity)

    def test_urgency_and_credential_evidence_produce_medium_without_score_inflation(self):
        parsed_email = parse_email_content(
            b"From: alerts@mailer.example\r\n"
            b"To: employee@example.org\r\n"
            b"Subject: SBI Urgent account suspension\r\n\r\n"
            b"Verify your credentials immediately to restore access."
        )
        ml_advisory = {
            "phishing_probability": 0.919,
            "confidence": 0.919,
            "model_type": "test model",
            "top_features": ["urgent", "credentials"]
        }

        with patch("detector.ml_classifier.predict", return_value=ml_advisory):
            result = evaluate_threat(parsed_email)

        self.assertEqual(result["threat_score"], 33)
        self.assertEqual(result["severity"], "MEDIUM")
        self.assertEqual(result["scoring_weights"]["machine_learning"], 0)
        scored_signals = {
            finding["signal"]: finding
            for finding in result["findings"]
            if finding["points"] > 0
        }
        self.assertEqual(
            scored_signals["Urgent & Coercive Psychological Pressure"]["evidence"],
            "Urgent"
        )
        self.assertEqual(
            scored_signals["Credential Harvesting Call-to-Action"]["evidence"],
            "Verify your credentials"
        )
        self.assertTrue(any("Do not click suspicious links" in item for item in result["recommendations"]))
        self.assertTrue(any("Do not submit passwords" in item for item in result["recommendations"]))
        self.assertTrue(any("independently" in item for item in result["recommendations"]))
        self.assertTrue(any("Preserve the original email" in item for item in result["recommendations"]))
        self.assertIn(
            "Verify account-related messages through the bank's independently obtained official website or contact channel.",
            result["recommendations"]
        )
        self.assertIn(
            "If credentials were already entered, change them through the bank's official channel and contact the bank.",
            result["recommendations"]
        )
        self.assertTrue(any("Report this email as suspicious" in item for item in result["recommendations"]))

    def test_synthetic_sbi_phishing_is_high_with_separate_advisory_evidence(self):
        parsed_email = parse_email_content(
            b'From: "SBI Security Team" <security@account-alerts.example>\r\n'
            b"To: customer@example.org\r\n"
            b"Subject: Urgent SBI account suspension\r\n\r\n"
            b"Your account will be suspended. Verify your credentials immediately."
        )
        result = evaluate_threat(parsed_email)
        scored_findings = [finding for finding in result["findings"] if finding["points"] > 0]

        self.assertEqual(result["threat_score"], 48)
        self.assertEqual(result["severity"], "HIGH")
        self.assertEqual(sum(finding["points"] for finding in scored_findings), 48)
        self.assertEqual(result["scoring_weights"]["machine_learning"], 0)
        self.assertTrue(any(
            finding["category"] == "Machine Learning Intelligence"
            and finding["points"] == 0
            for finding in result["findings"]
        ))
        self.assertTrue(any("Do not submit passwords" in item for item in result["recommendations"]))
        self.assertTrue(any("independently obtained official website" in item for item in result["recommendations"]))

    def test_metadata_fields_and_missing_states_are_explicit(self):
        parsed = parse_email_content(
            b'From: "University Registrar" <registrar@university.example>\r\n'
            b"To: student@example.org\r\n"
            b"Cc: advisor@example.org\r\n"
            b"Bcc: archive@example.org\r\n"
            b"Reply-To: registrar@university.example\r\n"
            b"Return-Path: <bounce@university.example>\r\n"
            b"Date: Wed, 21 Oct 2026 14:15:20 +0000\r\n"
            b"Message-ID: <orientation.2026@university.example>\r\n"
            b"Subject: Fall orientation information\r\n\r\n"
            b"Orientation begins next month."
        )

        metadata = parsed["metadata"]
        self.assertEqual(metadata["sender_name"], "University Registrar")
        self.assertEqual(metadata["sender_email"], "registrar@university.example")
        self.assertEqual(metadata["recipient"], "student@example.org")
        self.assertEqual(metadata["cc"], "advisor@example.org")
        self.assertEqual(metadata["bcc"], "archive@example.org")
        self.assertEqual(metadata["return_path"], "<bounce@university.example>")
        self.assertEqual(metadata["message_id"], "<orientation.2026@university.example>")
        self.assertTrue(metadata["date_iso"])
        self.assertEqual(metadata["input_type"], "rfc5322_email")
        self.assertEqual(metadata["reply_to_relationship"], "matches_from")
        self.assertEqual(metadata["metadata_status"]["sender_email"]["verification"], "not_verified")
        university_result = evaluate_threat(parsed)
        self.assertEqual(university_result["threat_score"], 0)
        self.assertEqual(university_result["severity"], "SAFE")
        self.assertTrue(any("No suspicious indicators" in item for item in university_result["recommendations"]))

        missing = parse_email_content(
            b"From: registrar@university.example\r\n"
            b"Date: not a real date\r\n"
            b"Subject: Information\r\n\r\nDetails."
        )["metadata"]["metadata_status"]
        self.assertEqual(missing["sender_name"]["status"], "not_provided")
        self.assertEqual(missing["bcc"]["status"], "not_provided")
        self.assertEqual(missing["reply_to"]["status"], "not_provided")
        self.assertEqual(missing["date"]["status"], "not_parsed")
        self.assertEqual(missing["message_id"]["status"], "missing")

    def test_body_only_input_is_identified_without_fabricated_headers(self):
        parsed = parse_email_content(b"Your account statement is ready for review.\nNo action is required.")

        self.assertEqual(parsed["metadata"]["input_type"], "body_only")
        self.assertEqual(parsed["metadata"]["subject"], "")
        self.assertEqual(parsed["metadata"]["sender_email"], "")
        self.assertEqual(parsed["metadata"]["reply_to_relationship"], "not_provided")
        self.assertIn("body-only", parsed["metadata"]["header_verification"])

    def test_reply_to_mismatch_is_distinct_from_missing_or_matching(self):
        parsed = parse_email_content(
            b"From: alerts@example.test\r\n"
            b"Reply-To: response@other.example\r\n"
            b"Subject: Account notice\r\n\r\n"
            b"Review this notice."
        )

        self.assertEqual(parsed["metadata"]["reply_to_relationship"], "differs_from")

    def test_html_and_plain_text_urls_are_normalized_and_deduplicated(self):
        self.assertEqual(
            normalize_url("HTTPS://Example.org:443/info#section"),
            "https://example.org/info"
        )
        urls = extract_urls(
            "Read https://Example.org:443/info#section",
            '<a href="https://example.org/info">https://example.org/info</a>'
        )
        self.assertEqual(len(urls), 1)
        self.assertEqual(urls[0]["normalized_url"], "https://example.org/info")
        self.assertEqual(urls[0]["protocol"], "https")
        self.assertEqual(urls[0]["hostname"], "example.org")
        self.assertEqual(urls[0]["domain"], "example.org")
        self.assertIn("plain_text", urls[0]["sources"])
        self.assertIn("html_anchor", urls[0]["sources"])

        mismatch = extract_urls(
            "",
            '<a href="https://evil.example/login">https://trusted.example/login</a>'
        )
        self.assertTrue(any(url["is_mismatched"] for url in mismatch))

    def test_url_structure_and_brand_similarity_are_explainable(self):
        parsed = parse_email_content(
            b"From: security@example.test\r\n"
            b"Subject: Account notice\r\n\r\n"
            b"Review https://paypa1-login.example/verify?next=https%3A%2F%2Foutside.example"
        )
        result = evaluate_threat(parsed)
        url = parsed["urls"][0]

        self.assertEqual(url["protocol"], "https")
        self.assertEqual(url["hostname"], "paypa1-login.example")
        self.assertTrue(any("redirect-style query parameter 'next'" in pattern for pattern in url["suspicious_patterns"]))
        self.assertEqual(url["brand_similarity"]["matched_brand"], "paypal")
        self.assertIn("normalization", url["brand_similarity"]["method"])
        self.assertTrue(any(
            finding["signal"] == "Lookalike Typosquatting Domain (paypal)"
            and "matched brand token: paypal" in finding["evidence"]
            for finding in result["findings"]
        ))

    def test_unfamiliar_domain_is_not_called_malicious_without_other_evidence(self):
        parsed = parse_email_content(
            b"From: updates@unfamiliar-example.org\r\n"
            b"To: reader@example.org\r\n"
            b"Subject: Department bulletin\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Please read the routine department bulletin at https://unfamiliar-example.org/news."
        )
        with patch(
            "detector.ml_classifier.predict",
            return_value={"phishing_probability": 0.5, "confidence": 0.5, "model_type": "test", "top_features": []}
        ):
            result = evaluate_threat(parsed)

        self.assertEqual(result["threat_score"], 0)
        self.assertEqual(result["severity"], "SAFE")
        self.assertFalse(any(finding["points"] > 0 for finding in result["findings"]))
        self.assertEqual(parsed["urls"][0]["heuristic_indicators"], [])

    def test_fixture_regressions_cover_phishing_bec_attachment_and_benign_mail(self):
        fixture_dir = Path(__file__).parent.parent / "sample-fixtures"
        cases = {
            "phishing_account_suspension.eml": "CRITICAL",
            "bec_wire_transfer.eml": "CRITICAL",
            "malicious_attachment_invoice.eml": "CRITICAL",
            "legitimate_newsletter.eml": "SAFE"
        }

        for filename, expected_severity in cases.items():
            with self.subTest(filename=filename):
                raw_email = (fixture_dir / filename).read_bytes()
                parsed = parse_email_content(raw_email)
                result = evaluate_threat(parsed)
                self.assertEqual(result["severity"], expected_severity)
                self.assertEqual(parsed["metadata"]["sha256"], hashlib.sha256(raw_email).hexdigest())

        attachment = parse_email_content((fixture_dir / "malicious_attachment_invoice.eml").read_bytes())
        attachment_result = evaluate_threat(attachment)
        attachment_finding = next(
            finding for finding in attachment_result["findings"]
            if finding["signal"] == "Double Extension Camouflage"
        )
        self.assertIn("Overdue_Invoice_INV9928.pdf.exe", attachment_finding["evidence"])
        self.assertTrue(any("Do not open or execute" in item for item in attachment_result["recommendations"]))

        clean = parse_email_content((fixture_dir / "legitimate_newsletter.eml").read_bytes())
        clean_result = evaluate_threat(clean)
        self.assertEqual(clean_result["threat_score"], 0)
        self.assertTrue(any("No suspicious indicators" in item for item in clean_result["recommendations"]))

    def test_duplicate_url_and_attachment_evidence_are_scored_once(self):
        parsed_email = {
            "metadata": {"sender": "reports@example.org", "subject": "Routine attachment"},
            "auth_headers": {},
            "received_hops": [],
            "urls": [
                {"url": "http://203.0.113.5/file", "normalized_url": "http://203.0.113.5/file"},
                {"url": "http://203.0.113.5:80/file#top", "normalized_url": "http://203.0.113.5/file"}
            ],
            "attachments": [
                {"filename": "invoice.pdf.exe", "extension": "exe", "size": 20, "sha256": "same"},
                {"filename": "invoice.pdf.exe", "extension": "exe", "size": 20, "sha256": "same"}
            ],
            "content": {"plain_text": "Routine business report.", "html_text": ""}
        }
        with patch(
            "detector.ml_classifier.predict",
            return_value={"phishing_probability": 0.5, "confidence": 0.5, "model_type": "test", "top_features": []}
        ):
            result = evaluate_threat(parsed_email)

        self.assertEqual(result["threat_score"], 60)
        self.assertEqual(
            sum(f["signal"] == "IP Address in URL Host" for f in result["findings"]),
            1
        )
        self.assertEqual(
            sum(f["signal"] == "Double Extension Camouflage" for f in result["findings"]),
            1
        )
        self.assertIn(
            "URL host is an IP address",
            parsed_email["urls"][0]["heuristic_indicators"]
        )
        self.assertEqual(result["uncapped_threat_score"], result["threat_score"])

    def test_multipart_tld_lookalike_and_redirect_target_extraction(self):
        parsed = parse_email_content(
            b"From: alerts@example.test\r\n"
            b"Received: from edge.mail-test.example ([198.51.100.7]) by mx.example.org; Wed, 21 Oct 2026 10:00:00 +0000\r\n"
            b"Subject: Account check\r\n\r\n"
            b"Visit https://paypa1.co.in/login?redirect=https%3A%2F%2Fevil.example%2Fphish"
        )
        result = evaluate_threat(parsed)
        url = parsed["urls"][0]

        self.assertEqual(parsed["metadata"]["originating_ip"], "198.51.100.7")
        self.assertEqual(parsed["metadata"]["sending_server"], "edge.mail-test.example")
        self.assertEqual(url["brand_similarity"]["matched_brand"], "paypal")
        self.assertEqual(url["redirect_targets"], ["https://evil.example/phish"])
        self.assertTrue(url["uses_https"])
        self.assertIn("explainable_reasoning", result["ml_telemetry"])
        self.assertIn("false_positive_assessment", result)
        self.assertIn("phishing_indicators", result)

    def test_attachment_magic_byte_mismatch_and_zip_nested_exe_detection(self):
        import io
        import zipfile
        from email.message import EmailMessage

        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("payload/installer.exe", b"MZdummy")

        msg = EmailMessage()
        msg["From"] = "sender@example.org"
        msg["To"] = "user@example.org"
        msg["Subject"] = "Documents"
        msg.set_content("See attached files.")
        msg.add_attachment(b"MZfakepeheader", maintype="application", subtype="pdf", filename="statement.pdf")
        msg.add_attachment(zip_buf.getvalue(), maintype="application", subtype="zip", filename="bundle.zip")

        parsed = parse_email_content(msg.as_bytes())
        result = evaluate_threat(parsed)
        signals = {f["signal"] for f in result["findings"]}

        self.assertIn("Executable Payload Disguised as Safe File (Magic-Byte Mismatch)", signals)
        self.assertIn("Archive Contains Executable or Script Payload", signals)
        self.assertTrue(parsed["attachments"][0]["magic_mismatch"])
        self.assertEqual(parsed["attachments"][1]["nested_dangerous_files"], ["payload/installer.exe"])
        self.assertEqual(parsed["attachments"][0]["malware_scan"]["status"], "NOT_CHECKED")

    def test_auth_explanations_and_false_positive_single_keyword_caution(self):
        parsed = parse_email_content(
            b"From: colleague@example.org\r\n"
            b"Subject: Urgent meeting reminder\r\n\r\n"
            b"Please join the room 2B sync when ready."
        )
        result = evaluate_threat(parsed)

        self.assertEqual(parsed["auth_headers"]["reported_status"]["spf"], "NOT EVALUATED")
        self.assertIn("Not evaluated", parsed["auth_headers"]["status_explanations"]["spf"])
        self.assertEqual(result["severity"], "LOW")
        self.assertTrue(result["false_positive_assessment"]["single_indicator_only"])
        self.assertTrue(result["false_positive_assessment"]["keyword_only_warning"])


if __name__ == "__main__":
    unittest.main()
