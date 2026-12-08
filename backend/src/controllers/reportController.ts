import { Response } from 'express';
import PDFDocument from 'pdfkit';
import { AuthRequest } from '../middleware/auth';
import { Analysis } from '../models/Analysis';
import { AuditLog } from '../models/AuditLog';
import { normalizeThreatAssessment } from '../utils/threatAssessment';

const describeMetadataField = (
  value: string | undefined,
  status: string | undefined
): string => {
  if (value) return value;
  if (status === 'missing' || status === 'not_provided') return 'Not provided';
  if (status === 'not_parsed') return 'Present in the message but not parsed';
  return 'Not recorded in this analysis';
};

export const generateForensicReportPdf = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const analysisId = req.params.id;
    const analysis = await Analysis.findById(analysisId);

    if (!analysis) {
      res.status(404).json({ error: 'Analysis record not found' });
      return;
    }

    // IDOR Protection: Regular users can only export their own reports
    const userRole = req.user?.role?.toLowerCase();
    if (userRole === 'user' && analysis.userId.toString() !== req.user?._id.toString()) {
      res.status(403).json({ error: 'Access denied: You do not have permission to export this report.' });
      return;
    }

    const assessment: any = normalizeThreatAssessment(analysis.threat_analysis, {
      ...analysis.metadata,
      plain_text: analysis.content?.plain_text
    });
    const metadataStatus = analysis.metadata.metadata_status || {};
    const replyToRelationship = analysis.metadata.reply_to_relationship === 'matches_from'
      ? 'matches the From address'
      : analysis.metadata.reply_to_relationship === 'differs_from'
        ? 'differs from the From address'
        : analysis.metadata.reply_to_relationship === 'not_comparable'
          ? 'could not be compared with the From address'
          : 'not provided';
    const senderHeader = analysis.metadata.sender || '';
    const senderName = analysis.metadata.sender_name
      || senderHeader.replace(/<[^>]*>/, '').replace(/^["']|["']$/g, '').trim();
    const senderEmail = analysis.metadata.sender_email
      || senderHeader.match(/<([^>]+)>/)?.[1]
      || senderHeader;
    const receivedHops = analysis.received_hops || [];
    const earliestHop = receivedHops[0] || {};
    const senderIp = analysis.metadata.originating_ip || earliestHop.ip || 'Not recorded in supplied headers';
    const sendingServer = analysis.metadata.sending_server || earliestHop.from || earliestHop.by || 'Not recorded in supplied headers';

    const doc = new PDFDocument({ margin: 40, size: 'A4' });

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="Forensic_Report_${analysis.metadata.sha256.substring(0, 10)}.pdf"`
    );

    doc.pipe(res);

    const sectionTitle = (title: string) => {
      doc
        .fontSize(11.5)
        .font('Helvetica-Bold')
        .fillColor('#0F172A')
        .text(title)
        .moveDown(0.35);
    };

    // Header Banner
    doc
      .fillColor('#0F172A')
      .fontSize(17)
      .font('Helvetica-Bold')
      .text('OFFICIAL DIGITAL FORENSIC INTELLIGENCE REPORT', { align: 'center' });

    doc
      .fontSize(9.5)
      .font('Helvetica')
      .fillColor('#64748B')
      .text('CyberGuard Forensics • AI-Assisted Email Threat & Evidence Investigation Dossier', { align: 'center' })
      .moveDown(0.7);

    doc.strokeColor('#E2E8F0').lineWidth(1).moveTo(40, doc.y).lineTo(555, doc.y).stroke();
    doc.moveDown(0.9);

    // 1. EXECUTIVE THREAT SUMMARY
    sectionTitle('1. EXECUTIVE THREAT SUMMARY');
    const scoreColor = assessment.severity === 'CRITICAL'
      ? '#DC2626'
      : assessment.severity === 'HIGH'
        ? '#D97706'
        : assessment.severity === 'MEDIUM'
          ? '#B45309'
          : assessment.severity === 'LOW'
            ? '#2563EB'
            : '#16A34A';

    doc
      .fontSize(10)
      .font('Helvetica-Bold')
      .fillColor(scoreColor)
      .text(`Threat Score: ${assessment.threat_score}/100 [${assessment.severity}] - ${assessment.verdict}`)
      .moveDown(0.35);

    doc
      .font('Helvetica')
      .fillColor('#334155')
      .fontSize(9)
      .text(`Risk Level: ${assessment.severity} | Analysis Timestamp: ${new Date(analysis.createdAt).toUTCString()} | Analysis ID: ${analysis._id.toString()}`)
      .text(assessment.plain_language_summary || 'Review the scored indicators and supporting evidence below.')
      .text(`Scoring method: ${analysis.threat_analysis.scoring_model || 'deterministic evidence rules'}`)
      .text(analysis.threat_analysis.score_explanation || 'Risk points reflect detected evidence, not a probability that the classification is correct.')
      .text(`Deterministic point total before cap: ${analysis.threat_analysis.uncapped_threat_score ?? (analysis.threat_analysis.findings || []).reduce((sum: number, finding: any) => sum + (Number(finding.points) || 0), 0)}; displayed score: ${assessment.threat_score}/100; score cap: ${analysis.threat_analysis.score_cap ?? 100}`)
      .moveDown(0.8);

    // 2. EMAIL HEADER ANALYSIS
    sectionTitle('2. EMAIL HEADER ANALYSIS (RFC 5322)');
    doc
      .font('Helvetica')
      .fillColor('#334155')
      .fontSize(9)
      .text(`Subject: ${describeMetadataField(analysis.metadata.subject, metadataStatus.subject?.status)}`)
      .text(`Input type: ${analysis.metadata.input_type === 'body_only' ? 'Body-only input (no RFC 5322 headers)' : analysis.metadata.input_type === 'gmail_dom_scan' ? 'Gmail web page scan (visible DOM headers; upload .eml for full transport headers)' : analysis.metadata.input_type === 'legacy_unavailable' ? 'Original input type unavailable for this legacy record' : analysis.metadata.input_type === 'rfc5322_email' ? 'RFC 5322 email headers parsed' : 'Input type not recorded in this analysis'}`)
      .text(`From display name: ${describeMetadataField(senderName, metadataStatus.sender_name?.status)}`)
      .text(`From email address: ${describeMetadataField(senderEmail, metadataStatus.sender_email?.status)}`)
      .text(`To: ${describeMetadataField(analysis.metadata.recipient, metadataStatus.recipient?.status)}`)
      .text(`CC: ${describeMetadataField(analysis.metadata.cc, metadataStatus.cc?.status)}`)
      .text(`BCC: ${describeMetadataField(analysis.metadata.bcc, metadataStatus.bcc?.status)}`)
      .text(`Reply-To: ${describeMetadataField(analysis.metadata.reply_to, metadataStatus.reply_to?.status)} (${replyToRelationship})`)
      .text(`Return-Path: ${describeMetadataField(analysis.metadata.return_path, metadataStatus.return_path?.status)}`)
      .text(`Date sent: ${describeMetadataField(analysis.metadata.date, metadataStatus.date?.status)}`)
      .text(`Message-ID: ${describeMetadataField(analysis.metadata.message_id, metadataStatus.message_id?.status)}`)
      .text(`Sender IP: ${senderIp}${analysis.metadata.originating_ip_source ? ` (${analysis.metadata.originating_ip_source})` : ''}`)
      .text(`Sending Server: ${sendingServer}`)
      .text(analysis.metadata.header_verification || 'Header values are extracted from the submitted message and are not independently verified.')
      .moveDown(0.4);

    if (receivedHops.length === 0) {
      doc.fontSize(8.5).fillColor('#475569').text(
        'No Received transit hops were provided in the submitted message; no routing origin is inferred.'
      );
    } else {
      receivedHops.forEach((h: any) => {
        const ipAnalysis = h.ip_analysis || {};
        const geo = ipAnalysis.is_public ? ipAnalysis.geolocation || {} : {};
        const ipClassification = !h.ip
          ? 'No IP address extracted from this header'
          : ipAnalysis.is_public
            ? 'Publicly routable IP'
            : ipAnalysis.is_loopback
              ? 'Loopback/non-global IP'
              : ipAnalysis.is_private
                ? 'Private/non-global IP'
                : ipAnalysis.is_reserved
                  ? 'Reserved/non-global IP'
                  : ipAnalysis.is_valid
                    ? 'Non-globally routable IP'
                    : 'IP classification unavailable';
        doc
          .fontSize(8.5)
          .fillColor('#334155')
          .text(`Hop #${h.hop_index}: ${ipClassification}${h.ip ? ` (${h.ip})` : ''} | from ${h.from || 'unknown'} by ${h.by || 'unknown'}`)
          .text(`   Received header evidence: ${h.raw || 'Raw header value unavailable.'}`)
          .text(ipAnalysis.is_public
            ? geo.country
              ? `   Approximate network location: ${geo.city || 'Unknown'}, ${geo.country} (ASN: ${geo.asn || 'N/A'}, ISP: ${geo.isp || 'N/A'}).`
              : '   Approximate geolocation unavailable for this public IP.'
            : '   Geolocation not requested; only public routable IP addresses are eligible.')
          .moveDown(0.2);
      });
    }
    doc.moveDown(0.8);

    // 3. AUTHENTICATION ANALYSIS
    sectionTitle('3. AUTHENTICATION ANALYSIS (SPF / DKIM / DMARC)');
    const authenticationStatus = (protocol: 'spf' | 'dkim' | 'dmarc'): string => {
      const reported = analysis.auth_headers.reported_status?.[protocol];
      return !reported || reported === 'NOT_RECORDED' ? 'NOT EVALUATED' : String(reported).toUpperCase();
    };
    const authenticationEvidence = (protocol: 'spf' | 'dkim' | 'dmarc'): string => {
      const item = analysis.auth_headers.status_evidence?.[protocol];
      return item
        ? `Source: ${item.source_header}; evidence: ${item.evidence}`
        : 'Source/evidence: unavailable in this analysis record.';
    };
    const authenticationExplanation = (protocol: 'spf' | 'dkim' | 'dmarc'): string => {
      const stored = (analysis.auth_headers as any)?.status_explanations?.[protocol];
      if (stored) return stored;
      const status = authenticationStatus(protocol);
      if (status === 'NOT EVALUATED') {
        return `No ${protocol.toUpperCase()} result header was available in the submitted message; missing headers are not treated as PASS or FAIL.`;
      }
      return `Header-reported ${protocol.toUpperCase()} status is ${status}; not independently verified by DNS or cryptographic check.`;
    };

    const dnsChecks = (analysis.auth_headers as any)?.dns_checks || {};
    doc
      .fontSize(9)
      .font('Helvetica')
      .fillColor('#334155')
      .text(`SPF result: ${authenticationStatus('spf')}`)
      .text(`   ${authenticationEvidence('spf')}`)
      .text(`   Explanation: ${authenticationExplanation('spf')}`)
      .text(dnsChecks.spf?.checked ? `   Live DNS SPF check: ${dnsChecks.spf.explanation}` : '   Live DNS SPF check: Not run')
      .text(`DKIM result: ${authenticationStatus('dkim')}`)
      .text(`   ${authenticationEvidence('dkim')}`)
      .text(`   DKIM-Signature header: ${analysis.auth_headers.dkim_signature ? 'Present; cryptographic validation was not performed' : 'Not present in the supplied headers'}`)
      .text(`   Explanation: ${authenticationExplanation('dkim')}`)
      .text(dnsChecks.dkim?.checked ? `   Live DNS DKIM check: ${dnsChecks.dkim.explanation}` : '   Live DNS DKIM check: Not run (no DKIM-Signature selector)')
      .text(`DMARC result: ${authenticationStatus('dmarc')}`)
      .text(`   ${authenticationEvidence('dmarc')}`)
      .text(`   Explanation: ${authenticationExplanation('dmarc')}`)
      .text(dnsChecks.dmarc?.checked ? `   Live DNS DMARC check: ${dnsChecks.dmarc.explanation}` : '   Live DNS DMARC check: Not run')
      .text(`Received-SPF: ${analysis.auth_headers.received_spf || 'None recorded'}`)
      .text(`Authentication-Results: ${analysis.auth_headers.authentication_results || 'None recorded'}`)
      .moveDown(0.8);

    // 4. URL AND DOMAIN INTELLIGENCE
    sectionTitle('4. URL AND DOMAIN INTELLIGENCE');
    if (analysis.urls.length === 0) {
      doc.fontSize(9).font('Helvetica').fillColor('#475569').text('No URLs were extracted from the available message content.');
    } else {
      analysis.urls.forEach((url: any, idx: number) => {
        const externalReputation = url.external_reputation || {};
        const domainRep = url.domain_reputation || {};
        const tlsCert = url.tls_certificate || {};
        doc
          .fontSize(9)
          .font('Helvetica-Bold')
          .fillColor('#0F172A')
          .text(`URL ${idx + 1}: ${url.url}`);
        doc
          .fontSize(8)
          .font('Helvetica')
          .fillColor('#475569')
          .text(`   Normalized: ${url.normalized_url || 'Not recorded'}`)
          .text(`   Protocol: ${url.protocol || 'Not recorded'}; hostname: ${url.hostname || 'Not recorded'}; domain: ${url.domain || 'Not recorded'}`)
          .text(`   Extracted from: ${(url.sources || [url.source]).filter(Boolean).join(', ') || 'Not recorded'}; displayed as: ${url.display_text || 'Not recorded'}`)
          .text(`   Redirect targets/parameters: ${url.redirect_targets?.length ? url.redirect_targets.join(', ') : 'None extracted'}`)
          .text(`   HTTPS / TLS certificate check: ${tlsCert.status === 'COMPLETED' ? `Checked (${tlsCert.authorized ? 'Trusted' : 'Untrusted/Warning'}, Issuer: ${tlsCert.issuer || 'Unknown'}, Valid To: ${tlsCert.valid_to || 'Unknown'})` : tlsCert.notice || (url.protocol === 'https' ? 'HTTPS URL; live TLS certificate inspection was not performed.' : 'Plain HTTP (no TLS).')}`)
          .text(`   Deterministic heuristic indicators: ${url.heuristic_indicators?.join('; ') || 'None detected; this is not a reputation verdict'}`)
          .text(`   Suspicious URL patterns: ${url.suspicious_patterns?.join('; ') || 'None detected in the available URL structure'}`)
          .text(url.brand_similarity
            ? `   Brand similarity heuristic: ${url.brand_similarity.matched_brand}; compared label '${url.brand_similarity.compared_label}' with ${url.brand_similarity.official_domains.join(', ')} using ${url.brand_similarity.method}. This is not proof of maliciousness.`
            : '   Brand similarity heuristic: No targeted brand similarity detected.')
          .text(externalReputation.status === 'COMPLETED' && externalReputation.checked
            ? `   VirusTotal report: ${externalReputation.verdict} (${externalReputation.detections}/${externalReputation.total_engines} detections); external report, not independent confirmation.`
            : `   External URL reputation: ${externalReputation.status || 'NOT_CHECKED'}; ${externalReputation.notice || 'No external reputation result is available.'}`)
          .text(domainRep.status === 'COMPLETED' && domainRep.checked
            ? `   Domain reputation: ${domainRep.verdict} (${domainRep.detections}/${domainRep.total_engines} engines)`
            : `   Domain reputation: ${domainRep.status || 'NOT_CHECKED'}; ${domainRep.notice || 'Not checked.'}`)
          .moveDown(0.25);
      });
    }
    doc.moveDown(0.8);

    // 5. ATTACHMENT ANALYSIS
    sectionTitle('5. ATTACHMENT ANALYSIS');
    if (analysis.attachments.length === 0) {
      doc.fontSize(9).font('Helvetica').fillColor('#475569').text('No attachments were present in the submitted message.');
    } else {
      analysis.attachments.forEach((attachment: any, idx: number) => {
        const scan = attachment.malware_scan || {};
        const scanLine = scan.status === 'COMPLETED' && scan.checked
          ? `${scan.verdict} (${scan.detections}/${scan.total_engines} detections via ${scan.provider})`
          : `${scan.status || 'NOT_CHECKED'} - ${scan.notice || 'Malware scan was not performed; do not assume clean.'}`;
        doc
          .fontSize(9)
          .font('Helvetica-Bold')
          .fillColor('#0F172A')
          .text(`Attachment ${idx + 1}: ${attachment.filename}`);
        doc
          .fontSize(8)
          .font('Helvetica')
          .fillColor('#475569')
          .text(`   Extension: .${attachment.extension || 'none'} | MIME Type: ${attachment.content_type || 'Unknown'} | Size: ${attachment.size} bytes | Magic Type: ${attachment.magic_type || 'Unclassified'}`)
          .text(`   SHA-256 Hash: ${attachment.sha256}`)
          .text(`   Malware Scan Result: ${scanLine}`)
          .text(`   Suspicious Indicators: ${attachment.suspicious_indicators?.length ? attachment.suspicious_indicators.join('; ') : 'None detected by static byte/extension inspection.'}`)
          .moveDown(0.25);
      });
    }
    doc.moveDown(0.8);

    // 6. PHISHING INDICATORS & SCORED EVIDENCE
    sectionTitle('6. PHISHING INDICATORS & DETECTED SIGNALS');
    const scoredFindings = assessment.findings || [];
    const scoreCategories: Array<[string, string]> = [
      ['Authentication & Spoofing', 'Authentication & Spoofing'],
      ['URL & Domain Intelligence', 'URL & Domain Intelligence'],
      ['Attachment Forensics', 'Attachment Forensics'],
      ['Content & Psychology', 'Content & Psychology'],
      ['Machine Learning Intelligence (advisory; zero risk points)', 'Machine Learning Intelligence']
    ];
    const categoryBreakdown = scoreCategories.map(([label, category]) => {
      const points = scoredFindings
        .filter((finding: any) => finding.category === category)
        .reduce((sum: number, finding: any) => sum + (Number(finding.points) || 0), 0);
      return `${label}: ${points}`;
    });
    doc
      .fontSize(9)
      .font('Helvetica')
      .fillColor('#334155')
      .text(`Exact category points: ${categoryBreakdown.join(' | ')}`)
      .text(`Sum of listed finding points: ${scoredFindings.reduce((sum: number, finding: any) => sum + (Number(finding.points) || 0), 0)}; displayed deterministic score: ${assessment.threat_score}/100.`);

    const indicators = assessment.phishing_indicators || {};
    if (Object.keys(indicators).length > 0) {
      const indicatorSummary = [
        ['Urgent language', indicators.urgent_language],
        ['Credential harvesting', indicators.credential_harvesting],
        ['Suspicious links', indicators.suspicious_links],
        ['Sender spoofing', indicators.sender_spoofing],
        ['Social engineering', indicators.social_engineering],
        ['Payment fraud / BEC', indicators.payment_fraud]
      ].map(([label, item]: any) => `${label}: ${item?.detected ? 'DETECTED' : 'Not observed'}`);
      doc.fontSize(8.5).fillColor('#334155').text(`Indicator Matrix: ${indicatorSummary.join(' | ')}`);
    }

    if (scoredFindings.length === 0) {
      doc.fontSize(9).font('Helvetica').text('No scored threat findings were identified in the available evidence.');
    } else {
      scoredFindings.forEach((f: any, idx: number) => {
        doc
          .fontSize(9)
          .font('Helvetica-Bold')
          .fillColor('#0F172A')
          .text(`${idx + 1}. [${f.severity}] ${f.signal} (+${f.points} pts)`);
        doc
          .fontSize(8.5)
          .font('Helvetica')
          .fillColor('#475569')
          .text(`   Evidence: ${f.evidence || 'Detailed evidence is not available in this legacy analysis; consult the preserved message headers and body.'}`)
          .text(`   Explanation: ${f.description}`)
          .moveDown(0.25);
      });
    }
    doc.moveDown(0.8);

    // 7. AI/ML ANALYSIS (ADVISORY ONLY)
    sectionTitle('7. AI / ML ANALYSIS (ADVISORY — 0 RISK POINTS)');
    const ml = assessment.ml_telemetry || {};
    doc
      .fontSize(9)
      .font('Helvetica')
      .fillColor('#334155')
      .text(`ML Prediction: ${ml.predicted_label || 'Not recorded'} | Phishing Probability: ${ml.phishing_probability !== undefined ? `${(Number(ml.phishing_probability) * 100).toFixed(1)}%` : 'N/A'} | Model Confidence: ${ml.confidence !== undefined ? `${(Number(ml.confidence) * 100).toFixed(1)}%` : 'N/A'}`)
      .text(`Model Type: ${ml.model_type || 'TF-IDF + Multinomial Naive Bayes'}`)
      .text(`Detected Tokens / Patterns: ${ml.top_features?.length ? ml.top_features.join(', ') : 'None extracted'}`)
      .text(`Explainable AI Reasoning: ${ml.explainable_reasoning || 'Advisory NLP signal kept separate from deterministic scoring.'}`)
      .text(`Limitation: ${ml.limitation_disclaimer || 'ML telemetry is advisory only and contributes 0 points to the deterministic threat score.'}`)
      .moveDown(0.8);

    // 8. FALSE POSITIVE ASSESSMENT
    sectionTitle('8. FALSE POSITIVE ASSESSMENT');
    const fp = assessment.false_positive_assessment || {};
    doc
      .fontSize(9)
      .font('Helvetica')
      .fillColor('#334155')
      .text(`Categories Triggered: ${fp.categories_triggered?.length ? fp.categories_triggered.join(', ') : 'None'} | Single-Indicator Only: ${fp.single_indicator_only ? 'Yes (caution applied)' : 'No'} | Keyword-Only Warning: ${fp.keyword_only_warning ? 'Yes' : 'No'}`)
      .text(`ML vs Deterministic Alignment: ${fp.ml_deterministic_alignment || 'INDEPENDENT'}`)
      .text(`Assessment: ${fp.assessment_summary || 'Every detection is backed by explicit evidence; single keywords alone do not classify messages as High or Critical phishing.'}`)
      .moveDown(0.8);

    // 9. RECOMMENDED SECURITY ACTIONS
    sectionTitle('9. RECOMMENDED SECURITY ACTIONS');
    (assessment.recommendations || []).forEach((recommendation: string, idx: number) => {
      doc
        .fontSize(9)
        .font('Helvetica')
        .fillColor('#334155')
        .text(`${idx + 1}. ${recommendation}`);
    });
    doc.moveDown(0.8);

    // 10. FORENSIC INTEGRITY & CHAIN OF CUSTODY
    sectionTitle('10. FORENSIC INTEGRITY & EVIDENCE PRESERVATION');
    doc
      .fontSize(8.5)
      .font('Helvetica')
      .fillColor('#334155')
      .text(`Analysis ID: ${analysis._id.toString()}`)
      .text(`Cryptographic SHA-256 Hash: ${analysis.metadata.sha256}`)
      .text(`MD5 Digest: ${analysis.metadata.md5 || 'Not recorded'} | Preserved Payload Size: ${analysis.metadata.size_bytes ?? 0} bytes`)
      .text(`Report Generated On: ${new Date().toUTCString()} | Auditor: ${req.user?.name || 'System Forensic Engine'}`)
      .moveDown(0.3);
    doc
      .fontSize(8)
      .fillColor('#64748B')
      .text(
        'Integrity Notice: SHA-256 digests are recorded for submitted email bytes; a matching digest confirms stored bytes match the recorded hash and does not independently prove immutable storage or sender authenticity. Unevaluated checks (such as missing SPF/DKIM/DMARC headers or unconfigured VirusTotal lookups) are explicitly marked NOT EVALUATED / NOT_CHECKED and never reported as PASS or clean.'
      );

    doc.end();

    await AuditLog.create({
      userId: req.user?._id,
      userEmail: req.user?.email || 'analyst@forensics',
      action: 'FORENSIC_PDF_EXPORTED',
      resourceType: 'report',
      resourceId: analysis._id.toString()
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to generate PDF report: ' + err.message });
  }
};
