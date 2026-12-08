import crypto from 'crypto';
import { Response } from 'express';
import axios from 'axios';
import { AuthRequest } from '../middleware/auth';
import { Analysis } from '../models/Analysis';
import { AuditLog } from '../models/AuditLog';
import { config } from '../config';
import { ThreatIntelService } from '../services/threatIntelService';
import { EmailAuthDnsService } from '../services/emailAuthDnsService';
import { sha256OfStoredContent } from '../utils/evidence';
import { normalizeThreatAssessment, scoreRangeForSeverity } from '../utils/threatAssessment';

const inFlightScans = new Set<string>();

const attachUrlReputation = (urls: any[], externalIntel: any): any[] => {
  const results = externalIntel?.url_reputation?.results || [];
  const byUrl = new Map(
    results.map((result: any) => [result.normalized_url || result.url, result])
  );
  const domainResults = externalIntel?.domain_reputation?.results || [];
  const byDomain = new Map(
    domainResults.map((result: any) => [String(result.domain || '').toLowerCase(), result])
  );
  const tlsResults = externalIntel?.tls_certificates || [];
  const byTlsHost = new Map(
    tlsResults.map((result: any) => [String(result.hostname || '').toLowerCase(), result])
  );
  const notice = externalIntel?.url_reputation?.notice
    || 'External URL reputation was not checked; only local heuristics are available.';

  return urls.map((url) => {
    const hostKey = String(url.hostname || url.domain || '').toLowerCase();
    return {
      ...url,
      external_reputation: byUrl.get(url.normalized_url || url.url) || {
        provider: 'VirusTotal v3',
        status: 'NOT_CHECKED',
        checked: false,
        verdict: 'UNKNOWN',
        detections: 0,
        total_engines: 0,
        notice
      },
      domain_reputation: byDomain.get(hostKey) || {
        provider: 'VirusTotal v3',
        status: 'NOT_CHECKED',
        checked: false,
        verdict: 'UNKNOWN',
        detections: 0,
        total_engines: 0,
        notice: externalIntel?.status === 'UNCONFIGURED'
          ? 'Domain reputation not checked because VIRUSTOTAL_API_KEY is not configured.'
          : 'No domain reputation check recorded.'
      },
      tls_certificate: byTlsHost.get(hostKey) || (
        url.protocol === 'https'
          ? { status: 'NOT_CHECKED', checked: false, notice: 'TLS certificate inspection was not performed.' }
          : { status: 'NOT_APPLICABLE', checked: false, notice: 'URL does not use HTTPS.' }
      )
    };
  });
};

const attachAttachmentMalwareScan = (attachments: any[], externalIntel: any): any[] => {
  const vtResults = externalIntel?.virustotal?.attachment_results || [];
  const bySha256 = new Map(
    vtResults.map((item: any) => [String(item.sha256 || '').toLowerCase(), item])
  );

  return attachments.map((att) => {
    const hashKey = String(att.sha256 || '').toLowerCase();
    const vtMatch = bySha256.get(hashKey);
    return {
      ...att,
      malware_scan: vtMatch || att.malware_scan || {
        provider: 'VirusTotal v3',
        status: externalIntel?.virustotal?.configured ? 'NOT_CHECKED' : 'UNCONFIGURED',
        checked: false,
        verdict: 'UNKNOWN',
        detections: 0,
        total_engines: 0,
        notice: externalIntel?.virustotal?.configured
          ? 'Attachment hash was beyond the per-message lookup limit.'
          : 'Malware hash scan was not performed because VIRUSTOTAL_API_KEY is not configured.'
      }
    };
  });
};

export const analyzeRawEmail = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const { raw_email, filename } = req.body;
    if (!raw_email || typeof raw_email !== 'string') {
      res.status(400).json({ error: 'Valid raw_email content string is required' });
      return;
    }

    const userId = req.user?._id;
    const rawBuffer = Buffer.from(raw_email, 'utf8');
    const payloadHash = crypto.createHash('sha256').update(rawBuffer).digest('hex');
    const scanLockKey = `${userId?.toString() || 'anon'}:${payloadHash}`;

    if (inFlightScans.has(scanLockKey)) {
      res.status(409).json({ error: 'A scan for this email is already in progress. Please wait for it to finish.' });
      return;
    }
    inFlightScans.add(scanLockKey);

    try {
      let parsedResult: any = null;

      // Try Python FastAPI engine
      try {
        const response = await axios.post(`${config.PYTHON_SERVICE_URL}/api/analyze/raw`, {
          raw_email
        }, { timeout: 6000 });
        parsedResult = response.data;
      } catch (pyErr) {
        console.error('Python analysis service failed to analyze email:', pyErr);
        res.status(503).json({ error: 'Email analysis is temporarily unavailable. Please try again when the analysis engine is online.' });
        return;
      }

      // Live DNS SPF/DKIM/DMARC evaluation and external intelligence (VirusTotal / TLS if enabled)
      await EmailAuthDnsService.evaluateDnsAuth(parsedResult);
      const externalIntel = await ThreatIntelService.queryExternalIntel(
        parsedResult.metadata.sha256,
        parsedResult.attachments || [],
        parsedResult.urls || []
      );
      const urlsWithReputation = attachUrlReputation(parsedResult.urls || [], externalIntel);
      const attachmentsWithScan = attachAttachmentMalwareScan(parsedResult.attachments || [], externalIntel);
      const threatAnalysis = normalizeThreatAssessment(parsedResult.threat_analysis, {
        ...parsedResult.metadata,
        plain_text: parsedResult.content?.plain_text
      });

      const newAnalysis = await Analysis.create({
        userId,
        filename: filename || 'pasted_email.eml',
        rawEmailSnippet: raw_email.substring(0, 500),
        rawEmailContent: rawBuffer,
        metadata: parsedResult.metadata,
        headers: parsedResult.headers,
        received_hops: parsedResult.received_hops,
        auth_headers: parsedResult.auth_headers,
        content: parsedResult.content,
        urls: urlsWithReputation,
        attachments: attachmentsWithScan,
        threat_analysis: threatAnalysis,
        external_intel: externalIntel
      });

      await AuditLog.create({
        userId,
        userEmail: req.user?.email || 'anonymous@local',
        action: 'EMAIL_ANALYSIS_EXECUTED',
        resourceType: 'email_analysis',
        resourceId: newAnalysis._id.toString(),
        details: {
          sha256: newAnalysis.metadata.sha256,
          score: threatAnalysis.threat_score,
          severity: threatAnalysis.severity,
          submitMethod: 'RAW_PASTE'
        }
      });

      res.status(201).json({
        message: 'Analysis completed and evidence persisted successfully',
        analysis: newAnalysis
      });
    } finally {
      inFlightScans.delete(scanLockKey);
    }
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to analyze email: ' + err.message });
  }
};

export const analyzeEmailFile = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    if (!req.file) {
      res.status(400).json({ error: 'No email (.eml) file uploaded' });
      return;
    }

    const fileBuffer = req.file.buffer;
    const rawString = fileBuffer.toString('utf-8');
    const originalName = req.file.originalname;
    const userId = req.user?._id;
    const fileHash = crypto.createHash('sha256').update(fileBuffer).digest('hex');
    const scanLockKey = `${userId?.toString() || 'anon'}:${fileHash}`;

    if (inFlightScans.has(scanLockKey)) {
      res.status(409).json({ error: 'A scan for this email file is already in progress. Please wait for it to finish.' });
      return;
    }
    inFlightScans.add(scanLockKey);

    try {
      let parsedResult: any = null;

      try {
        // Forward to Python microservice
        const FormData = require('form-data');
        const form = new FormData();
        form.append('file', fileBuffer, { filename: originalName, contentType: 'message/rfc822' });

        const response = await axios.post(`${config.PYTHON_SERVICE_URL}/api/analyze/file`, form, {
          headers: form.getHeaders(),
          timeout: 6000
        });
        parsedResult = response.data;
      } catch (pyErr) {
        console.error('Python analysis service failed to analyze uploaded email:', pyErr);
        res.status(503).json({ error: 'Email analysis is temporarily unavailable. Please try again when the analysis engine is online.' });
        return;
      }

      // Live DNS SPF/DKIM/DMARC evaluation and external intelligence
      await EmailAuthDnsService.evaluateDnsAuth(parsedResult);
      const externalIntel = await ThreatIntelService.queryExternalIntel(
        parsedResult.metadata.sha256,
        parsedResult.attachments || [],
        parsedResult.urls || []
      );
      const urlsWithReputation = attachUrlReputation(parsedResult.urls || [], externalIntel);
      const attachmentsWithScan = attachAttachmentMalwareScan(parsedResult.attachments || [], externalIntel);
      const threatAnalysis = normalizeThreatAssessment(parsedResult.threat_analysis, {
        ...parsedResult.metadata,
        plain_text: parsedResult.content?.plain_text
      });

      const newAnalysis = await Analysis.create({
        userId,
        filename: originalName,
        rawEmailSnippet: rawString.substring(0, 500),
        rawEmailContent: fileBuffer,
        metadata: parsedResult.metadata,
        headers: parsedResult.headers,
        received_hops: parsedResult.received_hops,
        auth_headers: parsedResult.auth_headers,
        content: parsedResult.content,
        urls: urlsWithReputation,
        attachments: attachmentsWithScan,
        threat_analysis: threatAnalysis,
        external_intel: externalIntel
      });

      await AuditLog.create({
        userId,
        userEmail: req.user?.email || 'anonymous@local',
        action: 'EMAIL_FILE_INGESTED',
        resourceType: 'email_analysis',
        resourceId: newAnalysis._id.toString(),
        details: {
          filename: originalName,
          sha256: newAnalysis.metadata.sha256,
          score: threatAnalysis.threat_score,
          submitMethod: 'FILE_UPLOAD'
        }
      });

      res.status(201).json({
        message: 'File ingested and analyzed successfully',
        analysis: newAnalysis
      });
    } finally {
      inFlightScans.delete(scanLockKey);
    }
  } catch (err: any) {
    res.status(500).json({ error: 'File analysis error: ' + err.message });
  }
};

export const getAnalyses = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const page = parseInt(req.query.page as string) || 1;
    const limit = parseInt(req.query.limit as string) || 20;
    const severity = req.query.severity as string;
    const search = req.query.search as string;

    const query: any = {};

    // IDOR Protection: Regular users only see their own analyses
    const userRole = req.user?.role?.toLowerCase();
    if (userRole === 'user') {
      query.userId = req.user?._id;
    }

    if (severity && severity !== 'ALL') {
      const scoreRange = scoreRangeForSeverity(severity);
      if (!scoreRange) {
        res.status(400).json({ error: 'Severity must be SAFE, LOW, MEDIUM, HIGH, CRITICAL, or ALL.' });
        return;
      }
      query['threat_analysis.threat_score'] = scoreRange;
    }
    if (search) {
      query.$or = [
        { 'metadata.subject': { $regex: search, $options: 'i' } },
        { 'metadata.sender': { $regex: search, $options: 'i' } },
        { 'metadata.sha256': { $regex: search, $options: 'i' } }
      ];
    }

    const total = await Analysis.countDocuments(query);
    const analyses = await Analysis.find(query)
      .sort({ createdAt: -1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .select('-content.html_text -rawEmailContent');

    const normalizedAnalyses = analyses.map((analysis) => {
      const record = analysis.toObject();
      record.threat_analysis = normalizeThreatAssessment(record.threat_analysis, {
        ...record.metadata,
        plain_text: record.content?.plain_text
      });
      return record;
    });

    res.status(200).json({
      analyses: normalizedAnalyses,
      pagination: {
        total,
        page,
        limit,
        pages: Math.ceil(total / limit)
      }
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to retrieve analyses: ' + err.message });
  }
};

export const getAnalysisById = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const analysis = await Analysis.findById(req.params.id);
    if (!analysis) {
      res.status(404).json({ error: 'Analysis record not found' });
      return;
    }

    // IDOR Protection: Regular users cannot inspect other users' analyses
    const userRole = req.user?.role?.toLowerCase();
    if (userRole === 'user' && analysis.userId.toString() !== req.user?._id.toString()) {
      res.status(403).json({ error: 'Access denied: You do not have permission to view this analysis.' });
      return;
    }

    const record = analysis.toObject();
    record.threat_analysis = normalizeThreatAssessment(record.threat_analysis, {
      ...record.metadata,
      plain_text: record.content?.plain_text
    });
    res.status(200).json({ analysis: record });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to retrieve analysis: ' + err.message });
  }
};

export const verifyEvidenceHash = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    // Select rawEmailContent specifically for hash recomputation
    const analysis = await Analysis.findById(req.params.id).select('+rawEmailContent');
    if (!analysis) {
      res.status(404).json({ error: 'Analysis record not found' });
      return;
    }

    // Authorization check
    const userRole = req.user?.role?.toLowerCase();
    if (userRole === 'user' && analysis.userId.toString() !== req.user?._id.toString()) {
      res.status(403).json({ error: 'Access denied: You do not have permission to verify this record.' });
      return;
    }

    const recordedHash = analysis.metadata.sha256;
    
    // Non-fabricated recomputation from actual preserved bytes
    const computedDigest = sha256OfStoredContent(analysis.rawEmailContent) || '';
    const rawPayloadAvailable = computedDigest.length > 0;
    const verified = rawPayloadAvailable && computedDigest.toLowerCase() === recordedHash.toLowerCase();

    await AuditLog.create({
      userId: req.user?._id,
      userEmail: req.user?.email || 'analyst@forensics',
      action: 'EVIDENCE_HASH_VERIFIED',
      resourceType: 'evidence',
      resourceId: analysis._id.toString(),
      details: {
        recordedHash,
        recomputedHash: computedDigest,
        verified,
        rawPayloadAvailable,
        algorithm: 'SHA-256'
      }
    });

    res.status(200).json({
      verified,
      algorithm: 'SHA-256',
      sha256: recordedHash,
      recomputedSha256: computedDigest,
      recordedAt: analysis.createdAt,
      status: !rawPayloadAvailable
        ? 'EVIDENCE_UNAVAILABLE'
        : verified
          ? 'HASH_MATCH'
          : 'INTEGRITY_CHECK_FAILED',
      chainOfCustodyNotice: rawPayloadAvailable
        ? 'SHA-256 was recomputed against the preserved email bytes. A match confirms those stored bytes match the recorded digest; it does not independently prove immutability or sender authenticity.'
        : 'The original email bytes are not available, so the recorded digest could not be recomputed.'
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Hash verification failure: ' + err.message });
  }
};

export const deleteAnalysis = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const analysis = await Analysis.findById(req.params.id);
    if (!analysis) {
      res.status(404).json({ error: 'Analysis record not found' });
      return;
    }

    // Regular users can only delete their own analyses; admins can delete any
    const userRole = req.user?.role?.toLowerCase();
    if (userRole === 'user' && analysis.userId.toString() !== req.user?._id.toString()) {
      res.status(403).json({ error: 'Access denied: You do not have permission to delete this record.' });
      return;
    }

    await Analysis.findByIdAndDelete(req.params.id);

    await AuditLog.create({
      userId: req.user?._id,
      userEmail: req.user?.email || 'user@local',
      action: 'EMAIL_ANALYSIS_DELETED',
      resourceType: 'email_analysis',
      resourceId: req.params.id,
      details: {
        subject: analysis.metadata.subject,
        sha256: analysis.metadata.sha256
      }
    });

    res.status(200).json({ message: 'Analysis record successfully deleted.' });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to delete analysis: ' + err.message });
  }
};
