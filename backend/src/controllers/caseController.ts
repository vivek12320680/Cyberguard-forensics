import { Response } from 'express';
import mongoose from 'mongoose';
import { AuthRequest } from '../middleware/auth';
import { Case } from '../models/Case';
import { Analysis } from '../models/Analysis';
import { AuditLog } from '../models/AuditLog';
import { sha256OfStoredContent } from '../utils/evidence';
import { classifyThreatScore } from '../utils/threatAssessment';

const normalizeCaseForResponse = (caseValue: any): any => {
  const record = typeof caseValue.toObject === 'function' ? caseValue.toObject() : { ...caseValue };
  const associatedAnalyses = (record.associatedAnalyses || []).map((value: any) => {
    if (!value || typeof value !== 'object' || !value.threat_analysis) return value;
    const analysis = typeof value.toObject === 'function' ? value.toObject() : { ...value };
    const classification = classifyThreatScore(analysis.threat_analysis.threat_score);
    analysis.threat_analysis = { ...analysis.threat_analysis, ...classification };
    return analysis;
  });
  const linkedAnalysis = associatedAnalyses.find(
    (analysis: any) => typeof analysis?.threat_analysis?.threat_score === 'number'
  );
  if (linkedAnalysis) {
    record.severity = classifyThreatScore(linkedAnalysis.threat_analysis.threat_score).severity;
  }
  record.associatedAnalyses = associatedAnalyses;
  return record;
};

export const createCase = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const userRole = req.user?.role?.toLowerCase();
    if (userRole === 'user') {
      res.status(403).json({ error: 'Access denied: Case creation is restricted to Analysts and Administrators.' });
      return;
    }

    const { title, description, severity, analysisId, assignedAnalyst } = req.body;
    let effectiveSeverity = severity || 'MEDIUM';

    if (!title) {
      res.status(400).json({ error: 'Case title is required' });
      return;
    }

    const year = new Date().getFullYear();
    const count = await Case.countDocuments();
    const caseId = `CASE-${year}-${String(count + 1).padStart(4, '0')}`;

    const associatedAnalyses = [];
    const evidenceItems = [];
    const timeline = [
      {
        eventId: 'evt_' + Date.now(),
        type: 'CASE_OPENED',
        description: `Case initialized with severity: ${severity || 'MEDIUM'}`,
        user: req.user?.name || 'Security Analyst',
        timestamp: new Date()
      }
    ];

    if (analysisId) {
      if (!mongoose.Types.ObjectId.isValid(analysisId)) {
        res.status(400).json({ error: 'A valid analysisId is required to attach email evidence.' });
        return;
      }
      const analysis = await Analysis.findById(analysisId).select('+rawEmailContent');
      if (!analysis) {
        res.status(404).json({ error: 'The analysis to attach was not found.' });
        return;
      }

      const evidenceHash = analysis.metadata.sha256;
      effectiveSeverity = classifyThreatScore(analysis.threat_analysis.threat_score).severity;
      const recomputedHash = sha256OfStoredContent(analysis.rawEmailContent) || '';
      const evidenceVerified = Boolean(recomputedHash) && recomputedHash === evidenceHash.toLowerCase();

      associatedAnalyses.push(analysis._id);
      evidenceItems.push({
        evidenceId: 'ev_' + Date.now(),
        name: analysis.filename || `email_${analysis._id}.eml`,
        type: 'raw_email' as const,
        sha256: evidenceHash,
        verified: evidenceVerified,
        addedAt: new Date()
      });
      timeline.push({
        eventId: 'evt_ev_' + Date.now(),
        type: 'EVIDENCE_ATTACHED',
        description: `Associated "${analysis.metadata.subject || 'Not provided'}". Stored-byte SHA-256 ${evidenceVerified ? 'matched' : 'could not be verified'} (digest: ${evidenceHash.substring(0, 16)}...).`,
        user: req.user?.name || 'Security Analyst',
        timestamp: new Date()
      });
      timeline[0].description = `Case initialized with severity: ${effectiveSeverity}`;
    }

    const newCase = await Case.create({
      caseId,
      title,
      description: description || '',
      severity: effectiveSeverity,
      status: 'Open',
      assignedAnalyst: assignedAnalyst || req.user?.name || 'Lead Analyst',
      createdBy: req.user?._id,
      associatedAnalyses,
      notes: [],
      evidenceItems,
      timeline
    });

    if (analysisId) {
      await Analysis.findByIdAndUpdate(analysisId, { associatedCaseId: newCase._id });
    }

    await AuditLog.create({
      userId: req.user?._id,
      userEmail: req.user?.email || 'analyst@forensics',
      action: 'CASE_CREATED',
      resourceType: 'case',
      resourceId: newCase._id.toString(),
      details: { caseId, severity: effectiveSeverity }
    });

    res.status(201).json({
      message: 'Forensic investigation case opened successfully',
      case: newCase
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to create case: ' + err.message });
  }
};

export const getCases = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const userRole = req.user?.role?.toLowerCase();
    if (userRole === 'user') {
      res.status(403).json({ error: 'Access denied: Case workspace is restricted to Security Analysts and Administrators.' });
      return;
    }

    const status = req.query.status as string;
    const severity = req.query.severity as string;

    const query: any = {};
    if (status && status !== 'ALL') query.status = status;

    const cases = await Case.find(query)
      .sort({ createdAt: -1 })
      .populate(
        'associatedAnalyses',
        'metadata.subject metadata.sender metadata.sender_name metadata.sender_email metadata.input_type metadata.sha256 threat_analysis.threat_score threat_analysis.severity'
      );

    const normalizedCases = cases.map(normalizeCaseForResponse);
    const filteredCases = severity && severity !== 'ALL'
      ? normalizedCases.filter((caseRecord) => caseRecord.severity === severity)
      : normalizedCases;
    res.status(200).json({ cases: filteredCases });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to retrieve cases: ' + err.message });
  }
};

export const getCaseById = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const userRole = req.user?.role?.toLowerCase();
    if (userRole === 'user') {
      res.status(403).json({ error: 'Access denied: Case workspace is restricted to Security Analysts and Administrators.' });
      return;
    }

    const c = await Case.findById(req.params.id)
      .populate(
        'associatedAnalyses',
        'metadata.subject metadata.sender metadata.sender_name metadata.sender_email metadata.input_type metadata.sha256 threat_analysis.threat_score threat_analysis.severity'
      )
      .populate('createdBy', 'name email organization');

    if (!c) {
      res.status(404).json({ error: 'Case not found' });
      return;
    }

    const evidenceHashes = c.evidenceItems
      .filter((item) => item.type === 'raw_email')
      .map((item) => item.sha256);
    let evidenceStatusChanged = false;
    if (evidenceHashes.length > 0) {
      const sourceAnalyses = await Analysis.find({ 'metadata.sha256': { $in: evidenceHashes } })
        .select('metadata.sha256 +rawEmailContent');
      const sourceByHash = new Map(
        sourceAnalyses.map((analysis) => [analysis.metadata.sha256.toLowerCase(), analysis])
      );

      c.evidenceItems.forEach((item) => {
        if (item.type !== 'raw_email') return;
        const source = sourceByHash.get(item.sha256.toLowerCase());
        const recomputedHash = sha256OfStoredContent(source?.rawEmailContent) || '';
        const verified = Boolean(recomputedHash) && recomputedHash === item.sha256.toLowerCase();
        if (item.verified !== verified) {
          item.verified = verified;
          evidenceStatusChanged = true;
        }
      });

      if (evidenceStatusChanged) {
        await c.save();
        await AuditLog.create({
          userId: req.user?._id,
          userEmail: req.user?.email || 'analyst@forensics',
          action: 'CASE_EVIDENCE_HASH_RECHECKED',
          resourceType: 'evidence',
          resourceId: c._id.toString(),
          details: { evidenceCount: evidenceHashes.length }
        });
      }
    }

    res.status(200).json({ case: normalizeCaseForResponse(c) });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to load case: ' + err.message });
  }
};

export const updateCase = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const userRole = req.user?.role?.toLowerCase();
    if (userRole === 'user') {
      res.status(403).json({ error: 'Access denied: Modifying cases is restricted to Security Analysts and Administrators.' });
      return;
    }

    const { status, severity, assignedAnalyst, title, description } = req.body;
    const c = await Case.findById(req.params.id);
    if (!c) {
      res.status(404).json({ error: 'Case not found' });
      return;
    }

    const updates: string[] = [];
    if (status && status !== c.status) {
      updates.push(`Status changed from ${c.status} to ${status}`);
      c.status = status;
    }
    if (c.associatedAnalyses.length > 0) {
      const linkedAnalysis = await Analysis.findById(c.associatedAnalyses[0]).select('threat_analysis.threat_score');
      if (linkedAnalysis) {
        const derivedSeverity = classifyThreatScore(linkedAnalysis.threat_analysis.threat_score).severity;
        if (severity && severity !== derivedSeverity) {
          res.status(400).json({ error: `Severity for a case linked to email evidence is derived from its score (${derivedSeverity}).` });
          return;
        }
        if (c.severity !== derivedSeverity) {
          updates.push(`Severity synchronized to linked email classification ${derivedSeverity}`);
          c.severity = derivedSeverity;
        }
      } else if (severity && severity !== c.severity) {
        updates.push(`Severity modified from ${c.severity} to ${severity}`);
        c.severity = severity;
      }
    } else if (severity && severity !== c.severity) {
      updates.push(`Severity modified from ${c.severity} to ${severity}`);
      c.severity = severity;
    }
    if (assignedAnalyst && assignedAnalyst !== c.assignedAnalyst) {
      updates.push(`Reassigned to ${assignedAnalyst}`);
      c.assignedAnalyst = assignedAnalyst;
    }
    if (title) c.title = title;
    if (description !== undefined) c.description = description;

    if (updates.length > 0) {
      c.timeline.push({
        eventId: 'evt_' + Date.now(),
        type: 'CASE_UPDATED',
        description: updates.join(', '),
        user: req.user?.name || 'Security Analyst',
        timestamp: new Date()
      });
    }

    await c.save();

    res.status(200).json({ message: 'Case updated successfully', case: normalizeCaseForResponse(c) });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to update case: ' + err.message });
  }
};

export const addCaseNote = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const userRole = req.user?.role?.toLowerCase();
    if (userRole === 'user') {
      res.status(403).json({ error: 'Access denied: Appending notes is restricted to Security Analysts and Administrators.' });
      return;
    }

    const { text } = req.body;
    if (!text || !text.trim()) {
      res.status(400).json({ error: 'Note text cannot be blank' });
      return;
    }

    const c = await Case.findById(req.params.id);
    if (!c) {
      res.status(404).json({ error: 'Case not found' });
      return;
    }

    const note = {
      noteId: 'note_' + Date.now(),
      author: req.user?.name || 'Security Analyst',
      text: text.trim(),
      createdAt: new Date()
    };

    c.notes.push(note);
    c.timeline.push({
      eventId: 'evt_note_' + Date.now(),
      type: 'NOTE_ADDED',
      description: `Analyst note appended: "${text.substring(0, 60)}..."`,
      user: req.user?.name || 'Security Analyst',
      timestamp: new Date()
    });

    await c.save();

    res.status(201).json({ message: 'Note added to case record', note, case: c });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to add note: ' + err.message });
  }
};
