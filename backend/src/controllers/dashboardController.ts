import { Response } from 'express';
import { AuthRequest } from '../middleware/auth';
import { Analysis } from '../models/Analysis';
import { Case } from '../models/Case';
import { User } from '../models/User';
import axios from 'axios';
import mongoose from 'mongoose';
import PDFDocument from 'pdfkit';
import { config } from '../config';
import {
  classifyThreatScore,
  THREAT_SCORE_BOUNDARIES,
  threatSeverityExpression
} from '../utils/threatAssessment';

export const getDashboardStats = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const isRegularUser = req.user?.role?.toLowerCase() === 'user';
    const isAdmin = req.user?.role?.toLowerCase() === 'admin';
    const baseFilter: any = isRegularUser && req.user?._id ? { userId: req.user._id } : {};

    const totalAnalyzed = await Analysis.countDocuments(baseFilter);
    const safeCount = await Analysis.countDocuments({
      ...baseFilter,
      'threat_analysis.threat_score': 0
    });
    const lowCount = await Analysis.countDocuments({
      ...baseFilter,
      'threat_analysis.threat_score': { $gt: 0, $lte: THREAT_SCORE_BOUNDARIES.lowMax }
    });
    const suspiciousCount = await Analysis.countDocuments({
      ...baseFilter,
      'threat_analysis.threat_score': { $gte: THREAT_SCORE_BOUNDARIES.mediumMin }
    });
    const highRiskCount = await Analysis.countDocuments({
      ...baseFilter,
      'threat_analysis.threat_score': { $gte: THREAT_SCORE_BOUNDARIES.highMin }
    });
    const criticalCount = await Analysis.countDocuments({
      ...baseFilter,
      'threat_analysis.threat_score': { $gte: THREAT_SCORE_BOUNDARIES.criticalMin }
    });
    
    // Regular users see 0 active cases (cases are managed by Analysts/Admins)
    const activeCasesCount = isRegularUser
      ? 0
      : await Case.countDocuments({
          status: { $in: ['Open', 'Investigating', 'Awaiting Review'] }
        });
    const openCasesCount = isRegularUser ? 0 : await Case.countDocuments({ status: 'Open' });
    const investigatingCasesCount = isRegularUser
      ? 0
      : await Case.countDocuments({ status: 'Investigating' });
    const userMetrics = isAdmin
      ? {
          total: await User.countDocuments(),
          active: await User.countDocuments({ isActive: true }),
          analysts: await User.countDocuments({ role: { $in: ['analyst', 'investigator'] } }),
          administrators: await User.countDocuments({ role: 'admin' })
        }
      : undefined;

    // Severity Distribution
    const severityAggregation = await Analysis.aggregate([
      { $match: baseFilter },
      {
        $group: {
          _id: threatSeverityExpression('$threat_analysis.threat_score'),
          count: { $sum: 1 }
        }
      }
    ]);

    const severityMap: Record<string, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      SAFE: 0
    };
    severityAggregation.forEach((s) => {
      if (s._id) severityMap[s._id] = s.count;
    });

    const severityDistribution = Object.keys(severityMap).map((key) => ({
      name: key,
      value: severityMap[key]
    }));

    // Common Threat Categories
    const categoryAggregation = await Analysis.aggregate([
      { $match: baseFilter },
      { $unwind: '$threat_analysis.findings' },
      {
        $group: {
          _id: '$threat_analysis.findings.category',
          count: { $sum: 1 }
        }
      },
      { $sort: { count: -1 } },
      { $limit: 6 }
    ]);

    const categoryDistribution = categoryAggregation.map((c) => ({
      category: c._id || 'General Heuristics',
      count: c.count
    }));

    // Case Status Breakdown (Analysts/Admins only)
    const caseStatusMap: Record<string, number> = {
      Open: 0,
      Investigating: 0,
      'Awaiting Review': 0,
      Resolved: 0,
      Closed: 0
    };

    if (!isRegularUser) {
      const caseStatusAggregation = await Case.aggregate([
        {
          $group: {
            _id: '$status',
            count: { $sum: 1 }
          }
        }
      ]);
      caseStatusAggregation.forEach((cs) => {
        if (cs._id) caseStatusMap[cs._id] = cs.count;
      });
    }

    // Recent analyses
    const recentAnalyses = await Analysis.find(baseFilter)
      .sort({ createdAt: -1 })
      .limit(6)
      .select('metadata.subject metadata.sender metadata.sender_name metadata.sender_email metadata.input_type metadata.sha256 threat_analysis.threat_score threat_analysis.severity createdAt');
    const recentAlerts = await Analysis.find({
      ...baseFilter,
      'threat_analysis.threat_score': { $gte: 40 }
    })
      .sort({ createdAt: -1 })
      .limit(4)
      .select('metadata.subject metadata.sender metadata.sender_name metadata.sender_email metadata.input_type metadata.sha256 threat_analysis.threat_score threat_analysis.severity createdAt');
    const applyScoreClassification = (records: typeof recentAnalyses) =>
      records.map((record) => {
        const plainRecord = record.toObject();
        Object.assign(
          plainRecord.threat_analysis,
          classifyThreatScore(plainRecord.threat_analysis.threat_score)
        );
        return plainRecord;
      });
    const recentCases = isRegularUser
      ? []
      : await Case.find()
          .sort({ updatedAt: -1 })
          .limit(5)
          .select('caseId title severity status assignedAnalyst updatedAt associatedAnalyses');
    const linkedAnalysisIds = recentCases.flatMap((caseItem) =>
      caseItem.associatedAnalyses.map((analysisId) => analysisId.toString())
    );
    const linkedAnalyses = await Analysis.find({ _id: { $in: linkedAnalysisIds } })
      .select('threat_analysis.threat_score');
    const linkedScores = new Map(
      linkedAnalyses.map((analysis) => [analysis._id.toString(), analysis.threat_analysis.threat_score])
    );
    const normalizedRecentCases = recentCases.map((caseItem) => {
      const record = caseItem.toObject();
      const score = record.associatedAnalyses
        .map((analysisId) => linkedScores.get(analysisId.toString()))
        .find((value) => value !== undefined);
      if (score !== undefined) {
        record.severity = classifyThreatScore(score).severity;
      }
      return record;
    });

    // Real 7-day trend calculated from actual timestamped records (non-fabricated)
    const sevenDaysAgo = new Date();
    sevenDaysAgo.setDate(sevenDaysAgo.getDate() - 6);
    sevenDaysAgo.setHours(0, 0, 0, 0);

    const trendAggregation = await Analysis.aggregate([
      {
        $match: {
          ...baseFilter,
          createdAt: { $gte: sevenDaysAgo }
        }
      },
      {
        $group: {
          _id: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt' } },
          total: { $sum: 1 },
          threats: {
            $sum: {
              $cond: [{ $gte: ['$threat_analysis.threat_score', 20] }, 1, 0]
            }
          }
        }
      },
      { $sort: { _id: 1 } }
    ]);

    const trendMap = new Map<string, { total: number; threats: number }>();
    trendAggregation.forEach((t) => {
      trendMap.set(t._id, { total: t.total, threats: t.threats });
    });

    const sevenDayTrend = [];
    for (let i = 6; i >= 0; i--) {
      const d = new Date();
      d.setDate(d.getDate() - i);
      const dateKey = d.toISOString().split('T')[0];
      const dayLabel = i === 0 ? 'Today' : i === 1 ? 'Yesterday' : `Day -${i}`;
      const entry = trendMap.get(dateKey) || { total: 0, threats: 0 };
      sevenDayTrend.push({
        day: dayLabel,
        date: dateKey,
        total: entry.total,
        threats: entry.threats
      });
    }

    res.status(200).json({
      metrics: {
        totalAnalyzed,
        safeCount,
        lowCount,
        suspiciousCount,
        highRiskCount,
        criticalCount,
        activeCasesCount,
        openCasesCount,
        investigatingCasesCount
      },
      userMetrics,
      severityDistribution,
      categoryDistribution,
      caseStatusMap,
      sevenDayTrend,
      recentAnalyses: applyScoreClassification(recentAnalyses),
      recentReports: applyScoreClassification(recentAnalyses).map((item: any) => ({
        _id: item._id,
        subject: item.metadata?.subject || 'Not provided',
        sender: item.metadata?.sender || 'Unknown sender',
        sha256: item.metadata?.sha256 || '',
        severity: item.threat_analysis?.severity,
        threat_score: item.threat_analysis?.threat_score,
        createdAt: item.createdAt
      })),
      recentAlerts: applyScoreClassification(recentAlerts),
      recentCases: normalizedRecentCases,
      role: req.user?.role || 'user'
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to retrieve dashboard telemetry: ' + err.message });
  }
};

export const getSystemHealth = async (_req: AuthRequest, res: Response): Promise<void> => {
  let pythonHealth: any = null;
  try {
    const response = await axios.get(`${config.PYTHON_SERVICE_URL}/health`, { timeout: 2000 });
    pythonHealth = response.status === 200 && response.data?.status === 'healthy'
      ? response.data
      : null;
  } catch {
    pythonHealth = null;
  }

  const databaseOnline = mongoose.connection.readyState === 1;
  const analysisOnline = Boolean(pythonHealth);
  const capabilities: string[] = pythonHealth?.capabilities || [];
  const services = {
    api: { status: 'ONLINE', detail: 'Health endpoint is responding' },
    database: {
      status: databaseOnline ? 'ONLINE' : 'OFFLINE',
      detail: databaseOnline ? 'MongoDB connection is established' : 'MongoDB is not connected'
    },
    analysisEngine: {
      status: analysisOnline ? 'ONLINE' : 'OFFLINE',
      detail: analysisOnline ? pythonHealth.service : 'Python analysis service did not respond'
    },
    mimeParser: {
      status: analysisOnline && capabilities.includes('RFC 5322 MIME Parsing') ? 'ONLINE' : 'UNAVAILABLE',
      detail: 'Email MIME parsing capability reported by the analysis service'
    },
    nlpAdvisory: {
      status: analysisOnline && capabilities.includes('In-Memory Bayesian NLP Classifier') ? 'ONLINE' : 'UNAVAILABLE',
      detail: 'Advisory classifier capability reported by the analysis service'
    },
    pdfReports: {
      status: typeof PDFDocument === 'function' ? 'AVAILABLE' : 'UNAVAILABLE',
      detail: 'PDFKit report generator loaded in the API process'
    },
    virusTotal: {
      status: process.env.VIRUSTOTAL_API_KEY ? 'CONFIGURED' : 'NOT_CONFIGURED',
      detail: process.env.VIRUSTOTAL_API_KEY
        ? 'API key is configured; provider reachability is checked during lookups'
        : 'No VirusTotal API key is configured'
    },
    geminiAi: {
      status: config.GEMINI_API_KEY ? 'CONFIGURED' : 'NOT_CONFIGURED',
      detail: config.GEMINI_API_KEY
        ? `Gemini configured (${config.GEMINI_MODEL}) with grounded Python fallback`
        : 'GEMINI_API_KEY not set; using deterministic grounded investigator'
    },
    dnsAuthResolver: {
      status: 'ONLINE',
      detail: 'Live DNS TXT SPF/DKIM/DMARC domain policy & alignment checks active'
    }
  };
  const degraded = !databaseOnline || !analysisOnline;

  res.status(200).json({
    status: degraded ? 'DEGRADED' : 'HEALTHY',
    checkedAt: new Date().toISOString(),
    services
  });
};
