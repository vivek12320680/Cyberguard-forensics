import { Response } from 'express';
import axios from 'axios';
import { domainToASCII } from 'node:url';
import { AuthRequest } from '../middleware/auth';
import { Analysis } from '../models/Analysis';
import { classifyThreatScore } from '../utils/threatAssessment';
import { Case } from '../models/Case';
import { config } from '../config';

export const queryIpIntel = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const { ip } = req.body;
    if (!ip) {
      res.status(400).json({ error: 'IP address required' });
      return;
    }

    try {
      const resp = await axios.post(`${config.PYTHON_SERVICE_URL}/api/intel/ip`, { ip }, { timeout: 3000 });
      res.status(200).json(resp.data);
    } catch (e) {
      console.error('IP intelligence service unavailable:', e);
      res.status(503).json({
        error: 'IP geolocation is temporarily unavailable.',
        status: 'UNAVAILABLE',
        geolocation: null
      });
    }
  } catch (err: any) {
    res.status(500).json({ error: 'IP lookup failure: ' + err.message });
  }
};

export const getCorrelationGraph = async (req: AuthRequest, res: Response): Promise<void> => {
  try {
    const isRegularUser = req.user?.role?.toLowerCase() === 'user';
    const analysisFilter: any = isRegularUser && req.user?._id ? { userId: req.user._id } : {};

    const analyses = await Analysis.find(analysisFilter).sort({ createdAt: -1 }).limit(25);
    const cases = isRegularUser ? [] : await Case.find().sort({ createdAt: -1 }).limit(15);
    const liveLocationSource = 'ipwho.is Live Telemetry';
    const nodes = new Map<string, any>();
    const links = new Map<string, { source: string; target: string; label: string; analysisIds: Set<string> }>();
    const evidenceByNode = new Map<string, Set<string>>();

    const addEvidenceNode = (node: any, analysisId: string): void => {
      if (!nodes.has(node.id)) nodes.set(node.id, node);
      let relatedAnalyses = evidenceByNode.get(node.id);
      if (!relatedAnalyses) {
        relatedAnalyses = new Set<string>();
        evidenceByNode.set(node.id, relatedAnalyses);
      }
      relatedAnalyses.add(analysisId);
      nodes.get(node.id).data.analysis_count = relatedAnalyses.size;
    };

    const addLink = (source: string, target: string, label: string, analysisId: string): void => {
      const key = `${source}|${target}|${label}`;
      let link = links.get(key);
      if (!link) {
        link = { source, target, label, analysisIds: new Set<string>() };
        links.set(key, link);
      }
      link.analysisIds.add(analysisId);
    };

    const senderDomain = (sender: string): string | null => {
      const match = sender.match(/<[^<>]*@([^<>\s]+)>|[^<>\s@]+@([^<>\s]+)/);
      const candidate = (match?.[1] || match?.[2] || '')
        .replace(/[.,;:]+$/, '')
        .replace(/\.$/, '')
        .toLowerCase();
      const asciiDomain = domainToASCII(candidate);
      return asciiDomain && /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(asciiDomain)
        ? asciiDomain
        : null;
    };

    analyses.forEach((analysis) => {
      const analysisId = analysis._id.toString();
      const emailNodeId = `email_${analysisId}`;
      nodes.set(emailNodeId, {
        id: emailNodeId,
        label: analysis.metadata.subject || 'Not provided',
        type: 'email',
        severity: classifyThreatScore(analysis.threat_analysis.threat_score).severity,
        score: analysis.threat_analysis.threat_score,
        data: {
          analysisId,
          sender: analysis.metadata.sender,
          analyzedAt: analysis.createdAt
        }
      });

      const domain = senderDomain(analysis.metadata.sender || '');
      if (domain) {
        const domainNodeId = `domain_${domain}`;
        addEvidenceNode({
          id: domainNodeId,
          label: domain,
          type: 'domain',
          data: { domain }
        }, analysisId);
        addLink(emailNodeId, domainNodeId, 'Sender address uses this domain', analysisId);
      }

      (analysis.received_hops || []).forEach((hop: any) => {
        if (!hop.ip || !hop.ip_analysis?.is_public) return;

        const ip = String(hop.ip).trim().toLowerCase();
        const ipNodeId = `ip_${ip}`;
        const storedGeo = hop.ip_analysis.geolocation;
        const coordinatesAreValid =
          storedGeo?.source === liveLocationSource &&
          Number.isFinite(storedGeo.latitude) &&
          Number.isFinite(storedGeo.longitude) &&
          storedGeo.latitude >= -90 &&
          storedGeo.latitude <= 90 &&
          storedGeo.longitude >= -180 &&
          storedGeo.longitude <= 180;
        const existingIpNode = nodes.get(ipNodeId);
        const ipNode = existingIpNode || {
          id: ipNodeId,
          label: ip,
          type: 'ip',
          data: {
            ip,
            addressType: 'Public IP listed in a Received header',
            location: coordinatesAreValid
              ? `${storedGeo.city}, ${storedGeo.country}`
              : 'No current verified location available',
            locationSource: coordinatesAreValid ? storedGeo.source : undefined,
            evidenceNote: 'Received header entries can be forged and are not independently authenticated here.'
          }
        };
        if (existingIpNode && coordinatesAreValid && !existingIpNode.data.locationSource) {
          existingIpNode.data.location = `${storedGeo.city}, ${storedGeo.country}`;
          existingIpNode.data.locationSource = storedGeo.source;
        }
        addEvidenceNode(ipNode, analysisId);
        addLink(emailNodeId, ipNodeId, 'IP appears in a Received header', analysisId);
      });

      (analysis.attachments || []).forEach((attachment: any) => {
        const sha256 = typeof attachment.sha256 === 'string' ? attachment.sha256.toLowerCase() : '';
        if (!/^[a-f0-9]{64}$/.test(sha256)) return;

        const attachmentNodeId = `attachment_${sha256}`;
        const attachmentNode = nodes.get(attachmentNodeId) || {
          id: attachmentNodeId,
          label: attachment.filename || `SHA-256 ${sha256.slice(0, 12)}…`,
          type: 'attachment',
          data: { sha256, sizeBytes: attachment.size }
        };
        addEvidenceNode(attachmentNode, analysisId);
        addLink(emailNodeId, attachmentNodeId, 'Same SHA-256 attachment', analysisId);
      });
    });

    cases.forEach((incident) => {
      const caseNodeId = `case_${incident._id}`;
      nodes.set(caseNodeId, {
        id: caseNodeId,
        label: `${incident.caseId}: ${incident.title}`,
        type: 'case',
        severity: incident.severity,
        data: { caseId: incident.caseId, status: incident.status }
      });

      incident.associatedAnalyses.forEach((analysisId: any) => {
        const emailNodeId = `email_${analysisId.toString()}`;
        if (nodes.has(emailNodeId)) {
          addLink(caseNodeId, emailNodeId, 'Analysis included in this case', analysisId.toString());
        }
      });
    });

    res.status(200).json({
      nodes: Array.from(nodes.values()),
      links: Array.from(links.values()).map(({ source, target, label, analysisIds }) => ({
        source,
        target,
        label,
        analysis_count: analysisIds.size
      })),
      scope: {
        analyses_included: analyses.length,
        analysis_limit: 25,
        cases_included: cases.length,
        case_limit: 15
      }
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to build correlation graph: ' + err.message });
  }
};
