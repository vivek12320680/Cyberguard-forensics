export type ThreatSeverity = 'SAFE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface ThreatFindingSummary {
  category?: string;
  signal?: string;
  points?: number;
  evidence?: string;
  description?: string;
}

export interface ThreatContext {
  subject?: string;
  sender?: string;
  sender_name?: string;
  sender_email?: string;
  plain_text?: string;
}

export interface ThreatAssessment {
  threat_score: number;
  severity: ThreatSeverity | string;
  verdict: string;
  findings?: ThreatFindingSummary[];
  recommendations?: string[];
  plain_language_summary?: string;
}

export const THREAT_SCORE_BOUNDARIES = {
  safe: 0,
  lowMax: 19,
  mediumMin: 20,
  mediumMax: 39,
  highMin: 40,
  highMax: 69,
  criticalMin: 70
} as const;

const THREAT_VERDICTS: Record<ThreatSeverity, string> = {
  SAFE: 'CLEAN / BENIGN',
  LOW: 'LOW RISK / MINOR ANOMALIES',
  MEDIUM: 'MEDIUM RISK / REVIEW RECOMMENDED',
  HIGH: 'HIGH RISK / ANALYST REVIEW REQUIRED',
  CRITICAL: 'CRITICAL RISK / IMMEDIATE SECURITY REVIEW REQUIRED'
};

export const classifyThreatScore = (score: number): { severity: ThreatSeverity; verdict: string } => {
  const { lowMax, mediumMin, mediumMax, highMin, highMax, criticalMin } = THREAT_SCORE_BOUNDARIES;
  const severity: ThreatSeverity = score >= criticalMin
    ? 'CRITICAL'
    : score >= highMin && score <= highMax
      ? 'HIGH'
      : score >= mediumMin && score <= mediumMax
        ? 'MEDIUM'
        : score > 0 && score <= lowMax
          ? 'LOW'
          : 'SAFE';
  return { severity, verdict: THREAT_VERDICTS[severity] };
};

export const scoreRangeForSeverity = (severity: string): Record<string, number> | undefined => {
  const { lowMax, mediumMin, mediumMax, highMin, highMax, criticalMin } = THREAT_SCORE_BOUNDARIES;
  switch (severity) {
    case 'SAFE': return { $eq: 0 };
    case 'LOW': return { $gt: 0, $lte: lowMax };
    case 'MEDIUM': return { $gte: mediumMin, $lte: mediumMax };
    case 'HIGH': return { $gte: highMin, $lte: highMax };
    case 'CRITICAL': return { $gte: criticalMin };
    default: return undefined;
  }
};

export const threatSeverityExpression = (scoreExpression: string) => {
  const { lowMax, mediumMin, mediumMax, highMin, highMax } = THREAT_SCORE_BOUNDARIES;
  return {
    $switch: {
      branches: [
        { case: { $eq: [scoreExpression, 0] }, then: 'SAFE' },
        {
          case: { $and: [{ $gt: [scoreExpression, 0] }, { $lte: [scoreExpression, lowMax] }] },
          then: 'LOW'
        },
        {
          case: { $and: [{ $gte: [scoreExpression, mediumMin] }, { $lte: [scoreExpression, mediumMax] }] },
          then: 'MEDIUM'
        },
        {
          case: { $and: [{ $gte: [scoreExpression, highMin] }, { $lte: [scoreExpression, highMax] }] },
          then: 'HIGH'
        }
      ],
      default: 'CRITICAL'
    }
  };
};

export const recommendationsForThreatScore = (
  score: number,
  findings: ThreatFindingSummary[] = [],
  context: ThreatContext = {}
): string[] => {
  if (score === 0) {
    return [
      'No suspicious indicators were identified in the available evidence.',
      'Continue normal security practices.'
    ];
  }

  const { severity } = classifyThreatScore(score);
  const findingText = findings
    .map((finding) => `${finding.signal || ''} ${finding.evidence || ''} ${finding.description || ''}`)
    .join(' ');
  const contextText = [
    context.subject,
    context.sender,
    context.sender_name,
    context.sender_email,
    context.plain_text
  ].filter(Boolean).join(' ');
  const hasCredentials = /credential|password|login|sign.?in/i.test(findingText);
  const hasAccountContext = /account|suspend|credential|password|bank|sbi/i.test(`${findingText} ${contextText}`);
  const hasBankContext = /\b(?:bank|sbi|state bank of india)\b/i.test(contextText);
  const hasUrlFinding = findings.some(
    (finding) => finding.category === 'URL & Domain Intelligence' && (finding.points || 0) > 0
  );
  const recommendations = [
    hasUrlFinding
      ? 'Do not click suspicious links identified in this email.'
      : 'Do not click links in this suspicious email until the sender is verified.'
  ];

  if (hasCredentials) {
    recommendations.push('Do not submit passwords, verification codes, or account credentials in response to this email.');
    if (hasBankContext) {
      recommendations.push("Verify account-related messages through the bank's independently obtained official website or contact channel.");
      recommendations.push('If credentials were already entered, change them through the bank’s official channel and contact the bank.');
    } else {
      recommendations.push('Verify account-related requests through a service provider’s independently obtained official website or contact channel.');
      recommendations.push('If credentials were already entered, change them through the provider’s official channel and contact its support team.');
    }
  } else {
    recommendations.push('Do not submit passwords, verification codes, or payment details in response to this email.');
  }

  if (hasAccountContext && !hasCredentials) {
    recommendations.push('Verify account-related messages using a contact channel obtained independently of this email.');
  }
  recommendations.push("Report this email as suspicious using your organization's security reporting process.");
  recommendations.push('Preserve the original email and its headers for follow-up review.');

  if (severity === 'CRITICAL' || severity === 'HIGH') {
    recommendations.push(
      'Escalate to a forensic analyst or security operations team promptly; header-reported authentication results are not independently verified.'
    );
  } else if (severity === 'MEDIUM') {
    recommendations.push(
      'Escalate to an analyst if the request involves account access, sensitive information, or a payment.'
    );
  } else {
    recommendations.push(
      'If the sender or request cannot be verified independently, ask your security team to review it.'
    );
  }

  if (findings.some((finding) => finding.category === 'Attachment Forensics' && (finding.points || 0) > 0)) {
    recommendations.push(
      'Do not open or execute the flagged attachment; retain it for controlled analyst examination.'
    );
  }

  return recommendations;
};

export const plainLanguageSummaryForThreatScore = (score: number): string => {
  const { severity } = classifyThreatScore(score);
  if (severity === 'SAFE') {
    return 'No suspicious indicators were identified in the available evidence. Continue normal security practices.';
  }
  if (severity === 'LOW') {
    return 'A small number of warning signs were detected. Verify the sender before clicking links, opening attachments, or sharing information.';
  }
  if (severity === 'MEDIUM') {
    return 'This email has evidence-backed warning signs. Do not follow links or provide credentials until you verify the sender independently.';
  }
  if (severity === 'HIGH') {
    return 'Several significant warning signs were detected. Avoid interacting with this email and ask your security team to review it.';
  }
  return 'Multiple serious warning signs were detected. Do not interact with this email and escalate it to your security team promptly.';
};

export const normalizeThreatAssessment = <T extends ThreatAssessment>(
  assessment: T,
  context: ThreatContext = {}
): T => {
  const classification = classifyThreatScore(assessment.threat_score);
  return {
    ...assessment,
    ...classification,
    recommendations: recommendationsForThreatScore(assessment.threat_score, assessment.findings, context),
    plain_language_summary: plainLanguageSummaryForThreatScore(assessment.threat_score)
  };
};
