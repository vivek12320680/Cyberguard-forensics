import mongoose, { Document, Schema } from 'mongoose';

export interface IAnalysis extends Document {
  userId: mongoose.Types.ObjectId;
  filename?: string;
  rawEmailSnippet: string;
  rawEmailContent?: string | Buffer;
  metadata: {
    sender: string;
    sender_name?: string;
    sender_email?: string;
    recipient: string;
    cc?: string;
    bcc?: string;
    subject: string;
    date: string;
    date_iso?: string;
    message_id: string;
    in_reply_to?: string;
    references?: string;
    thread_topic?: string;
    x_mailer?: string;
    originating_ip?: string;
    originating_ip_source?: string;
    sending_server?: string;
    reply_to?: string;
    reply_to_relationship?: 'not_provided' | 'matches_from' | 'differs_from' | 'not_comparable';
    return_path?: string;
    input_type?: 'rfc5322_email' | 'body_only' | 'gmail_dom_scan' | 'legacy_unavailable';
    metadata_status?: Record<string, { status: string; verification: string }>;
    header_verification?: string;
    size_bytes: number;
    sha256: string;
    md5: string;
  };
  headers: Record<string, any>;
  received_hops: Array<{
    hop_index: number;
    raw: string;
    from?: string;
    by?: string;
    with?: string;
    ip?: string;
    timestamp?: string;
    ip_analysis?: any;
  }>;
  auth_headers: {
    authentication_results?: string;
    received_spf?: string;
    dkim_signature?: boolean;
    dkim_header?: string;
    arc_results?: string;
    reported_status?: Record<string, any>;
    status_evidence?: Record<string, { source_header: string; evidence: string }>;
  };
  content: {
    plain_text: string;
    html_text?: string;
    plain_snippet: string;
    has_html: boolean;
  };
  urls: Array<{
    url: string;
    normalized_url?: string;
    source: string;
    sources?: string[];
    display_text: string;
    is_mismatched?: boolean;
    heuristic_indicators?: string[];
    protocol?: string;
    hostname?: string;
    domain?: string;
    suspicious_patterns?: string[];
    brand_similarity?: {
      matched_brand: string;
      hostname: string;
      compared_label: string;
      official_domains: string[];
      method: string;
      is_similarity_heuristic: boolean;
    } | null;
    external_reputation?: Record<string, any>;
  }>;
  attachments: Array<{
    filename: string;
    content_type: string;
    size: number;
    sha256: string;
    md5: string;
    extension: string;
    magic_type?: string;
    magic_mismatch?: boolean;
    nested_dangerous_files?: string[];
    html_smuggling_indicators?: string[];
    suspicious_indicators?: string[];
    malware_scan?: Record<string, any>;
  }>;
  threat_analysis: {
    threat_score: number;
    scoring_model?: string;
    score_explanation?: string;
    severity: 'SAFE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
    verdict: string;
    findings_count: number;
    findings: Array<{
      category: string;
      signal: string;
      severity: string;
      points: number;
      description: string;
      evidence?: string;
      advisory_confidence?: number;
    }>;
    phishing_indicators?: Record<string, any>;
    false_positive_assessment?: Record<string, any>;
    scoring_weights?: Record<string, number>;
    uncapped_threat_score?: number;
    score_cap?: number;
    recommendations?: string[];
    plain_language_summary?: string;
    ml_telemetry?: any;
  };
  external_intel?: {
    virustotal?: any;
    urlhaus?: any;
    url_reputation?: {
      status: 'NOT_CHECKED' | 'UNCONFIGURED' | 'UNAVAILABLE' | 'COMPLETED' | 'PARTIAL';
      checked: boolean;
      provider?: string;
      notice: string;
      results?: Array<Record<string, any>>;
    };
    status: string;
    notice?: string;
  };
  associatedCaseId?: mongoose.Types.ObjectId;
  createdAt: Date;
  updatedAt: Date;
}

const AnalysisSchema = new Schema<IAnalysis>(
  {
    userId: { type: Schema.Types.ObjectId, ref: 'User', required: true },
    filename: { type: String },
    rawEmailSnippet: { type: String, default: '' },
    rawEmailContent: { type: Schema.Types.Buffer, select: false },
    metadata: {
      sender: { type: String, default: '' },
      sender_name: { type: String, default: '' },
      sender_email: { type: String, default: '' },
      recipient: { type: String, default: '' },
      cc: { type: String, default: '' },
      bcc: { type: String, default: '' },
      subject: { type: String, default: '' },
      date: { type: String, default: '' },
      date_iso: { type: String, default: '' },
      message_id: { type: String, default: '' },
      in_reply_to: { type: String, default: '' },
      references: { type: String, default: '' },
      thread_topic: { type: String, default: '' },
      x_mailer: { type: String, default: '' },
      originating_ip: { type: String, default: '' },
      originating_ip_source: { type: String, default: '' },
      sending_server: { type: String, default: '' },
      reply_to: { type: String },
      reply_to_relationship: {
        type: String,
        enum: ['not_provided', 'matches_from', 'differs_from', 'not_comparable']
      },
      return_path: { type: String },
      input_type: { type: String, enum: ['rfc5322_email', 'body_only', 'gmail_dom_scan', 'legacy_unavailable'] },
      metadata_status: { type: Schema.Types.Mixed },
      header_verification: { type: String },
      size_bytes: { type: Number, default: 0 },
      sha256: { type: String, required: true, index: true },
      md5: { type: String, default: '' }
    },
    headers: { type: Schema.Types.Mixed, default: {} },
    received_hops: [Schema.Types.Mixed],
    auth_headers: { type: Schema.Types.Mixed, default: {} },
    content: {
      plain_text: { type: String, default: '' },
      html_text: { type: String, default: '' },
      plain_snippet: { type: String, default: '' },
      has_html: { type: Boolean, default: false }
    },
    urls: [Schema.Types.Mixed],
    attachments: [Schema.Types.Mixed],
    threat_analysis: {
      threat_score: { type: Number, required: true, min: 0, max: 100, index: true },
      scoring_model: { type: String },
      score_explanation: { type: String },
      severity: { type: String, enum: ['SAFE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'], required: true, index: true },
      verdict: { type: String, required: true },
      findings_count: { type: Number, default: 0 },
      findings: [Schema.Types.Mixed],
      phishing_indicators: { type: Schema.Types.Mixed },
      false_positive_assessment: { type: Schema.Types.Mixed },
      scoring_weights: { type: Schema.Types.Mixed, default: {} },
      uncapped_threat_score: { type: Number },
      score_cap: { type: Number, default: 100 },
      recommendations: { type: [String], default: [] },
      plain_language_summary: { type: String },
      ml_telemetry: { type: Schema.Types.Mixed }
    },
    external_intel: { type: Schema.Types.Mixed, default: {} },
    associatedCaseId: { type: Schema.Types.ObjectId, ref: 'Case' }
  },
  { timestamps: true }
);

AnalysisSchema.index({ createdAt: -1 });

export const Analysis = mongoose.model<IAnalysis>('Analysis', AnalysisSchema);
