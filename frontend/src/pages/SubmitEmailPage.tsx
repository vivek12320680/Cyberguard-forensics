import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { api } from '../services/api';
import {
  UploadCloud,
  FileText,
  Sparkles,
  ShieldCheck,
  AlertCircle,
  ArrowRight,
  Code2,
  FileCode
} from 'lucide-react';

const SAMPLE_FIXTURES = {
  paypal_phish: {
    name: 'PayPal Phishing Credential Theft',
    badge: 'Critical Phishing',
    raw: `From: "PayPal Security Support" <security@paypal-verification-alert.com>
To: victim.user@corporate.org
Subject: CRITICAL: Immediate Account Suspension - Security Violation Detected
Date: Wed, 21 Oct 2026 14:15:20 +0000
Message-ID: <20261021141520.89124.paypal@alert-server.com>
Return-Path: <bounce@unauthorized-mailer-node.net>
Reply-To: dispute-center@paypa1-recovery.ru
Received: from mail-relay.unauthorized-mailer-node.net ([185.220.101.5])
	by mx.corporate.org with ESMTP id m1852201015
	for <victim.user@corporate.org>; Wed, 21 Oct 2026 14:15:22 +0000
Received-SPF: fail (mx.corporate.org: domain of paypal-verification-alert.com does not designate 185.220.101.5 as permitted sender)
Authentication-Results: mx.corporate.org;
	spf=fail (sender IP is 185.220.101.5) smtp.mailfrom=bounce@unauthorized-mailer-node.net;
	dkim=fail header.d=paypal-verification-alert.com;
	dmarc=fail (p=none dis=none) header.from=paypal-verification-alert.com
Content-Type: text/html; charset="UTF-8"

<!DOCTYPE html>
<html>
<body>
  <h2>URGENT: Your PayPal Account Has Been Suspended</h2>
  <p>Dear Customer,</p>
  <p>We detected unauthorized login attempts from Moscow, Russia. Your account features have been locked within 24 hours.</p>
  <p><a href="http://185.220.101.5/sec/login?token=8923fae9">https://www.paypal.com/signin/restore-account</a></p>
  <p>Verify your password immediately to avoid forfeiture.</p>
</body>
</html>`
  },
  ceo_bec: {
    name: 'Executive Wire Transfer Fraud (BEC)',
    badge: 'High BEC Fraud',
    raw: `From: "Arthur Vance, Chief Executive Officer" <ceo@globalenterprise-corp.com>
To: finance.controller@globalenterprise-corp.com
Subject: URGENT & CONFIDENTIAL: Time-Sensitive Acquisition Wire Transfer
Date: Wed, 21 Oct 2026 15:40:12 +0000
Message-ID: <20261021154012.77123.ceo@globalenterprise-corp.com>
Return-Path: <exec-drop@bulletproof-relay.com>
Reply-To: ceo.vance.private.office@secure-offshore-mail.com
Received: from mx-outbound.bulletproof-relay.com ([194.26.29.112])
	by corporate-gateway.globalenterprise-corp.com with ESMTP id corp99281
	for <finance.controller@globalenterprise-corp.com>; Wed, 21 Oct 2026 15:40:14 +0000
Received-SPF: softfail
Content-Type: text/plain; charset="UTF-8"

Hi,

I am in back-to-back board meetings regarding our confidential Q4 strategic acquisition. 
Please immediately process a bank wire transfer of $142,500.00 USD to our escrow partner account before 5:00 PM EST.

Reply directly to this email for wiring instructions. Do not discuss with the team due to SEC disclosure embargo.

Arthur Vance
CEO`
  },
  executable_att: {
    name: 'Disguised Double-Extension Attachment',
    badge: 'Critical Malware',
    raw: `From: "Global Billing Service" <billing@invoicing-portals-cdn.net>
To: accounts.payable@corporate.org
Subject: Overdue Notice: Outstanding Invoice INV-882910 Requires Immediate Settlement
Date: Wed, 21 Oct 2026 09:20:10 +0000
Message-ID: <9918239.invoicing@cdn-host.net>
Received: from unknown-vps.leaseweb.net ([185.220.101.5])
	by mx.corporate.org with ESMTP id inv0991;
Received-SPF: softfail
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="----=_Part_991823_10293847"

------=_Part_991823_10293847
Content-Type: text/plain; charset="UTF-8"

Please find your overdue invoice INV-882910 attached below.
Review and remit within 24 hours to prevent legal penalties.

Accounts Receivable
------=_Part_991823_10293847
Content-Type: application/octet-stream; name="Overdue_Invoice_INV9928.pdf.exe"
Content-Disposition: attachment; filename="Overdue_Invoice_INV9928.pdf.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
------=_Part_991823_10293847--`
  },
  clean_newsletter: {
    name: 'Legitimate Cloud Security Newsletter',
    badge: 'Clean / Safe',
    raw: `From: "Cloud Security Weekly" <news@cloudsec-weekly.org>
To: analyst@corporate.org
Subject: Cloud Security Weekly Digest #142: Zero Trust Architecture Patterns
Date: Wed, 21 Oct 2026 08:00:00 +0000
Message-ID: <digest.142.2026@cloudsec-weekly.org>
Received: from mail-relay.google.com ([209.85.220.41])
	by mx.corporate.org with ESMTPS id goog9921;
Received-SPF: pass (mx.corporate.org: domain of cloudsec-weekly.org designates 209.85.220.41 as permitted sender)
DKIM-Signature: v=1; a=rsa-sha256; d=cloudsec-weekly.org; s=2026mail;
Authentication-Results: mx.corporate.org; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/html; charset="UTF-8"

<!DOCTYPE html>
<html>
<body>
  <h2>Cloud Security Weekly — Edition #142</h2>
  <p>Welcome to this week's review of zero trust architecture and cloud telemetry.</p>
  <p><a href="https://cloudsec-weekly.org/articles/zero-trust">Zero Trust Guide</a></p>
</body>
</html>`
  }
};

export const SubmitEmailPage: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'upload' | 'paste'>('paste');
  const [rawEmail, setRawEmail] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const navigate = useNavigate();

  const handlePasteSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rawEmail.trim()) {
      setError('Please paste RFC 5322 email text');
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const res = await api.analyzeRaw({
        raw_email: rawEmail,
        filename: 'pasted_submission.eml'
      });
      navigate(`/analysis/${res.analysis._id}`);
    } catch (err: any) {
      setError(err.message || 'Analysis submission failed');
    } finally {
      setLoading(false);
    }
  };

  const handleFileUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      setError('Please select an .eml email file');
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const res = await api.uploadEml(selectedFile);
      navigate(`/analysis/${res.analysis._id}`);
    } catch (err: any) {
      setError(err.message || 'File ingestion failed');
    } finally {
      setLoading(false);
    }
  };

  const loadFixture = (key: keyof typeof SAMPLE_FIXTURES) => {
    setRawEmail(SAMPLE_FIXTURES[key].raw);
    setActiveTab('paste');
    setError(null);
  };

  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      setSelectedFile(e.dataTransfer.files[0]);
      setActiveTab('upload');
    }
  };

  return (
    <div className="space-y-6">
      <div className="pb-2 border-b border-slate-200">
        <h2 className="text-xl font-bold text-slate-900 tracking-tight">
          Email Ingestion & Forensic Parsing Engine
        </h2>
        <p className="text-xs text-slate-500 mt-0.5">
          Submit suspicious emails for multi-layered RFC analysis, SPF/DKIM validation, and explainable threat scoring
        </p>
      </div>

      {error && (
        <div className="bg-red-50 border border-red-200 rounded-lg p-3 text-xs text-red-700 flex items-start gap-2">
          <AlertCircle size={16} className="shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {/* Preset Demonstrations Row */}
      <div className="forensic-card p-4 bg-white">
        <div className="flex items-center gap-2 mb-2 text-xs font-bold text-slate-800">
          <Sparkles size={14} className="text-blue-600" />
          <span>Pre-Loaded SIH Capstone Test Fixtures (1-Click Triage):</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          {Object.entries(SAMPLE_FIXTURES).map(([key, item]) => (
            <button
              key={key}
              type="button"
              onClick={() => loadFixture(key as any)}
              className="p-3 text-left bg-slate-50 hover:bg-blue-50 border border-slate-200 hover:border-blue-300 rounded-lg transition-all group"
            >
              <div className="flex items-center justify-between mb-1">
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white border border-slate-200 font-semibold text-slate-700">
                  {item.badge}
                </span>
                <ArrowRight size={13} className="text-slate-400 group-hover:text-blue-600 transition-transform group-hover:translate-x-0.5" />
              </div>
              <p className="text-xs font-semibold text-slate-900 group-hover:text-blue-900">
                {item.name}
              </p>
            </button>
          ))}
        </div>
      </div>

      {/* Main Submission Form */}
      <div className="forensic-card bg-white overflow-hidden">
        {/* Ingestion Tabs */}
        <div className="flex border-b border-slate-200 bg-slate-50/70 text-xs font-semibold">
          <button
            type="button"
            onClick={() => setActiveTab('paste')}
            className={`py-3 px-6 flex items-center gap-2 transition-colors ${
              activeTab === 'paste'
                ? 'bg-white border-b-2 border-blue-600 text-blue-600 font-bold'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <FileCode size={16} />
            <span>Paste Raw RFC 5322 Content</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('upload')}
            className={`py-3 px-6 flex items-center gap-2 transition-colors ${
              activeTab === 'upload'
                ? 'bg-white border-b-2 border-blue-600 text-blue-600 font-bold'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <UploadCloud size={16} />
            <span>Upload .EML / MIME Container</span>
          </button>
        </div>

        <div className="p-6">
          {activeTab === 'paste' ? (
            <form onSubmit={handlePasteSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-slate-700 mb-1">
                  Raw Email Headers & MIME Body Stream
                </label>
                <textarea
                  rows={14}
                  value={rawEmail}
                  onChange={(e) => setRawEmail(e.target.value)}
                  placeholder="Paste RFC 5322 headers and body (e.g. From: ..., Subject: ..., Received: ...) or click any demo fixture above..."
                  className="w-full p-3 font-mono text-xs text-slate-800 bg-slate-50 border border-slate-300 rounded-lg focus:outline-none focus:ring-1 focus:ring-blue-500 focus:border-blue-500"
                />
              </div>

              <div className="flex items-center justify-between pt-2">
                <span className="text-[11px] text-slate-500 flex items-center gap-1.5">
                  <ShieldCheck size={14} className="text-emerald-600" />
                  SHA-256 evidence digest will be calculated immediately upon ingestion.
                </span>

                <button
                  type="submit"
                  disabled={loading || !rawEmail.trim()}
                  className="px-5 py-2.5 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white rounded-lg text-xs font-semibold shadow-xs flex items-center gap-2 transition-colors"
                >
                  <span>{loading ? 'Executing Forensic Parsing...' : 'Parse & Score Threat'}</span>
                  <ArrowRight size={14} />
                </button>
              </div>
            </form>
          ) : (
            <form onSubmit={handleFileUpload} className="space-y-5">
              <div
                onDragEnter={handleDrag}
                onDragLeave={handleDrag}
                onDragOver={handleDrag}
                onDrop={handleDrop}
                className={`border-2 border-dashed rounded-xl p-10 text-center transition-colors ${
                  dragActive ? 'border-blue-500 bg-blue-50/50' : 'border-slate-300 hover:border-slate-400 bg-slate-50/50'
                }`}
              >
                <UploadCloud size={40} className="mx-auto text-slate-400 mb-3" />
                <p className="text-sm font-semibold text-slate-700 mb-1">
                  Drag and drop raw .EML or .MSG forensic container
                </p>
                <p className="text-xs text-slate-500 mb-4">
                  Maximum file size: 25 MB • Preserved for chain of custody
                </p>

                <input
                  type="file"
                  id="file-upload"
                  accept=".eml,.msg,message/rfc822"
                  onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                  className="hidden"
                />
                <label
                  htmlFor="file-upload"
                  className="px-4 py-2 bg-white border border-slate-300 hover:bg-slate-100 text-slate-700 text-xs font-semibold rounded-lg cursor-pointer transition-colors inline-block"
                >
                  Select File from Disk
                </label>

                {selectedFile && (
                  <div className="mt-4 p-3 bg-white border border-slate-200 rounded-lg inline-flex items-center gap-2 text-xs font-mono text-slate-800">
                    <FileText size={15} className="text-blue-600" />
                    <span>{selectedFile.name}</span>
                    <span className="text-slate-400">({(selectedFile.size / 1024).toFixed(1)} KB)</span>
                  </div>
                )}
              </div>

              <div className="flex items-center justify-between pt-2">
                <span className="text-[11px] text-slate-500">
                  Untrusted input safety sandbox active. Scripts and payloads are never executed.
                </span>

                <button
                  type="submit"
                  disabled={loading || !selectedFile}
                  className="px-5 py-2.5 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white rounded-lg text-xs font-semibold shadow-xs flex items-center gap-2 transition-colors"
                >
                  <span>{loading ? 'Ingesting Container...' : 'Execute Ingestion & Forensics'}</span>
                  <ArrowRight size={14} />
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  );
};
