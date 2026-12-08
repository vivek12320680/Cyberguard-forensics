import React, { useState } from 'react';
import { ShieldCheck, Copy, Check, X, Lock } from 'lucide-react';
import { api } from '../../services/api';

interface EvidenceHashModalProps {
  analysisId: string;
  isOpen: boolean;
  onClose: () => void;
  recordedHash: string;
}

export const EvidenceHashModal: React.FC<EvidenceHashModalProps> = ({
  analysisId,
  isOpen,
  onClose,
  recordedHash
}) => {
  const [copied, setCopied] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [verificationData, setVerificationData] = useState<any>(null);
  const [verificationError, setVerificationError] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleVerify = async () => {
    setVerifying(true);
    setVerificationError(null);
    try {
      const res = await api.verifyEvidenceHash(analysisId);
      setVerificationData(res);
    } catch (err: any) {
      setVerificationError(err.message || 'Evidence verification could not be completed.');
    } finally {
      setVerifying(false);
    }
  };

  const copyHash = () => {
    navigator.clipboard.writeText(recordedHash);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-sm p-4">
      <div className="bg-white rounded-xl shadow-xl max-w-lg w-full border border-slate-200 overflow-hidden animate-in fade-in zoom-in-95 duration-150">
        <div className="p-5 border-b border-slate-200 flex items-center justify-between bg-slate-50">
          <div className="flex items-center gap-2 text-slate-900 font-semibold text-base">
            <Lock className="text-blue-600" size={18} />
            Cryptographic Evidence Verification (SHA-256)
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-slate-600 transition-colors p-1"
          >
            <X size={18} />
          </button>
        </div>

        <div className="p-6 space-y-5">
          <div>
            <label className="text-xs font-semibold text-slate-500 uppercase tracking-wider block mb-1.5">
              Preserved Container Digest (SHA-256)
            </label>
            <div className="flex items-center gap-2 bg-slate-50 p-2.5 rounded-lg border border-slate-200">
              <span className="font-mono text-xs text-slate-800 break-all select-all flex-1">
                {recordedHash}
              </span>
              <button
                onClick={copyHash}
                title="Copy hash"
                className="p-1.5 hover:bg-slate-200 rounded text-slate-600 transition-colors"
              >
                {copied ? <Check size={16} className="text-emerald-600" /> : <Copy size={16} />}
              </button>
            </div>
          </div>

          <div className="bg-blue-50/70 border border-blue-200 rounded-lg p-3.5 text-xs text-blue-900 space-y-1">
            <p className="font-semibold flex items-center gap-1.5">
              <ShieldCheck size={14} className="text-blue-700" />
              ISO/IEC 27037 & NIST SP 800-86 Preservation Protocol
            </p>
            <p className="text-blue-700/90 leading-relaxed">
              A matching digest confirms the preserved email bytes match the recorded SHA-256 value. It does not by itself prove immutable storage or sender authenticity.
            </p>
          </div>

          {verificationData ? (
            <div className={`rounded-lg border p-4 space-y-2 ${
              verificationData.verified
                ? 'border-emerald-200 bg-emerald-50'
                : verificationData.status === 'EVIDENCE_UNAVAILABLE'
                  ? 'border-amber-200 bg-amber-50'
                  : 'border-red-200 bg-red-50'
            }`}>
              <div className={`flex items-center gap-2 font-semibold text-xs ${
                verificationData.verified ? 'text-emerald-800' : verificationData.status === 'EVIDENCE_UNAVAILABLE' ? 'text-amber-800' : 'text-red-800'
              }`}>
                {verificationData.verified
                  ? <Check size={16} className="text-emerald-600" />
                  : <Lock size={16} className={verificationData.status === 'EVIDENCE_UNAVAILABLE' ? 'text-amber-600' : 'text-red-600'} />}
                Evidence Check: {verificationData.status}
              </div>
              <p className="text-xs text-slate-700">
                Algorithm: <span className="font-mono">{verificationData.algorithm}</span>
                {verificationData.verified ? ' | Recomputed digest matches' : verificationData.status === 'EVIDENCE_UNAVAILABLE' ? ' | Original bytes unavailable' : ' | Recomputed digest does not match'}
              </p>
              <p className="text-[11px] text-slate-600">
                {verificationData.chainOfCustodyNotice}
              </p>
            </div>
          ) : (
            <div className="flex justify-end pt-2">
              <button
                onClick={handleVerify}
                disabled={verifying}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-colors disabled:opacity-50"
              >
                <ShieldCheck size={15} />
                {verifying ? 'Checking Ledger...' : 'Validate Evidence Hash'}
              </button>
            </div>
          )}
          {verificationError && (
            <p role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-700">{verificationError}</p>
          )}
        </div>

        <div className="p-4 bg-slate-50 border-t border-slate-200 flex justify-end">
          <button
            onClick={onClose}
            className="px-4 py-2 bg-white border border-slate-300 hover:bg-slate-100 text-slate-700 text-xs font-medium rounded-lg transition-colors"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
