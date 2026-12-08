import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import {
  Settings,
  Shield,
  Key,
  Database,
  Sliders,
  CheckCircle2,
  Save,
  Lock
} from 'lucide-react';

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();
  const navigate = useNavigate();

  const [vtKey, setVtKey] = useState(localStorage.getItem('vt_api_key') || '');
  const [liveLookup, setLiveLookup] = useState(true);
  const [authWeight, setAuthWeight] = useState(35);
  const [urlWeight, setUrlWeight] = useState(25);
  const [attWeight, setAttWeight] = useState(30);
  const [saved, setSaved] = useState(false);

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    localStorage.setItem('vt_api_key', vtKey);
    setSaved(true);
    setTimeout(() => setSaved(false), 2500);
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="pb-2 border-b border-slate-200">
        <h2 className="text-xl font-bold text-slate-900 tracking-tight flex items-center gap-2">
          <Settings size={22} className="text-blue-600" />
          <span>Analyst Settings & Forensic Integration Parameters</span>
        </h2>
        <p className="text-xs text-slate-500 mt-0.5">
          Configure external threat telemetry connectors, authentication scoring weights, and user session attributes
        </p>
      </div>

      {saved && (
        <div className="bg-emerald-50 border border-emerald-200 text-emerald-800 text-xs p-3 rounded-lg flex items-center gap-2">
          <CheckCircle2 size={16} className="text-emerald-600" />
          <span>Integration settings persisted successfully.</span>
        </div>
      )}

      {/* Analyst Profile Card */}
      <div className="forensic-card p-5 bg-white space-y-4">
        <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
          <Shield size={16} className="text-blue-600" />
          <span>Active Forensic Investigator Profile</span>
        </h3>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div>
            <label className="text-slate-400 block font-semibold mb-1">Analyst Full Name</label>
            <input
              type="text"
              disabled
              value={user?.name || 'Lead Forensics Analyst'}
              className="w-full bg-slate-50 border border-slate-200 p-2 rounded-lg text-slate-800 font-medium cursor-not-allowed"
            />
          </div>

          <section className="forensic-card flex flex-col gap-4 bg-white p-5 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900">
                <Lock size={16} className="text-blue-600" />
                Password security
              </h3>
              <p className="mt-1 text-xs text-slate-500">
                Change the password for your {user?.role || 'user'} account.
              </p>
            </div>
            <button
              type="button"
              onClick={() => navigate('/change-password')}
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-blue-700"
            >
              Change password
            </button>
          </section>

          <div>
            <label className="text-slate-400 block font-semibold mb-1">Official Email</label>
            <input
              type="text"
              disabled
              value={user?.email || 'analyst@forensics.sih.gov'}
              className="w-full bg-slate-50 border border-slate-200 p-2 rounded-lg text-slate-800 font-medium cursor-not-allowed"
            />
          </div>

          <div>
            <label className="text-slate-400 block font-semibold mb-1">Access Role</label>
            <input
              type="text"
              disabled
              value={user?.role?.toUpperCase() || 'ADMINISTRATOR'}
              className="w-full bg-slate-50 border border-slate-200 p-2 rounded-lg text-slate-800 font-medium cursor-not-allowed"
            />
          </div>

          <div>
            <label className="text-slate-400 block font-semibold mb-1">Division / Organization</label>
            <input
              type="text"
              disabled
              value={user?.organization || 'CERT Cyber Forensics Division'}
              className="w-full bg-slate-50 border border-slate-200 p-2 rounded-lg text-slate-800 font-medium cursor-not-allowed"
            />
          </div>
        </div>
      </div>

      {/* Integrations Form */}
      <form onSubmit={handleSave} className="forensic-card p-5 bg-white space-y-5">
        <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
          <Key size={16} className="text-teal-600" />
          <span>Threat Intelligence API Credentials (Optional)</span>
        </h3>

        <div className="space-y-4 text-xs">
          <div>
            <label className="block text-slate-700 font-semibold mb-1">
              VirusTotal v3 Intelligence API Key
            </label>
            <input
              type="password"
              value={vtKey}
              onChange={(e) => setVtKey(e.target.value)}
              placeholder="e.g. 7481b29a8f... (Optional; offline engine functions autonomously)"
              className="w-full bg-slate-50 border border-slate-300 p-2 rounded-lg text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500 font-mono"
            />
            <span className="text-[11px] text-slate-500 block mt-1">
              When left blank, the platform employs high-fidelity local heuristics and deterministic threat models.
            </span>
          </div>

          <div className="pt-2 border-t border-slate-100 flex items-center justify-between">
            <div>
              <span className="text-slate-900 font-semibold block">Live Autonomous System Geolocation Query</span>
              <span className="text-slate-500 text-[11px]">Query public IP-API endpoints for real-time ASN and routing telemetry.</span>
            </div>
            <input
              type="checkbox"
              checked={liveLookup}
              onChange={(e) => setLiveLookup(e.target.checked)}
              className="h-4 w-4 text-blue-600 rounded border-slate-300"
            />
          </div>
        </div>

        {/* Scoring Weights Configuration */}
        <div className="pt-4 border-t border-slate-100 space-y-3">
          <h4 className="text-xs font-bold uppercase tracking-wider text-slate-700 flex items-center gap-1.5">
            <Sliders size={14} className="text-slate-500" />
            <span>Detection Engine Weight Distribution</span>
          </h4>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
            <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
              <span className="text-slate-600 block mb-1">Auth & Spoofing Max</span>
              <span className="text-base font-bold font-mono text-blue-700">{authWeight} pts</span>
            </div>
            <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
              <span className="text-slate-600 block mb-1">URL & Domain Max</span>
              <span className="text-base font-bold font-mono text-teal-700">{urlWeight} pts</span>
            </div>
            <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
              <span className="text-slate-600 block mb-1">Executable Attachments Max</span>
              <span className="text-base font-bold font-mono text-red-700">{attWeight} pts</span>
            </div>
          </div>
        </div>

        <div className="pt-3 flex justify-end">
          <button
            type="submit"
            className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-xs"
          >
            <Save size={14} />
            <span>Save Configuration</span>
          </button>
        </div>
      </form>
    </div>
  );
};
