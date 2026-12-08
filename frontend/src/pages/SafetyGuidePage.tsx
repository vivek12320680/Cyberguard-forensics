import React from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, Link2, MailWarning, Paperclip, ShieldCheck } from 'lucide-react';

const guidance = [
  {
    title: 'Check the sender carefully',
    description: 'Look for misspelled domains, unexpected reply addresses, and names that do not match the email address.',
    icon: MailWarning
  },
  {
    title: 'Be cautious with links',
    description: 'Avoid signing in from an unexpected email link. Open the organization website using a trusted bookmark or address.',
    icon: Link2
  },
  {
    title: 'Treat unexpected attachments carefully',
    description: 'Do not open an attachment you were not expecting. Verify the request with the sender through a separate trusted channel.',
    icon: Paperclip
  },
  {
    title: 'Slow down urgent requests',
    description: 'Threats, secrecy, and pressure to transfer money or share credentials are reasons to pause and independently confirm.',
    icon: AlertTriangle
  }
];

export const SafetyGuidePage: React.FC = () => (
  <div className="mx-auto max-w-5xl space-y-6">
    <header className="rounded-xl border border-slate-200 bg-white p-6">
      <p className="text-xs font-semibold uppercase tracking-[0.16em] text-blue-700">Email safety</p>
      <h2 className="mt-2 text-2xl font-bold text-slate-900">A simple guide to suspicious emails</h2>
      <p className="mt-2 max-w-3xl text-sm leading-relaxed text-slate-600">
        A scan can highlight warning signs, but no automated result can guarantee that a message is safe.
        When in doubt, verify through a trusted channel before clicking, replying, or paying.
      </p>
    </header>

    <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
      {guidance.map(({ title, description, icon: Icon }) => (
        <section key={title} className="forensic-card bg-white p-5">
          <div className="flex items-start gap-3">
            <span className="rounded-lg bg-blue-50 p-2 text-blue-700"><Icon size={18} /></span>
            <div>
              <h3 className="text-sm font-bold text-slate-900">{title}</h3>
              <p className="mt-1 text-xs leading-relaxed text-slate-600">{description}</p>
            </div>
          </div>
        </section>
      ))}
    </div>

    <section className="forensic-card bg-white p-5">
      <h3 className="flex items-center gap-2 text-sm font-bold text-slate-900">
        <ShieldCheck size={17} className="text-emerald-600" />
        If you think you received a phishing email
      </h3>
      <ul className="mt-3 space-y-2 text-xs text-slate-700">
        <li className="flex gap-2"><CheckCircle2 size={14} className="mt-0.5 shrink-0 text-emerald-600" />Do not follow links, open attachments, or reply with sensitive information.</li>
        <li className="flex gap-2"><CheckCircle2 size={14} className="mt-0.5 shrink-0 text-emerald-600" />Report the message using your organization's approved process.</li>
        <li className="flex gap-2"><CheckCircle2 size={14} className="mt-0.5 shrink-0 text-emerald-600" />If you entered a password, change it from the official site and contact your IT/security team.</li>
      </ul>
      <Link to="/submit" className="mt-4 inline-flex rounded-lg bg-blue-700 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-800">
        Scan an email
      </Link>
    </section>
  </div>
);
