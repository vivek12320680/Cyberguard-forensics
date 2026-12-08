import React, { useMemo, useRef, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { getRememberedEmails } from '../services/api';
import { Shield, Lock, Mail, User, AlertCircle, ArrowRight } from 'lucide-react';

export const LoginPage: React.FC = () => {
  const [isRegister, setIsRegister] = useState(false);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [organization, setOrganization] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [rememberedEmails, setRememberedEmails] = useState<string[]>(() => getRememberedEmails());
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(-1);

  const emailInputRef = useRef<HTMLInputElement | null>(null);
  const passwordInputRef = useRef<HTMLInputElement | null>(null);

  const { login, register } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const notice = (location.state as { message?: string } | null)?.message;

  const suggestions = useMemo(() => {
    const query = email.trim().toLowerCase();
    return rememberedEmails.filter((item) => !query || item.toLowerCase().includes(query));
  }, [email, rememberedEmails]);

  const showSuggestions = !isRegister && dropdownOpen && suggestions.length > 0;

  const selectSuggestion = (value: string) => {
    setEmail(value);
    if (emailInputRef.current) {
      emailInputRef.current.value = value;
    }
    setDropdownOpen(false);
    setActiveIndex(-1);
  };

  const handleEmailKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (isRegister || suggestions.length === 0) return;

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (!dropdownOpen) {
        setDropdownOpen(true);
        setActiveIndex(0);
      } else {
        setActiveIndex((prev) => (prev + 1) % suggestions.length);
      }
      return;
    }

    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (!dropdownOpen) {
        setDropdownOpen(true);
        setActiveIndex(suggestions.length - 1);
      } else {
        setActiveIndex((prev) => (prev - 1 + suggestions.length) % suggestions.length);
      }
      return;
    }

    if (e.key === 'Enter' && dropdownOpen) {
      e.preventDefault();
      const targetIndex = activeIndex >= 0 ? activeIndex : 0;
      if (suggestions[targetIndex]) {
        selectSuggestion(suggestions[targetIndex]);
      } else {
        setDropdownOpen(false);
      }
      return;
    }

    if (e.key === 'Escape' && dropdownOpen) {
      e.preventDefault();
      setDropdownOpen(false);
      setActiveIndex(-1);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setDropdownOpen(false);
    setError(null);
    setLoading(true);

    const submittedEmail = (emailInputRef.current?.value ?? email).trim();
    const submittedPassword = passwordInputRef.current?.value ?? password;

    try {
      let user;
      if (isRegister) {
        user = await register(name, submittedEmail, submittedPassword, organization);
      } else {
        user = await login(submittedEmail, submittedPassword);
      }
      setRememberedEmails(getRememberedEmails());
      navigate(user.mustChangePassword ? '/change-password' : '/');
    } catch (err: any) {
      setError(err.message || 'Authentication failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-shell flex min-h-screen flex-col justify-center py-12 sm:px-6 lg:px-8">
      <div className="sm:mx-auto sm:w-full sm:max-w-md text-center">
        <div className="login-mark mb-3 inline-flex rounded-2xl p-3 text-white">
          <Shield size={32} />
        </div>
        <h2 className="text-2xl font-extrabold tracking-tight text-white">
          CYBERGUARD FORENSICS
        </h2>
        <p className="mt-1 text-xs font-medium text-slate-300">
          Smart India Hackathon • AI-Assisted Email Threat Intelligence Platform
        </p>
      </div>

      <div className="mt-8 sm:mx-auto sm:w-full sm:max-w-md">
        <div className="login-card rounded-2xl bg-white px-6 py-8 sm:px-10">
          {notice && (
            <div className="mb-4 rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs text-emerald-800">
              {notice}
            </div>
          )}
          {error && (
            <div className="mb-4 bg-red-50 border border-red-200 rounded-lg p-3 text-xs text-red-700 flex items-start gap-2">
              <AlertCircle size={16} className="shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex border-b border-slate-200 mb-6 text-xs font-semibold">
            <button
              type="button"
              onClick={() => {
                setIsRegister(false);
                setError(null);
                setDropdownOpen(false);
              }}
              className={`pb-3 flex-1 text-center transition-colors ${
                !isRegister
                  ? 'border-b-2 border-blue-600 text-blue-600'
                  : 'text-slate-500 hover:text-slate-800'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setIsRegister(true);
                setError(null);
                setDropdownOpen(false);
              }}
              className={`pb-3 flex-1 text-center transition-colors ${
                isRegister
                  ? 'border-b-2 border-blue-600 text-blue-600'
                  : 'text-slate-500 hover:text-slate-800'
              }`}
            >
              Create Account
            </button>
          </div>

          <form onSubmit={handleSubmit} method="post" autoComplete="on" className="space-y-4">
            {isRegister && (
              <>
                <div>
                  <label htmlFor="register-name" className="block text-xs font-semibold text-slate-700 mb-1">
                    Full Name
                  </label>
                  <div className="relative">
                    <User size={15} className="absolute left-3 top-2.5 text-slate-400" />
                    <input
                      id="register-name"
                      name="name"
                      type="text"
                      autoComplete="name"
                      required
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="Special Agent Sharma"
                      className="w-full pl-9 pr-3 py-2 border border-slate-300 rounded-lg text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500 focus:border-blue-500"
                    />
                  </div>
                </div>
                <div>
                  <label htmlFor="register-org" className="block text-xs font-semibold text-slate-700 mb-1">
                    Organization / Unit
                  </label>
                  <input
                    id="register-org"
                    name="organization"
                    type="text"
                    autoComplete="organization"
                    value={organization}
                    onChange={(e) => setOrganization(e.target.value)}
                    placeholder="CERT-In Cyber Forensics Cell"
                    className="w-full px-3 py-2 border border-slate-300 rounded-lg text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500 focus:border-blue-500"
                  />
                </div>
              </>
            )}

            <div>
              <label htmlFor="login-email" className="block text-xs font-semibold text-slate-700 mb-1">
                Official Email Address
              </label>
              <div className="relative">
                <Mail size={15} className="absolute left-3 top-2.5 text-slate-400 z-10" />
                <input
                  ref={emailInputRef}
                  id="login-email"
                  name="email"
                  type="email"
                  autoComplete={isRegister ? 'email' : 'username'}
                  required
                  value={email}
                  role="combobox"
                  aria-autocomplete="list"
                  aria-expanded={showSuggestions}
                  aria-controls="login-email-suggestions"
                  aria-activedescendant={
                    showSuggestions && activeIndex >= 0 ? `login-email-option-${activeIndex}` : undefined
                  }
                  onFocus={() => {
                    if (!isRegister && suggestions.length > 0) {
                      setDropdownOpen(true);
                    }
                  }}
                  onBlur={() => {
                    window.setTimeout(() => {
                      setDropdownOpen(false);
                      setActiveIndex(-1);
                    }, 120);
                  }}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    setActiveIndex(-1);
                    if (!isRegister) setDropdownOpen(true);
                  }}
                  onKeyDown={handleEmailKeyDown}
                  placeholder="analyst@example.org"
                  className="w-full pl-9 pr-3 py-2 border border-slate-300 rounded-lg text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500 focus:border-blue-500"
                />

                {showSuggestions && (
                  <ul
                    id="login-email-suggestions"
                    role="listbox"
                    className="absolute left-0 right-0 top-full z-30 mt-1 max-h-44 overflow-y-auto rounded-lg border border-slate-200 bg-white shadow-lg"
                  >
                    {suggestions.map((item, idx) => (
                      <li
                        key={item}
                        id={`login-email-option-${idx}`}
                        role="option"
                        aria-selected={idx === activeIndex}
                        onMouseDown={(e) => {
                          e.preventDefault();
                          selectSuggestion(item);
                        }}
                        className={`cursor-pointer px-3 py-2 text-xs transition-colors flex items-center justify-between border-b border-slate-100 last:border-b-0 ${
                          idx === activeIndex
                            ? 'bg-blue-50 text-blue-700 font-semibold'
                            : 'text-slate-700 hover:bg-slate-50'
                        }`}
                      >
                        <span className="truncate">{item}</span>
                        <span className="text-[10px] text-slate-400">Saved</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>

            <div>
              <label htmlFor="login-password" className="block text-xs font-semibold text-slate-700 mb-1">
                Security Passphrase
              </label>
              <div className="relative">
                <Lock size={15} className="absolute left-3 top-2.5 text-slate-400" />
                <input
                  ref={passwordInputRef}
                  id="login-password"
                  name="password"
                  type="password"
                  autoComplete={isRegister ? 'new-password' : 'current-password'}
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full pl-9 pr-3 py-2 border border-slate-300 rounded-lg text-xs text-slate-900 focus:outline-none focus:ring-1 focus:ring-blue-500 focus:border-blue-500"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full mt-2 py-2.5 px-4 bg-blue-600 hover:bg-blue-700 text-white font-semibold rounded-lg text-xs shadow-xs transition-colors flex items-center justify-center gap-2 disabled:opacity-50"
            >
              <span>{loading ? 'Authenticating...' : isRegister ? 'Create User Account' : 'Authenticate to Portal'}</span>
              <ArrowRight size={14} />
            </button>
            {!isRegister && (
              <div className="text-right">
                <Link to="/forgot-password" className="text-xs font-semibold text-blue-700 hover:text-blue-800">
                  Forgot password?
                </Link>
              </div>
            )}
          </form>

        </div>
      </div>
    </div>
  );
};
