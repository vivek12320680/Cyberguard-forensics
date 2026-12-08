import React, { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { Bot, Send, ShieldAlert } from 'lucide-react';
import { api } from '../services/api';
import { displaySubject } from '../utils/analysisPresentation';

interface ConversationEntry {
  role: 'user' | 'assistant';
  content: string;
  citations?: string[];
  providerLabel?: string;
}

export const AssistantPage: React.FC = () => {
  const [analyses, setAnalyses] = useState<any[]>([]);
  const [analysisId, setAnalysisId] = useState('');
  const [question, setQuestion] = useState('');
  const [conversation, setConversation] = useState<ConversationEntry[]>([]);
  const [loadingAnalyses, setLoadingAnalyses] = useState(true);
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.getAnalyses({ limit: 50 })
      .then((response) => {
        const availableAnalyses = response.analyses || [];
        setAnalyses(availableAnalyses);
        if (availableAnalyses.length) setAnalysisId(availableAnalyses[0]._id);
      })
      .catch((err: any) => setError(err.message || 'Unable to load your analyses.'))
      .finally(() => setLoadingAnalyses(false));
  }, []);

  const askQuestion = async (event: FormEvent) => {
    event.preventDefault();
    if (!analysisId || !question.trim() || asking) return;

    const prompt = question.trim();
    setQuestion('');
    setError(null);
    setConversation((entries) => [...entries, { role: 'user', content: prompt }]);
    setAsking(true);
    try {
      const conversationHistory = conversation
        .filter((entry) => entry.role === 'user')
        .map((entry) => entry.content)
        .slice(-8);
      const response = await api.askAi(analysisId, prompt, conversationHistory);
      setConversation((entries) => [
        ...entries,
        {
          role: 'assistant',
          content: [response.title, ...(response.paragraphs || [])].filter(Boolean).join('\n\n'),
          citations: response.evidence_citations || [],
          providerLabel: response.provider === 'gemini'
            ? `Gemini AI (${response.modelVersion || 'gemini'})`
            : 'Grounded Evidence Engine'
        }
      ]);
    } catch (err: any) {
      setError(err.message || 'The assistant could not answer this question.');
    } finally {
      setAsking(false);
    }
  };

  const selectedAnalysis = analyses.find((analysis) => analysis._id === analysisId);

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <header className="border-b border-slate-200 pb-4">
        <h2 className="flex items-center gap-2 text-xl font-bold text-slate-900">
          <Bot size={21} className="text-blue-700" />
          Evidence-grounded AI Assistant
        </h2>
        <p className="mt-1 text-xs text-slate-500">
          Ask about an email analysis. Answers use the selected record and its stored evidence.
        </p>
      </header>

      <div className="forensic-card space-y-4 bg-white p-5">
        <label htmlFor="assistant-analysis" className="block text-xs font-semibold text-slate-700">Email analysis</label>
        <select
          id="assistant-analysis"
          value={analysisId}
          onChange={(event) => {
            setAnalysisId(event.target.value);
            setConversation([]);
          }}
          disabled={loadingAnalyses || analyses.length === 0 || asking}
          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-800"
        >
          {analyses.map((analysis) => (
            <option key={analysis._id} value={analysis._id}>
              {displaySubject(analysis.metadata)} — {analysis.threat_analysis?.severity || 'Unknown'}
            </option>
          ))}
        </select>

        {selectedAnalysis && (
          <p className="text-xs text-slate-500">
            Selected: {selectedAnalysis.metadata?.sender || 'Unknown sender'} · Risk score {selectedAnalysis.threat_analysis?.threat_score ?? 0}/100
          </p>
        )}

        <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
          <span className="flex items-start gap-2">
            <ShieldAlert size={15} className="mt-0.5 shrink-0" />
            AI responses are investigative assistance, not proof of authenticity or a replacement for analyst review.
          </span>
        </div>
      </div>

      {error && <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-700">{error}</div>}

      <section aria-live="polite" className="forensic-card min-h-56 space-y-4 bg-white p-5">
        {loadingAnalyses ? (
          <p className="text-center text-xs text-slate-500">Loading available analyses...</p>
        ) : analyses.length === 0 ? (
          <div className="py-8 text-center">
            <p className="text-sm font-semibold text-slate-800">No email analyses available</p>
            <p className="mt-1 text-xs text-slate-500">Analyze an email first, then select it here to ask evidence-based questions.</p>
          </div>
        ) : conversation.length === 0 ? (
          <div className="py-8 text-center">
            <p className="text-sm font-semibold text-slate-800">Start with a question about this email</p>
            <p className="mt-1 text-xs text-slate-500">For example: "Why was this email flagged?" or "What should I do next?"</p>
          </div>
        ) : (
          conversation.map((entry, index) => (
            <article key={index} className={`rounded-lg p-4 ${entry.role === 'user' ? 'ml-8 bg-blue-50' : 'mr-4 border border-slate-200 bg-slate-50'}`}>
              <p className="mb-1 text-[10px] font-bold uppercase tracking-wider text-slate-500">
                {entry.role === 'user' ? 'You' : entry.providerLabel || 'Evidence assistant'}
              </p>
              <p className="whitespace-pre-wrap text-sm leading-relaxed text-slate-800">{entry.content}</p>
              {entry.citations && entry.citations.length > 0 && (
                <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-slate-600">
                  {entry.citations.map((citation, citationIndex) => <li key={citationIndex}>{citation}</li>)}
                </ul>
              )}
            </article>
          ))
        )}
        {asking && <p className="text-xs text-slate-500">Preparing a grounded response...</p>}
      </section>

      <form onSubmit={askQuestion} className="flex gap-2">
        <input
          value={question}
          onChange={(event) => setQuestion(event.target.value)}
          disabled={!analysisId || asking}
          aria-label="Ask about the selected analysis"
          placeholder="Ask a question about the selected analysis..."
          className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm text-slate-800 outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500"
        />
        <button
          type="submit"
          disabled={!analysisId || !question.trim() || asking}
          className="inline-flex items-center gap-2 rounded-lg bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-800 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Send size={15} />
          Ask
        </button>
      </form>
    </div>
  );
};
