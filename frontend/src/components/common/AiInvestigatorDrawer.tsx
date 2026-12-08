import React, { useEffect, useRef, useState } from 'react';
import { Bot, Sparkles, Send, X, ShieldAlert, CheckCircle2, ChevronRight } from 'lucide-react';
import { api } from '../../services/api';

interface AiInvestigatorDrawerProps {
  analysisId: string;
  isOpen: boolean;
  onClose: () => void;
}

export const AiInvestigatorDrawer: React.FC<AiInvestigatorDrawerProps> = ({
  analysisId,
  isOpen,
  onClose
}) => {
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [conversation, setConversation] = useState<any[]>([]);
  const analysisGeneration = useRef(0);

  useEffect(() => {
    analysisGeneration.current += 1;
    setConversation([]);
    setQuery('');
  }, [analysisId]);

  if (!isOpen) return null;

  const quickPrompts = [
    "Why was this email flagged with this risk score?",
    "Explain the SPF and DKIM authentication findings",
    "What does the public IP routing and geolocation show?",
    "What immediate containment actions are recommended?"
  ];

  const handleSend = async (questionText?: string) => {
    const promptToSend = questionText || query;
    if (!promptToSend.trim() || loading) return;

    const userMessage = { role: 'user', content: promptToSend };
    setConversation((prev) => [...prev, userMessage]);
    setQuery('');
    setLoading(true);
    const requestGeneration = analysisGeneration.current;

    try {
      const conversationHistory = conversation
        .filter((message) => message.role === 'user' && typeof message.content === 'string')
        .map((message) => message.content)
        .slice(-8);
      const response = await api.askAi(analysisId, promptToSend, conversationHistory);
      if (requestGeneration === analysisGeneration.current) {
        setConversation((prev) => [...prev, { role: 'assistant', data: response }]);
      }
    } catch (err: any) {
      if (requestGeneration === analysisGeneration.current) {
        setConversation((prev) => [
          ...prev,
          {
            role: 'assistant',
            data: {
              title: 'Inquiry Error',
              paragraphs: [`Failed to query investigator engine: ${err.message}`],
              recommended_next_steps: []
            }
          }
        ]);
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-y-0 right-0 z-50 w-full max-w-lg bg-white shadow-2xl border-l border-slate-200 flex flex-col animate-in slide-in-from-right duration-200">
      {/* Header */}
      <div className="p-4 border-b border-slate-200 flex items-center justify-between bg-slate-900 text-white">
        <div className="flex items-center gap-2.5">
          <div className="p-1.5 bg-blue-600 rounded-lg">
            <Bot size={18} className="text-white" />
          </div>
          <div>
            <h3 className="text-sm font-semibold flex items-center gap-1.5">
              AI Forensic Copilot
              <span className="text-[10px] bg-blue-500/30 text-blue-300 px-1.5 py-0.2 rounded font-mono">
                GROUNDED
              </span>
            </h3>
            <p className="text-[11px] text-slate-400">Context-Grounded Evidence Investigator</p>
          </div>
        </div>
        <button
          onClick={onClose}
          className="text-slate-400 hover:text-white p-1 rounded transition-colors"
        >
          <X size={18} />
        </button>
      </div>

      {/* Safety Banner */}
      <div className="bg-amber-50 border-b border-amber-200 px-4 py-2 text-[11px] text-amber-800 flex items-center gap-1.5">
        <ShieldAlert size={14} className="text-amber-600 shrink-0" />
        <span>Grounded strictly in recorded metadata. Guarded against prompt injection.</span>
      </div>

      {/* Conversation Thread */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {conversation.length === 0 ? (
          <div className="space-y-4 py-4">
            <div className="text-center space-y-1">
              <Sparkles className="mx-auto text-blue-600 mb-2" size={24} />
              <p className="text-xs font-semibold text-slate-800">
                Ask questions regarding this email's forensic evidence
              </p>
              <p className="text-[11px] text-slate-500 max-w-xs mx-auto">
                Select a recommended query or type your own question below:
              </p>
            </div>

            <div className="space-y-2">
              {quickPrompts.map((p, idx) => (
                <button
                  key={idx}
                  onClick={() => handleSend(p)}
                  className="w-full text-left p-3 text-xs bg-slate-50 hover:bg-blue-50 border border-slate-200 hover:border-blue-300 rounded-lg text-slate-700 hover:text-blue-900 transition-colors flex items-center justify-between group"
                >
                  <span>{p}</span>
                  <ChevronRight size={14} className="text-slate-400 group-hover:text-blue-600" />
                </button>
              ))}
            </div>
          </div>
        ) : (
          conversation.map((msg, idx) => (
            <div key={idx} className="space-y-2">
              {msg.role === 'user' ? (
                <div className="flex justify-end">
                  <div className="bg-blue-600 text-white rounded-2xl rounded-tr-sm px-4 py-2.5 max-w-[85%] text-xs shadow-sm">
                    {msg.content}
                  </div>
                </div>
              ) : (
                <div className="flex justify-start">
                  <div className="bg-slate-50 border border-slate-200 rounded-2xl rounded-tl-sm p-4 max-w-[95%] text-xs text-slate-800 space-y-3 shadow-sm">
                    {msg.data.title && (
                      <h4 className="font-bold text-slate-900 text-xs flex items-center justify-between gap-1.5 border-b border-slate-200 pb-1.5">
                        <span className="flex items-center gap-1.5">
                          <Bot size={14} className="text-blue-600" />
                          {msg.data.title}
                        </span>
                        {msg.data.provider === 'gemini' && (
                          <span className="rounded bg-blue-50 px-1.5 py-0.5 text-[9px] font-mono text-blue-700 border border-blue-200">
                            {msg.data.modelVersion || 'Gemini'}
                          </span>
                        )}
                      </h4>
                    )}

                    {msg.data.paragraphs?.map((p: string, pIdx: number) => (
                      <p key={pIdx} className="leading-relaxed text-slate-700">
                        {p}
                      </p>
                    ))}

                    {msg.data.evidence_citations?.length > 0 && (
                      <div className="space-y-1 bg-white p-2.5 rounded border border-slate-200">
                        <span className="text-[10px] uppercase font-bold text-slate-500 block">
                          Recorded Citations:
                        </span>
                        {msg.data.evidence_citations.map((cite: string, cIdx: number) => (
                          <div key={cIdx} className="text-[11px] text-slate-700 font-mono">
                            • {cite}
                          </div>
                        ))}
                      </div>
                    )}

                    {msg.data.recommended_next_steps?.length > 0 && (
                      <div className="space-y-1 pt-1">
                        <span className="text-[10px] uppercase font-bold text-slate-500 block">
                          Next Steps:
                        </span>
                        {msg.data.recommended_next_steps.map((step: string, sIdx: number) => (
                          <div key={sIdx} className="flex items-start gap-1.5 text-[11px] text-emerald-800">
                            <CheckCircle2 size={12} className="text-emerald-600 shrink-0 mt-0.5" />
                            <span>{step}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          ))
        )}

        {loading && (
          <div className="flex items-center gap-2 text-xs text-slate-500 italic p-3 bg-slate-50 rounded-lg border border-slate-200">
            <Bot size={14} className="animate-spin text-blue-600" />
            Synthesizing grounded evidence analysis...
          </div>
        )}
      </div>

      {/* Input Form */}
      <div className="p-3 border-t border-slate-200 bg-slate-50">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleSend();
          }}
          className="flex items-center gap-2"
        >
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Ask about headers, IP hops, threat rules..."
            disabled={loading}
            className="flex-1 bg-white border border-slate-300 focus:border-blue-500 focus:ring-1 focus:ring-blue-500 rounded-lg px-3 py-2 text-xs text-slate-900 outline-none"
          />
          <button
            type="submit"
            disabled={loading || !query.trim()}
            className="p-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white rounded-lg transition-colors"
          >
            <Send size={15} />
          </button>
        </form>
      </div>
    </div>
  );
};
