import React, { useState, useRef, useEffect } from 'react';
import {
  Play,
  Pause,
  Volume2,
  VolumeX,
  RotateCcw,
  Download,
  Film,
  Headphones,
  CheckCircle2,
  Clock,
  Sparkles,
  Shield,
  Layers,
  FileText
} from 'lucide-react';

const CHAPTERS = [
  {
    title: '1. Executive Dashboard & Overview',
    time: '0:00',
    desc: 'Live telemetry KPIs (Ingested, Suspicious, Critical, Active Cases) and 7-day velocity chart.'
  },
  {
    title: '2. Email Ingestion & 1-Click Fixtures',
    time: '0:18',
    desc: 'Paste raw RFC 5322 MIME or upload .eml. 1-click triage of PayPal phish and CEO BEC.'
  },
  {
    title: '3. Explainable Threat Scoring Engine',
    time: '0:35',
    desc: 'Transparent 0-100 risk score with weighted points breakdown and Bayesian ML verdict.'
  },
  {
    title: '4. Cryptographic Chain of Custody (SHA-256)',
    time: '0:50',
    desc: 'ISO/IEC 27037 compliant hashing of raw message octets and real-time ledger verification.'
  },
  {
    title: '5. IP Geolocation & Network Routing',
    time: '1:05',
    desc: 'MTA hop reconstruction and interactive World Map tracing infrastructure to origin ASNs.'
  },
  {
    title: '6. Forensic Case Management & Reports',
    time: '1:20',
    desc: 'Incident milestone timeline, analyst notes, and official one-click PDF report export.'
  }
];

export const WalkthroughPlayerPage: React.FC = () => {
  const [isPlayingAudio, setIsPlayingAudio] = useState(false);
  const [isMuted, setIsMuted] = useState(false);
  const [currentTime, setCurrentTime] = useState(0);
  const [duration, setDuration] = useState(0);
  const [activeChapter, setActiveChapter] = useState(0);

  const audioRef = useRef<HTMLAudioElement | null>(null);

  const togglePlayAudio = () => {
    if (!audioRef.current) return;
    if (isPlayingAudio) {
      audioRef.current.pause();
      setIsPlayingAudio(false);
    } else {
      audioRef.current.play();
      setIsPlayingAudio(true);
    }
  };

  const restartAll = () => {
    if (!audioRef.current) return;
    audioRef.current.currentTime = 0;
    audioRef.current.play();
    setIsPlayingAudio(true);
  };

  const handleTimeUpdate = () => {
    if (!audioRef.current) return;
    const curr = audioRef.current.currentTime;
    setCurrentTime(curr);
    if (audioRef.current.duration) {
      setDuration(audioRef.current.duration);
    }

    // Determine active chapter based on time
    if (curr < 18) setActiveChapter(0);
    else if (curr < 35) setActiveChapter(1);
    else if (curr < 50) setActiveChapter(2);
    else if (curr < 65) setActiveChapter(3);
    else if (curr < 80) setActiveChapter(4);
    else setActiveChapter(5);
  };

  const formatSeconds = (sec: number) => {
    const mins = Math.floor(sec / 60);
    const s = Math.floor(sec % 60);
    return `${mins}:${s < 10 ? '0' : ''}${s}`;
  };

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <h2 className="text-xl font-bold text-slate-900 tracking-tight flex items-center gap-2">
            <Film size={22} className="text-blue-600" />
            <span>Interactive Platform Walkthrough & Narration</span>
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            Synchronized screen recording with comprehensive voiceover audio explaining the capstone forensic architecture
          </p>
        </div>

        <div className="flex items-center gap-2">
          <a
            href="/walkthrough_video.webp"
            download="CyberGuard_Forensics_Walkthrough.webp"
            className="px-3 py-1.5 bg-white border border-slate-300 hover:bg-slate-50 text-slate-700 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-2xs"
          >
            <Download size={13} />
            <span>Download Video (.webp)</span>
          </a>
          <a
            href="/walkthrough_audio.wav"
            download="CyberGuard_Forensics_Voiceover.wav"
            className="px-3 py-1.5 bg-blue-50 border border-blue-200 hover:bg-blue-100 text-blue-700 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors shadow-2xs"
          >
            <Headphones size={13} />
            <span>Download Audio (.wav)</span>
          </a>
        </div>
      </div>

      {/* Synchronized Audio Controller Bar */}
      <div className="forensic-card bg-slate-900 text-white p-4 rounded-xl shadow-md border border-slate-800 space-y-3">
        <audio
          ref={audioRef}
          src="/walkthrough_audio.wav"
          onTimeUpdate={handleTimeUpdate}
          onEnded={() => setIsPlayingAudio(false)}
        />

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <button
              onClick={togglePlayAudio}
              className="w-10 h-10 rounded-full bg-blue-600 hover:bg-blue-500 text-white flex items-center justify-center transition-transform hover:scale-105 shadow-md"
            >
              {isPlayingAudio ? <Pause size={18} /> : <Play size={18} className="ml-0.5" />}
            </button>

            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold tracking-tight">Audio Voiceover Narration</span>
                <span className="text-[10px] bg-teal-500/20 text-teal-300 font-mono px-1.5 py-0.5 rounded border border-teal-500/30">
                  {isPlayingAudio ? 'SYNCHRONIZED PLAYBACK' : 'PAUSED'}
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Spoken walkthrough covering all 6 core capstone modules
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3 self-end sm:self-center">
            <span className="font-mono text-xs text-slate-300">
              {formatSeconds(currentTime)} / {formatSeconds(duration || 90)}
            </span>

            <button
              onClick={restartAll}
              title="Restart from beginning"
              className="p-1.5 bg-slate-800 hover:bg-slate-700 rounded text-slate-300 transition-colors"
            >
              <RotateCcw size={15} />
            </button>

            <button
              onClick={() => {
                if (!audioRef.current) return;
                audioRef.current.muted = !isMuted;
                setIsMuted(!isMuted);
              }}
              title={isMuted ? 'Unmute' : 'Mute'}
              className="p-1.5 bg-slate-800 hover:bg-slate-700 rounded text-slate-300 transition-colors"
            >
              {isMuted ? <VolumeX size={15} /> : <Volume2 size={15} />}
            </button>
          </div>
        </div>

        {/* Progress Bar */}
        <div
          className="w-full bg-slate-800 h-2 rounded-full overflow-hidden cursor-pointer"
          onClick={(e) => {
            if (!audioRef.current || !duration) return;
            const rect = e.currentTarget.getBoundingClientRect();
            const clickPos = (e.clientX - rect.left) / rect.width;
            audioRef.current.currentTime = clickPos * duration;
          }}
        >
          <div
            className="bg-blue-500 h-full transition-all duration-150 rounded-full"
            style={{ width: `${(currentTime / (duration || 90)) * 100}%` }}
          />
        </div>
      </div>

      {/* Main Presentation Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left 2 Cols: Screen Recording Video Canvas */}
        <div className="lg:col-span-2 forensic-card bg-slate-950 p-2 border border-slate-800 rounded-xl overflow-hidden shadow-lg flex flex-col justify-between">
          <div className="flex items-center justify-between px-3 py-2 text-xs text-slate-400 border-b border-slate-800/80">
            <span className="flex items-center gap-2 font-mono">
              <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
              RECORDED BROWSER VERIFICATION SESSION
            </span>
            <span className="text-[11px] font-mono text-slate-500">1280x720 • 60 FPS</span>
          </div>

          <div className="relative rounded-lg overflow-hidden bg-slate-900 my-2 aspect-video flex items-center justify-center">
            <img
              src="/walkthrough_video.webp"
              alt="Interactive Browser Session Recording"
              className="w-full h-full object-contain"
            />
          </div>

          <div className="px-3 py-2 text-[11px] text-slate-400 border-t border-slate-800/80 flex items-center justify-between">
            <span>Features demonstrated: Login &bull; Real Telemetry Dashboard &bull; Ingestion &bull; Scoring &bull; SHA-256 Ledger &bull; AI Copilot</span>
            <span className="font-mono text-teal-400">SIH CAPSTONE</span>
          </div>
        </div>

        {/* Right 1 Col: Chapter Navigation & Narration Outline */}
        <div className="forensic-card p-5 bg-white space-y-4 flex flex-col justify-between">
          <div>
            <div className="border-b border-slate-100 pb-3 mb-3">
              <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
                <Sparkles size={16} className="text-blue-600" />
                <span>Presentation Chapters</span>
              </h3>
              <p className="text-xs text-slate-500">Click any chapter to synchronize audio playback</p>
            </div>

            <div className="space-y-2">
              {CHAPTERS.map((chap, idx) => {
                const isActive = activeChapter === idx;
                return (
                  <div
                    key={idx}
                    onClick={() => {
                      if (!audioRef.current) return;
                      // Jump to appropriate timestamp
                      const timestamps = [0, 18, 35, 50, 65, 80];
                      audioRef.current.currentTime = timestamps[idx];
                      audioRef.current.play();
                      setIsPlayingAudio(true);
                      setActiveChapter(idx);
                    }}
                    className={`p-3 rounded-lg border text-xs cursor-pointer transition-all ${
                      isActive
                        ? 'bg-blue-50/80 border-blue-300 shadow-xs'
                        : 'bg-slate-50 hover:bg-slate-100 border-slate-200'
                    }`}
                  >
                    <div className="flex items-center justify-between mb-1">
                      <span className={`font-bold ${isActive ? 'text-blue-900' : 'text-slate-900'}`}>
                        {chap.title}
                      </span>
                      <span className="font-mono text-[10px] text-slate-500 bg-white border border-slate-200 px-1.5 py-0.5 rounded">
                        {chap.time}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-600 leading-relaxed">{chap.desc}</p>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 text-[11px] text-slate-600 space-y-1">
            <p className="font-bold text-slate-800 flex items-center gap-1.5">
              <Shield size={13} className="text-blue-600" />
              Evaluator Guidance:
            </p>
            <p className="leading-tight">
              Press "Play" on the audio controller above to hear the spoken explanation while watching the synchronized screen recording.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
