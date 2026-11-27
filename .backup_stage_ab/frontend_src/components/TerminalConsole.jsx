import React, { useRef, useEffect, useState } from 'react';
import { Terminal, Trash2, Copy, Check, Play, Pause, ArrowDown } from 'lucide-react';

const TerminalConsole = ({
  logs = [],
  onClear,
  title = "Real-Time Telemetry Feed",
  isSimulated = true,
  isConnected = true
}) => {
  const logContainerRef = useRef(null);
  const [copied, setCopied] = useState(false);
  const [isPaused, setIsPaused] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);

  // Manage internal scroll without affecting parent window scroll
  useEffect(() => {
    if (!isPaused && autoScroll && logContainerRef.current) {
      logContainerRef.current.scrollTop = logContainerRef.current.scrollHeight;
    }
  }, [logs, isPaused, autoScroll]);

  const copyToClipboard = () => {
    const text = logs.map(l => typeof l === 'object' ? JSON.stringify(l, null, 2) : l).join('\n');
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="bg-[#080d18] border border-[#1c273c] rounded-xl overflow-hidden shadow-lg font-mono text-xs">
      {/* Console Header */}
      <div className="bg-[#0d1526] px-4 py-2.5 border-b border-[#1c273c] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center space-x-2.5">
          <Terminal className="w-4 h-4 text-cyan-400" />
          <span className="font-semibold text-slate-200">{title}</span>
          
          {/* Explicit Data Origin Indicator */}
          {isSimulated ? (
            <span
              className="px-2 py-0.5 bg-amber-950/60 border border-amber-800/80 text-amber-400 text-[10px] rounded font-mono"
              title="This stream displays non-privileged educational packet events with actual measured system bandwidth"
            >
              SIMULATED TELEMETRY
            </span>
          ) : (
            <span className="px-2 py-0.5 bg-emerald-950/60 border border-emerald-800/80 text-emerald-400 text-[10px] rounded font-mono">
              LIVE NETWORK INTERFACE
            </span>
          )}

          {/* Connection Status */}
          <span
            className={`w-2 h-2 rounded-full ${
              isConnected ? 'bg-emerald-400' : 'bg-red-400'
            }`}
            title={isConnected ? 'Feed Connected' : 'Feed Disconnected'}
          />
        </div>

        {/* Stream Controls */}
        <div className="flex items-center space-x-1.5 text-xs">
          {/* Pause / Resume Button */}
          <button
            onClick={() => setIsPaused(!isPaused)}
            className={`px-2.5 py-1 rounded border text-[11px] flex items-center space-x-1 transition ${
              isPaused
                ? 'bg-amber-950/60 border-amber-800 text-amber-300'
                : 'bg-slate-800/80 border-slate-700 text-slate-300 hover:bg-slate-700'
            }`}
            title={isPaused ? "Resume telemetry feed display" : "Pause telemetry feed display"}
          >
            {isPaused ? <Play className="w-3 h-3" /> : <Pause className="w-3 h-3" />}
            <span>{isPaused ? "RESUME" : "PAUSE"}</span>
          </button>

          {/* Auto-scroll toggle */}
          <button
            onClick={() => setAutoScroll(!autoScroll)}
            className={`px-2 py-1 rounded border text-[11px] flex items-center space-x-1 transition ${
              autoScroll
                ? 'bg-cyan-950/60 border-cyan-800 text-cyan-300'
                : 'bg-slate-800/80 border-slate-700 text-slate-400 hover:text-slate-200'
            }`}
            title={autoScroll ? "Auto-scroll enabled" : "Auto-scroll disabled"}
          >
            <ArrowDown className="w-3 h-3" />
            <span>AUTO-SCROLL</span>
          </button>

          {/* Copy Logs */}
          <button
            onClick={copyToClipboard}
            className="p-1 hover:bg-slate-800 text-slate-400 hover:text-slate-200 rounded border border-slate-700/60 transition"
            title="Copy Telemetry Logs"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
          </button>

          {/* Clear Console */}
          {onClear && (
            <button
              onClick={onClear}
              className="p-1 hover:bg-slate-800 text-slate-400 hover:text-red-400 rounded border border-slate-700/60 transition"
              title="Clear Terminal Display"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Log Output Window */}
      <div
        ref={logContainerRef}
        className="p-3.5 h-64 overflow-y-auto space-y-1 bg-[#050811] text-slate-300 select-text"
      >
        {logs.length === 0 ? (
          <div className="text-slate-600 italic py-8 text-center select-none font-mono">
            [SOC_FEED_STANDBY] Telemetry socket initialized. Awaiting network packet events...
          </div>
        ) : (
          logs.map((log, index) => (
            <div
              key={index}
              className="flex items-start space-x-2 leading-relaxed hover:bg-slate-900/60 px-1 py-0.5 rounded text-[11px]"
            >
              <span className="text-slate-600 select-none text-[10px] w-8">
                {String(index + 1).padStart(3, '0')}
              </span>
              <span className="text-cyan-500 font-bold select-none">&gt;</span>
              <pre className="whitespace-pre-wrap break-all text-slate-300 font-mono">
                {typeof log === 'object' ? JSON.stringify(log) : log}
              </pre>
            </div>
          ))
        )}
      </div>

      {/* Terminal Status Bar */}
      <div className="bg-[#090e1a] px-4 py-1.5 border-t border-[#1c273c] flex items-center justify-between text-[10px] text-slate-500 font-mono">
        <span>Lines: {logs.length}</span>
        <span>{isPaused ? "FEED PAUSED" : "ACTIVE MONITORING"}</span>
      </div>
    </div>
  );
};

export default TerminalConsole;
