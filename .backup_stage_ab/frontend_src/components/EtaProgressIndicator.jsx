import React, { useState, useEffect } from 'react';
import { Clock, Zap } from 'lucide-react';

const EtaProgressIndicator = ({ estimatedSeconds = 1.5, isRunning = false, onComplete }) => {
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    let interval;
    if (isRunning) {
      setElapsed(0);
      const step = 0.05;
      interval = setInterval(() => {
        setElapsed((prev) => {
          const next = prev + step;
          if (next >= estimatedSeconds) {
            clearInterval(interval);
            return estimatedSeconds;
          }
          return next;
        });
      }, step * 1000);
    } else {
      setElapsed(0);
    }

    return () => {
      if (interval) clearInterval(interval);
    };
  }, [isRunning, estimatedSeconds]);

  if (!isRunning) return null;

  const percent = Math.min(100, Math.round((elapsed / estimatedSeconds) * 100));
  const remaining = Math.max(0, (estimatedSeconds - elapsed)).toFixed(1);

  return (
    <div className="bg-slate-900/90 border border-emerald-500/40 rounded-xl p-3 shadow-lg font-mono text-xs space-y-2 animate-fade-in">
      <div className="flex items-center justify-between text-slate-200">
        <div className="flex items-center space-x-2 text-emerald-400">
          <Clock className="w-3.5 h-3.5 animate-spin" />
          <span className="font-bold">AUDIT IN PROGRESS</span>
        </div>
        <div className="flex items-center space-x-1.5 text-slate-400">
          <Zap className="w-3 h-3 text-cyan-400" />
          <span>ETA: <strong className="text-cyan-400">~{estimatedSeconds}s</strong></span>
          <span className="text-slate-600">|</span>
          <span>{remaining}s left ({percent}%)</span>
        </div>
      </div>

      {/* Progress Bar */}
      <div className="w-full bg-slate-950 h-2 rounded-full overflow-hidden border border-slate-800">
        <div
          className="bg-gradient-to-r from-emerald-500 to-cyan-400 h-full rounded-full transition-all duration-75"
          style={{ width: `${percent}%` }}
        ></div>
      </div>
    </div>
  );
};

export default EtaProgressIndicator;
