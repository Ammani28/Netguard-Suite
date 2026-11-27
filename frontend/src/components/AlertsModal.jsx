import React from 'react';
import { AlertTriangle, X, ShieldAlert, CheckCircle, ArrowRight, Lock } from 'lucide-react';
import SeverityBadge from './SeverityBadge';

const AlertsModal = ({ isOpen, onClose, alerts = [] }) => {
  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-fade-in font-sans">
      {/* Backdrop Click Dismissal */}
      <div className="absolute inset-0" onClick={onClose}></div>

      {/* Modal Content Window */}
      <div className="relative bg-slate-900 border border-slate-800 rounded-2xl shadow-2xl max-w-2xl w-full overflow-hidden z-10 font-sans">
        {/* Header */}
        <div className="bg-slate-950 px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <div className="p-2 bg-red-950/80 border border-red-900/60 rounded-lg text-red-400">
              <AlertTriangle className="w-5 h-5 animate-bounce" />
            </div>
            <div>
              <h3 className="text-lg font-bold font-mono text-slate-100 flex items-center space-x-2">
                <span>Active Threat Alerts</span>
                <span className="px-2 py-0.5 bg-red-950/60 border border-red-900 text-red-400 text-xs rounded-full font-mono">
                  {alerts.length} Total
                </span>
              </h3>
              <p className="text-xs text-slate-400">Detailed breakdown of active Critical and High severity findings</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 hover:bg-slate-800 text-slate-400 hover:text-slate-100 rounded-lg transition"
            title="Close Panel"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Body / Alerts List */}
        <div className="p-6 max-h-[480px] overflow-y-auto space-y-4">
          {alerts.length === 0 ? (
            <div className="text-center py-12 space-y-3 bg-slate-950/50 rounded-xl border border-slate-800/60 p-6">
              <CheckCircle className="w-10 h-10 text-emerald-400 mx-auto" />
              <h4 className="font-mono font-bold text-slate-200">No Critical / High Threats Detected</h4>
              <p className="text-xs text-slate-400 max-w-sm mx-auto">
                All executed security tools report a secure environment baseline.
              </p>
            </div>
          ) : (
            alerts.map((item, index) => (
              <div
                key={index}
                className="p-4 bg-slate-950 border border-slate-800 rounded-xl space-y-3 hover:border-slate-700 transition"
              >
                <div className="flex items-center justify-between border-b border-slate-800/80 pb-2.5">
                  <div className="flex items-center space-x-2 font-mono text-xs">
                    <ShieldAlert className="w-4 h-4 text-red-400" />
                    <span className="font-bold text-slate-200">{item.tool_name}</span>
                    <span className="text-slate-600">|</span>
                    <span className="text-slate-400">Scope: {item.target}</span>
                  </div>
                  <SeverityBadge level={item.severity} />
                </div>

                {/* Findings Summary */}
                <div className="space-y-1 font-mono text-xs">
                  <p className="text-slate-300 bg-slate-900/80 p-2.5 rounded border border-slate-800">
                    <strong className="text-red-400">Finding:</strong> {item.summary}
                  </p>

                  {item.recommendations && item.recommendations.length > 0 && (
                    <div className="text-slate-400 text-[11px] pt-1 flex items-start space-x-1.5">
                      <ArrowRight className="w-3 h-3 text-emerald-400 flex-shrink-0 mt-0.5" />
                      <span><strong className="text-emerald-400">Remediation:</strong> {item.recommendations[0]}</span>
                    </div>
                  )}
                </div>

                <div className="text-[11px] font-mono text-slate-500 text-right">
                  Timestamp: {item.timestamp}
                </div>
              </div>
            ))
          )}
        </div>

        {/* Footer */}
        <div className="bg-slate-950 px-6 py-3.5 border-t border-slate-800 flex items-center justify-between">
          <span className="text-xs font-mono text-slate-500">NetGuard Suite Threat Center</span>
          <button
            onClick={onClose}
            className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono font-semibold rounded-lg transition"
          >
            Close Panel
          </button>
        </div>
      </div>
    </div>
  );
};

export default AlertsModal;
