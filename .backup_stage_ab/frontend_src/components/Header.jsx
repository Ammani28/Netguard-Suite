import React, { useState } from 'react';
import {
  Search, ShieldCheck, ShieldAlert, Wifi, RefreshCw,
  AlertTriangle, Check, ExternalLink, ChevronRight
} from 'lucide-react';
import EtaProgressIndicator from './EtaProgressIndicator';

const Header = ({
  activeTab = 'overview',
  globalTarget,
  setGlobalTarget,
  targetAuthStatus = { is_authorized: true, scope_type: 'RFC1918_Private' },
  onQuickScan,
  activeAlerts = 0,
  isWsConnected = true,
  isAuditRunning = false,
  estimatedTimeSeconds = 1.5,
  onOpenAlertsModal,
  onAuthorizeTargetScope
}) => {
  const [validationError, setValidationError] = useState('');

  const breadcrumbs = {
    overview: 'SOC Overview',
    network: 'Network Defense Suite',
    web: 'Web Security Inspector',
    findings: 'Findings & Alerts Triage',
    reports: 'Executive Audit Reports',
    history: 'Historical Scan Archive',
    settings: 'Scope & Module Settings'
  };

  const handleAuditClick = () => {
    if (!globalTarget || !globalTarget.trim()) {
      setValidationError('Target IP or domain cannot be empty.');
      setTimeout(() => setValidationError(''), 4000);
      return;
    }
    if (!targetAuthStatus?.is_authorized) {
      setValidationError(`Target is not currently in authorized scope (${targetAuthStatus?.scope_type || 'Restricted'}). Please authorize scope in Settings before active probing.`);
      setTimeout(() => setValidationError(''), 5000);
      return;
    }
    setValidationError('');
    onQuickScan();
  };

  return (
    <header className="bg-[#0b1120] border-b border-[#1c273c] px-6 py-3.5 flex flex-col space-y-2.5 sticky top-0 z-30 font-sans">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        {/* Breadcrumb & Target Selector */}
        <div className="flex flex-col sm:flex-row sm:items-center gap-3 flex-1 max-w-3xl">
          {/* Breadcrumb */}
          <div className="flex items-center space-x-1.5 text-xs font-mono text-slate-400 whitespace-nowrap">
            <span className="text-slate-500">SOC</span>
            <ChevronRight className="w-3.5 h-3.5 text-slate-600" />
            <span className="text-slate-200 font-semibold">{breadcrumbs[activeTab] || 'Dashboard'}</span>
          </div>

          {/* Target Input with Real-time Scope Authorization Check */}
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={globalTarget}
              onChange={(e) => {
                setGlobalTarget(e.target.value);
                if (validationError) setValidationError('');
              }}
              placeholder="Target IP / Subnet / Domain (e.g. 192.168.1.10, 127.0.0.1)..."
              className={`w-full bg-[#080d18] border ${
                targetAuthStatus?.is_authorized
                  ? 'border-[#22334f] focus:border-emerald-500/70'
                  : 'border-amber-500/60 focus:border-amber-500'
              } rounded-lg pl-9 pr-36 py-1.5 text-xs text-slate-200 placeholder-slate-500 font-mono focus:outline-none transition`}
              aria-label="Target IP or Domain Scope"
            />

            {/* Target Authorization State Indicator */}
            <div className="absolute right-2 top-1/2 -translate-y-1/2 flex items-center space-x-1.5">
              {targetAuthStatus?.is_authorized ? (
                <span
                  className="px-2 py-0.5 bg-emerald-950/60 border border-emerald-800/80 rounded text-[10px] font-mono text-emerald-400 flex items-center space-x-1"
                  title={`Authorized Scope: ${targetAuthStatus.scope_type || 'Verified'}`}
                >
                  <ShieldCheck className="w-3 h-3 text-emerald-400" />
                  <span>AUTHORIZED</span>
                </span>
              ) : (
                <button
                  type="button"
                  onClick={onAuthorizeTargetScope}
                  className="px-2 py-0.5 bg-amber-950/70 hover:bg-amber-900/80 border border-amber-800 text-[10px] font-mono text-amber-300 rounded flex items-center space-x-1 transition"
                  title="Target is not in authorized testing scope. Click to authorize."
                >
                  <ShieldAlert className="w-3 h-3 text-amber-400" />
                  <span>UNAUTHORIZED (AUTHORIZE)</span>
                </button>
              )}
            </div>
          </div>

          {/* Fast Audit Execution Trigger */}
          <button
            onClick={handleAuditClick}
            disabled={isAuditRunning}
            className={`px-3.5 py-1.5 font-mono text-xs font-semibold rounded-lg flex items-center space-x-1.5 transition whitespace-nowrap ${
              isAuditRunning
                ? 'bg-slate-800 text-slate-400 cursor-not-allowed border border-slate-700'
                : 'bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold border border-emerald-400/30'
            }`}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isAuditRunning ? 'animate-spin' : ''}`} />
            <span>{isAuditRunning ? 'AUDIT RUNNING...' : 'RUN AUDIT'}</span>
          </button>
        </div>

        {/* Right Status Controls */}
        <div className="flex items-center space-x-3 text-xs font-mono justify-end">
          {/* WebSocket Stream Connection */}
          <div
            className="flex items-center space-x-2 bg-[#080d18] border border-[#1c273c] px-2.5 py-1.5 rounded-lg"
            title={isWsConnected ? "WebSocket Telemetry stream connected" : "WebSocket disconnected (reconnecting...)"}
          >
            <Wifi className={`w-3.5 h-3.5 ${isWsConnected ? 'text-emerald-400' : 'text-slate-500'}`} />
            <span className="text-slate-400 text-[11px]">FEED:</span>
            <span className={`text-[11px] font-bold ${isWsConnected ? 'text-emerald-400' : 'text-slate-500'}`}>
              {isWsConnected ? 'ONLINE' : 'OFFLINE'}
            </span>
          </div>

          {/* Active Alerts Trigger */}
          <button
            onClick={onOpenAlertsModal}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border transition ${
              activeAlerts > 0
                ? 'bg-red-950/40 border-red-900/60 text-red-400 hover:border-red-600'
                : 'bg-[#080d18] border-[#1c273c] text-slate-400 hover:text-slate-200'
            }`}
            title="View Active Critical / High Findings"
          >
            <AlertTriangle className={`w-3.5 h-3.5 ${activeAlerts > 0 ? 'text-red-400' : 'text-slate-500'}`} />
            <span className="text-[11px]">ALERTS: {activeAlerts}</span>
          </button>
        </div>
      </div>

      {/* Validation Message Notification */}
      {validationError && (
        <div className="bg-red-950/60 border border-red-900 text-red-300 text-xs font-mono p-2 rounded-lg flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <AlertTriangle className="w-4 h-4 text-red-400 flex-shrink-0" />
            <span>{validationError}</span>
          </div>
          <button
            onClick={() => setValidationError('')}
            className="text-red-400 hover:text-red-200 text-xs font-bold px-1"
          >
            DISMISS
          </button>
        </div>
      )}

      {/* Progress Indicator */}
      <EtaProgressIndicator estimatedSeconds={estimatedTimeSeconds} isRunning={isAuditRunning} />
    </header>
  );
};

export default Header;
