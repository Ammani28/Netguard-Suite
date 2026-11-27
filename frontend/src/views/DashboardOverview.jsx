import React from 'react';
import {
  Shield, Activity, Server, Lock, RefreshCw, FileText,
  AlertTriangle, Radio, CheckCircle, Clock, ExternalLink, Cpu
} from 'lucide-react';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip,
  ResponsiveContainer, BarChart, Bar, Cell
} from 'recharts';
import StatCard from '../components/StatCard';
import SeverityBadge from '../components/SeverityBadge';
import TerminalConsole from '../components/TerminalConsole';

const DashboardOverview = ({
  telemetryLogs = [],
  scansHistory = [],
  systemRiskScore = 100.0,
  activeAlertsCount = 0,
  systemPosture = 'SECURE',
  systemStatus = null,
  modulesOperationalCount = 29,
  totalModulesCount = 30,
  latestAudit = null,
  portAuditStats = { open: 0, closed: 0, filtered: 0, unknown: 0 },
  tlsAuditStats = { tlsDetected: 0, tlsNotDetected: 0, certInvalid: 0, notAssessed: 0 },
  throughputHistory = [],
  isAuditRunning = false,
  isWsConnected = true,
  onTriggerAudit,
  onViewLatestReport,
  onOpenAlertsModal,
  onClearLogs
}) => {
  // Severity Distribution Counts from real scan history
  const severityCounts = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
  scansHistory.forEach((scan) => {
    if (!scan) return;
    const sev = (scan.severity || 'Info').toLowerCase();
    if (sev === 'critical') severityCounts.Critical++;
    else if (sev === 'high') severityCounts.High++;
    else if (sev === 'medium') severityCounts.Medium++;
    else if (sev === 'low') severityCounts.Low++;
    else severityCounts.Info++;
  });

  const severityBarData = [
    { name: 'Critical', count: severityCounts.Critical, fill: '#ef4444' },
    { name: 'High', count: severityCounts.High, fill: '#f59e0b' },
    { name: 'Medium', count: severityCounts.Medium, fill: '#eab308' },
    { name: 'Low', count: severityCounts.Low, fill: '#10b981' },
    { name: 'Info', count: severityCounts.Info, fill: '#64748b' }
  ];

  // Port States Chart Data
  const portStateData = [
    { state: 'Open', count: portAuditStats.open || 0, fill: '#ef4444' },
    { state: 'Closed', count: portAuditStats.closed || 0, fill: '#64748b' },
    { state: 'Filtered', count: portAuditStats.filtered || 0, fill: '#f59e0b' },
    { state: 'Unknown', count: portAuditStats.unknown || 0, fill: '#334155' }
  ];

  return (
    <div className="p-6 space-y-6 font-sans">
      {/* SECTION A: SOC PAGE HEADER */}
      <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-6 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2 text-cyan-400 font-mono text-xs font-semibold mb-1">
            <Shield className="w-4 h-4 text-cyan-400" />
            <span>ENTERPRISE SECURITY OPERATIONS CENTER</span>
          </div>
          <h2 className="text-2xl font-bold text-slate-100 font-mono tracking-tight">
            Security Operations Center
          </h2>
          <p className="text-slate-400 text-xs sm:text-sm mt-1 max-w-2xl leading-relaxed">
            Network visibility, security assessments and audit intelligence in one workspace.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            onClick={onViewLatestReport}
            className="px-4 py-2.5 bg-[#141e34] hover:bg-[#1a2846] text-slate-200 border border-[#233454] rounded-xl text-xs font-mono font-medium flex items-center space-x-2 transition"
          >
            <FileText className="w-4 h-4 text-slate-300" />
            <span>View Latest Report</span>
          </button>

          <button
            onClick={onTriggerAudit}
            disabled={isAuditRunning}
            className="px-4 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-slate-950 rounded-xl text-xs font-mono font-bold flex items-center space-x-2 transition shadow-sm"
          >
            <RefreshCw className={`w-4 h-4 ${isAuditRunning ? 'animate-spin' : ''}`} />
            <span>{isAuditRunning ? 'RUNNING AUDIT...' : 'Run Security Audit'}</span>
          </button>
        </div>
      </div>

      {/* SECTION B: KEY METRICS GRID */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <StatCard
          title="Security Modules"
          value={`${totalModulesCount} Registered`}
          subtext={`${modulesOperationalCount} Operational • ${totalModulesCount - modulesOperationalCount} Driver Req.`}
          badge="30 Integrated"
          icon={Cpu}
          accent="cyan"
        />

        <StatCard
          title="Latest Audit Status"
          value={latestAudit?.status || "COMPLETED"}
          subtext={latestAudit?.audit_id || "AUD-BASELINE-INIT"}
          badge={latestAudit ? `${latestAudit.total_tools_run} tools` : "Baseline"}
          icon={Activity}
          accent={latestAudit?.status === 'COMPLETED' ? 'emerald' : 'amber'}
        />

        <StatCard
          title="Current Risk Score"
          value={`${systemRiskScore} / 100`}
          subtext={`Posture: ${systemPosture}`}
          badge="Weighted Index"
          icon={Shield}
          accent={systemRiskScore >= 90 ? 'emerald' : (systemRiskScore >= 70 ? 'amber' : 'red')}
        />

        <StatCard
          title="Open Security Findings"
          value={`${activeAlertsCount} Alerts`}
          subtext={activeAlertsCount > 0 ? "Actionable Critical & High Threats" : "No Critical Findings"}
          badge={`${scansHistory.length} Total Findings`}
          icon={AlertTriangle}
          accent={activeAlertsCount > 0 ? 'red' : 'emerald'}
          onClick={onOpenAlertsModal}
        />

        <StatCard
          title="Backend Connection"
          value={isWsConnected ? "ONLINE" : "DISCONNECTED"}
          subtext={systemStatus?.version ? `FastAPI v${systemStatus.version}` : "FastAPI Uvicorn"}
          badge={isWsConnected ? "Socket Live" : "Offline"}
          icon={Radio}
          accent={isWsConnected ? 'emerald' : 'red'}
        />
      </div>

      {/* SECTION C & D: SECURITY POSTURE & NETWORK ACTIVITY */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Security Posture Overview (1 Col) */}
        <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-5 space-y-4 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between border-b border-[#1c273c] pb-3">
              <div className="flex items-center space-x-2">
                <Shield className="w-4 h-4 text-emerald-400" />
                <h3 className="font-mono font-bold text-slate-200 text-sm">Security Posture Assessment</h3>
              </div>
              <span className={`px-2 py-0.5 rounded text-[10px] font-mono border font-semibold ${
                systemPosture === 'SECURE'
                  ? 'bg-emerald-950/60 border-emerald-800 text-emerald-400'
                  : systemPosture === 'WARNING'
                  ? 'bg-amber-950/60 border-amber-800 text-amber-400'
                  : 'bg-red-950/60 border-red-800 text-red-400'
              }`}>
                {systemPosture}
              </span>
            </div>

            <div className="mt-4 space-y-3">
              <div className="flex items-baseline justify-between">
                <span className="text-xs font-mono text-slate-400">Calculated Risk Index:</span>
                <span className="text-2xl font-bold font-mono text-slate-100">
                  {systemRiskScore} <span className="text-xs text-slate-500 font-normal">/ 100</span>
                </span>
              </div>

              {/* Progress Bar */}
              <div className="w-full bg-slate-900 h-2 rounded-full overflow-hidden border border-slate-800">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${
                    systemRiskScore >= 90
                      ? 'bg-emerald-500'
                      : systemRiskScore >= 70
                      ? 'bg-amber-500'
                      : 'bg-red-500'
                  }`}
                  style={{ width: `${Math.max(5, Math.min(100, systemRiskScore))}%` }}
                />
              </div>
              <p className="text-[11px] text-slate-400 leading-normal">
                Derived from base 100 score with documented penalties: Critical (-25), High (-15), Medium (-5), Low (-1).
              </p>
            </div>

            {/* Severity Distribution Bars */}
            <div className="mt-5 space-y-2">
              <span className="text-xs font-mono text-slate-400 block uppercase font-medium">
                Severity Breakdown
              </span>
              <div className="space-y-1.5 font-mono text-xs">
                {severityBarData.map((s) => (
                  <div key={s.name} className="flex items-center justify-between text-[11px]">
                    <div className="flex items-center space-x-2">
                      <span className="w-2 h-2 rounded-full" style={{ backgroundColor: s.fill }} />
                      <span className="text-slate-300">{s.name}</span>
                    </div>
                    <span className="text-slate-400 font-bold">{s.count}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="pt-3 border-t border-[#1c273c] text-[10px] font-mono text-slate-500 flex justify-between">
            <span>Latest: {latestAudit?.generated_at?.slice(0, 16) || 'Baseline'}</span>
            <span>Audit: {latestAudit?.status || 'Active'}</span>
          </div>
        </div>

        {/* Network Activity Throughput Chart (2 Cols) */}
        <div className="lg:col-span-2 bg-[#0e1626] border border-[#1c273c] rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between border-b border-[#1c273c] pb-3 gap-2">
            <div className="flex items-center space-x-2">
              <Radio className="w-4 h-4 text-cyan-400" />
              <h3 className="font-mono font-bold text-slate-200 text-sm">
                Network Activity & Throughput (Mbps)
              </h3>
            </div>
            <div className="flex items-center space-x-2">
              <span className="px-2 py-0.5 bg-slate-900 border border-slate-800 rounded text-[10px] font-mono text-cyan-400">
                psutil System I/O + Telemetry
              </span>
              <span className="text-[10px] font-mono text-slate-500">Live Sample Stream</span>
            </div>
          </div>

          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={throughputHistory}>
                <defs>
                  <linearGradient id="colorBandwidth" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1c273c" vertical={false} />
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} fontFamily="monospace" />
                <YAxis stroke="#64748b" fontSize={11} fontFamily="monospace" unit=" Mb" />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0c1322',
                    borderColor: '#1c273c',
                    borderRadius: '8px',
                    color: '#f1f5f9',
                    fontFamily: 'monospace',
                    fontSize: '11px'
                  }}
                  formatter={(value) => [`${value} Mbps`, 'Measured Bandwidth']}
                />
                <Area
                  type="monotone"
                  dataKey="mbps"
                  stroke="#06b6d4"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#colorBandwidth)"
                  name="Throughput"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
          <p className="text-[10px] font-mono text-slate-500 text-right">
            Measured network interface throughput sampled every 2 seconds.
          </p>
        </div>
      </div>

      {/* SECTION E: PORT AND SERVICE OVERVIEW (Properly Separated) */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Port State Classification */}
        <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between border-b border-[#1c273c] pb-3">
            <div className="flex items-center space-x-2">
              <Server className="w-4 h-4 text-slate-300" />
              <h3 className="font-mono font-bold text-slate-200 text-sm">
                TCP Port State Classification
              </h3>
            </div>
            <span className="text-[10px] font-mono text-slate-400">Network Layer (L4)</span>
          </div>

          <p className="text-xs text-slate-400">
            Perimeter ports categorized strictly by TCP handshake connectivity state.
          </p>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 pt-2">
            <div className="p-3 bg-[#090e1a] border border-[#1c273c] rounded-xl text-center">
              <span className="text-[10px] font-mono uppercase text-slate-400 block">Open</span>
              <span className="text-xl font-bold font-mono text-red-400 mt-0.5 block">
                {portAuditStats.open}
              </span>
              <span className="text-[10px] text-slate-500">SYN/ACK Rcvd</span>
            </div>
            <div className="p-3 bg-[#090e1a] border border-[#1c273c] rounded-xl text-center">
              <span className="text-[10px] font-mono uppercase text-slate-400 block">Closed</span>
              <span className="text-xl font-bold font-mono text-slate-300 mt-0.5 block">
                {portAuditStats.closed}
              </span>
              <span className="text-[10px] text-slate-500">RST Rcvd</span>
            </div>
            <div className="p-3 bg-[#090e1a] border border-[#1c273c] rounded-xl text-center">
              <span className="text-[10px] font-mono uppercase text-slate-400 block">Filtered</span>
              <span className="text-xl font-bold font-mono text-amber-400 mt-0.5 block">
                {portAuditStats.filtered}
              </span>
              <span className="text-[10px] text-slate-500">Firewall Drop</span>
            </div>
            <div className="p-3 bg-[#090e1a] border border-[#1c273c] rounded-xl text-center">
              <span className="text-[10px] font-mono uppercase text-slate-400 block">Unknown</span>
              <span className="text-xl font-bold font-mono text-slate-400 mt-0.5 block">
                {portAuditStats.unknown}
              </span>
              <span className="text-[10px] text-slate-500">Unprobed</span>
            </div>
          </div>
        </div>

        {/* TLS / Encryption Status (Separated from port state) */}
        <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between border-b border-[#1c273c] pb-3">
            <div className="flex items-center space-x-2">
              <Lock className="w-4 h-4 text-emerald-400" />
              <h3 className="font-mono font-bold text-slate-200 text-sm">
                Service Encryption & TLS Audit
              </h3>
            </div>
            <span className="text-[10px] font-mono text-slate-400">Application Layer (L7)</span>
          </div>

          <p className="text-xs text-slate-400">
            Cryptographic status evaluated independently from listening port state.
          </p>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 pt-2">
            <div className="p-3 bg-[#090e1a] border border-[#1c273c] rounded-xl text-center">
              <span className="text-[10px] font-mono uppercase text-slate-400 block">TLS Active</span>
              <span className="text-xl font-bold font-mono text-emerald-400 mt-0.5 block">
                {tlsAuditStats.tlsDetected}
              </span>
              <span className="text-[10px] text-slate-500">Handshake OK</span>
            </div>
            <div className="p-3 bg-[#090e1a] border border-[#1c273c] rounded-xl text-center">
              <span className="text-[10px] font-mono uppercase text-slate-400 block">Plaintext</span>
              <span className="text-xl font-bold font-mono text-amber-400 mt-0.5 block">
                {tlsAuditStats.tlsNotDetected}
              </span>
              <span className="text-[10px] text-slate-500">No TLS Found</span>
            </div>
            <div className="p-3 bg-[#090e1a] border border-[#1c273c] rounded-xl text-center">
              <span className="text-[10px] font-mono uppercase text-slate-400 block">Cert Invalid</span>
              <span className="text-xl font-bold font-mono text-red-400 mt-0.5 block">
                {tlsAuditStats.certInvalid}
              </span>
              <span className="text-[10px] text-slate-500">Expired/Failed</span>
            </div>
            <div className="p-3 bg-[#090e1a] border border-[#1c273c] rounded-xl text-center">
              <span className="text-[10px] font-mono uppercase text-slate-400 block">Unassessed</span>
              <span className="text-xl font-bold font-mono text-slate-400 mt-0.5 block">
                {tlsAuditStats.notAssessed}
              </span>
              <span className="text-[10px] text-slate-500">Non-HTTP Scope</span>
            </div>
          </div>
        </div>
      </div>

      {/* SECTION F: LIVE TELEMETRY PANEL */}
      <TerminalConsole
        logs={telemetryLogs}
        onClear={onClearLogs}
        title="Live Security Telemetry Feed"
        isSimulated={false}
        isConnected={isWsConnected}
      />

      {/* SECTION G: RECENT SECURITY OPERATIONS LOG */}
      <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[#1c273c] pb-3">
          <div className="flex items-center space-x-2">
            <FileText className="w-4 h-4 text-cyan-400" />
            <h3 className="font-mono font-bold text-slate-200 text-sm">
              Recent Security Operations Audit Log
            </h3>
          </div>
          <span className="text-xs font-mono text-slate-400">
            Total Logged Events: {scansHistory.length}
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead>
              <tr className="border-b border-[#1c273c] text-slate-400 uppercase tracking-wider bg-[#080d18]">
                <th className="p-3">Audit ID / Tool</th>
                <th className="p-3">Module Name</th>
                <th className="p-3">Target Scope</th>
                <th className="p-3">Severity</th>
                <th className="p-3">Verification</th>
                <th className="p-3">Summary</th>
                <th className="p-3">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1c273c] text-slate-300">
              {scansHistory.length === 0 ? (
                <tr>
                  <td colSpan={7} className="p-6 text-center text-slate-500 italic">
                    No scan events recorded yet. Run a Security Audit to populate operations logs.
                  </td>
                </tr>
              ) : (
                scansHistory.slice(0, 10).map((scan, idx) => (
                  <tr key={idx} className="hover:bg-[#131f37] transition-colors">
                    <td className="p-3 text-cyan-400 font-semibold">{scan.tool_id || `AUD-${idx + 1}`}</td>
                    <td className="p-3 text-slate-200 font-medium">{scan.tool_name}</td>
                    <td className="p-3 text-slate-400">{scan.target}</td>
                    <td className="p-3">
                      <SeverityBadge level={scan.severity} />
                    </td>
                    <td className="p-3">
                      <span className="text-[10px] px-2 py-0.5 rounded border border-slate-700 bg-slate-800 text-slate-300">
                        {scan.verification_status || "Confirmed"}
                      </span>
                    </td>
                    <td className="p-3 max-w-sm truncate text-slate-300" title={scan.summary}>
                      {scan.summary}
                    </td>
                    <td className="p-3 text-slate-500 text-[11px] whitespace-nowrap">{scan.timestamp}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

export default DashboardOverview;
