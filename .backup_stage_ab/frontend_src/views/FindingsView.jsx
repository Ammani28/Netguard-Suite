import React, { useState, useMemo } from 'react';
import {
  AlertTriangle, Search, Filter, ShieldAlert, CheckCircle,
  X, ArrowRight, ExternalLink, HelpCircle, FileText
} from 'lucide-react';
import SeverityBadge from '../components/SeverityBadge';

const FindingsView = ({ scansHistory = [] }) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedSeverity, setSelectedSeverity] = useState('ALL');
  const [selectedStatus, setSelectedStatus] = useState('ALL');
  const [selectedFinding, setSelectedFinding] = useState(null);

  // Normalize scans into standardized findings objects
  const allFindings = useMemo(() => {
    return scansHistory.map((scan, idx) => {
      const sev = scan.severity || 'Info';
      const status = scan.verification_status || (
        scan.status === 'FAILED' ? 'Scan failure' :
        ['Critical', 'High'].includes(sev) ? 'Confirmed finding' :
        sev === 'Medium' ? 'Potential issue' : 'Confirmed finding'
      );

      return {
        id: scan.tool_id ? `${scan.tool_id}-${idx}` : `FIND-${idx + 1}`,
        audit_id: scan.audit_id || 'AUD-CURRENT',
        tool_id: scan.tool_id || 'sys-audit',
        tool_name: scan.tool_name || 'Security Audit',
        target: scan.target || '127.0.0.1',
        severity: sev,
        summary: scan.summary || 'Security assessment event logged.',
        evidence: scan.evidence || (scan.details ? JSON.stringify(scan.details, null, 2) : 'No raw evidence captured.'),
        recommendations: scan.recommendations || ['Review perimeter firewall and application logs.'],
        verification_status: status,
        timestamp: scan.timestamp || new Date().toISOString()
      };
    });
  }, [scansHistory]);

  // Filtered findings list
  const filteredFindings = useMemo(() => {
    return allFindings.filter((item) => {
      // Search
      const q = searchQuery.toLowerCase().trim();
      const matchesSearch =
        !q ||
        item.tool_name.toLowerCase().includes(q) ||
        item.target.toLowerCase().includes(q) ||
        item.summary.toLowerCase().includes(q) ||
        item.tool_id.toLowerCase().includes(q);

      // Severity
      const matchesSeverity =
        selectedSeverity === 'ALL' || item.severity.toLowerCase() === selectedSeverity.toLowerCase();

      // Status
      const matchesStatus =
        selectedStatus === 'ALL' || item.verification_status.toLowerCase() === selectedStatus.toLowerCase();

      return matchesSearch && matchesSeverity && matchesStatus;
    });
  }, [allFindings, searchQuery, selectedSeverity, selectedStatus]);

  // Metric counts
  const criticalCount = allFindings.filter(f => f.severity.toLowerCase() === 'critical').length;
  const highCount = allFindings.filter(f => f.severity.toLowerCase() === 'high').length;
  const mediumCount = allFindings.filter(f => f.severity.toLowerCase() === 'medium').length;

  return (
    <div className="p-6 space-y-6 font-sans">
      {/* View Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#1c273c] pb-4">
        <div>
          <div className="flex items-center space-x-2 text-cyan-400 font-mono text-xs font-semibold mb-1">
            <AlertTriangle className="w-4 h-4 text-cyan-400" />
            <span>THREAT INTELLIGENCE & TRIAGE</span>
          </div>
          <h2 className="text-2xl font-bold font-mono text-slate-100 tracking-tight">
            Findings & Alerts Repository
          </h2>
          <p className="text-slate-400 text-xs sm:text-sm mt-1">
            Dedicated triage view for security findings, verification status, and remediation evidence.
          </p>
        </div>

        {/* Quick Severity Summary Badges */}
        <div className="flex items-center space-x-2 font-mono text-xs">
          <span className="px-2.5 py-1 bg-red-950/60 border border-red-800 text-red-400 rounded-lg">
            {criticalCount} Critical
          </span>
          <span className="px-2.5 py-1 bg-amber-950/60 border border-amber-800 text-amber-400 rounded-lg">
            {highCount} High
          </span>
          <span className="px-2.5 py-1 bg-yellow-950/60 border border-yellow-800 text-yellow-300 rounded-lg">
            {mediumCount} Medium
          </span>
          <span className="px-2.5 py-1 bg-slate-850 border border-slate-700 text-slate-300 rounded-lg">
            {allFindings.length} Total
          </span>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="bg-[#0e1626] border border-[#1c273c] rounded-xl p-4 flex flex-col md:flex-row items-center gap-3">
        <div className="relative flex-1 w-full">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by finding, module, target, or tool ID..."
            className="w-full bg-[#080d18] border border-[#22334f] focus:border-cyan-500 rounded-lg pl-9 pr-4 py-2 text-xs text-slate-200 placeholder-slate-500 font-mono focus:outline-none"
          />
        </div>

        <div className="flex items-center space-x-2 w-full md:w-auto">
          {/* Severity Dropdown */}
          <select
            value={selectedSeverity}
            onChange={(e) => setSelectedSeverity(e.target.value)}
            className="bg-[#080d18] border border-[#22334f] text-slate-300 text-xs font-mono rounded-lg px-3 py-2 focus:outline-none"
          >
            <option value="ALL">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
            <option value="Info">Info</option>
          </select>

          {/* Verification Status Dropdown */}
          <select
            value={selectedStatus}
            onChange={(e) => setSelectedStatus(e.target.value)}
            className="bg-[#080d18] border border-[#22334f] text-slate-300 text-xs font-mono rounded-lg px-3 py-2 focus:outline-none"
          >
            <option value="ALL">All Verification Statuses</option>
            <option value="Confirmed finding">Confirmed Finding</option>
            <option value="Potential issue">Potential Issue</option>
            <option value="Inconclusive result">Inconclusive Result</option>
            <option value="Scan failure">Scan Failure</option>
          </select>
        </div>
      </div>

      {/* Findings Table */}
      <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl overflow-hidden shadow-lg">
        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead>
              <tr className="border-b border-[#1c273c] text-slate-400 uppercase tracking-wider bg-[#080d18]">
                <th className="p-3.5">Severity</th>
                <th className="p-3.5">Finding Title & Summary</th>
                <th className="p-3.5">Affected Target</th>
                <th className="p-3.5">Security Module</th>
                <th className="p-3.5">Verification</th>
                <th className="p-3.5">Timestamp</th>
                <th className="p-3.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1c273c] text-slate-300">
              {filteredFindings.length === 0 ? (
                <tr>
                  <td colSpan={7} className="p-8 text-center text-slate-500 italic">
                    No findings match current search filters.
                  </td>
                </tr>
              ) : (
                filteredFindings.map((finding) => (
                  <tr
                    key={finding.id}
                    onClick={() => setSelectedFinding(finding)}
                    className="hover:bg-[#131f37] cursor-pointer transition-colors"
                  >
                    <td className="p-3.5">
                      <SeverityBadge level={finding.severity} />
                    </td>
                    <td className="p-3.5 max-w-md">
                      <div className="font-semibold text-slate-100 truncate" title={finding.summary}>
                        {finding.summary}
                      </div>
                      <div className="text-[11px] text-slate-400 truncate mt-0.5">
                        {finding.recommendations[0]}
                      </div>
                    </td>
                    <td className="p-3.5 text-slate-300 font-mono whitespace-nowrap">
                      {finding.target}
                    </td>
                    <td className="p-3.5 whitespace-nowrap">
                      <span className="text-cyan-400 font-semibold">{finding.tool_id}</span>
                      <span className="text-slate-400 ml-1.5">{finding.tool_name}</span>
                    </td>
                    <td className="p-3.5 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                        finding.verification_status === 'Confirmed finding'
                          ? 'bg-red-950/40 border-red-800 text-red-300'
                          : finding.verification_status === 'Potential issue'
                          ? 'bg-amber-950/40 border-amber-800 text-amber-300'
                          : finding.verification_status === 'Scan failure'
                          ? 'bg-slate-800 border-slate-700 text-slate-400'
                          : 'bg-slate-800 border-slate-700 text-slate-300'
                      }`}>
                        {finding.verification_status}
                      </span>
                    </td>
                    <td className="p-3.5 text-slate-500 text-[11px] whitespace-nowrap">
                      {finding.timestamp}
                    </td>
                    <td className="p-3.5 text-right">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedFinding(finding);
                        }}
                        className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-[11px] font-mono transition"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Finding Detail Inspection Drawer / Modal */}
      {selectedFinding && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="absolute inset-0" onClick={() => setSelectedFinding(null)} />
          <div className="relative bg-[#0e1626] border border-[#1c273c] rounded-2xl shadow-2xl max-w-2xl w-full max-h-[85vh] overflow-hidden z-10 flex flex-col font-sans">
            {/* Modal Header */}
            <div className="bg-[#080d18] px-6 py-4 border-b border-[#1c273c] flex items-center justify-between">
              <div className="flex items-center space-x-3">
                <SeverityBadge level={selectedFinding.severity} />
                <h3 className="text-base font-bold font-mono text-slate-100">
                  {selectedFinding.tool_name}
                </h3>
              </div>
              <button
                onClick={() => setSelectedFinding(null)}
                className="p-1.5 text-slate-400 hover:text-slate-100 rounded-lg hover:bg-slate-800"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-6 overflow-y-auto space-y-4 font-mono text-xs">
              <div className="grid grid-cols-2 gap-3 bg-[#080d18] p-3 rounded-xl border border-[#1c273c]">
                <div>
                  <span className="text-slate-500 text-[10px] uppercase">Target Scope:</span>
                  <p className="text-slate-200 font-bold mt-0.5">{selectedFinding.target}</p>
                </div>
                <div>
                  <span className="text-slate-500 text-[10px] uppercase">Verification Status:</span>
                  <p className="text-cyan-400 font-bold mt-0.5">{selectedFinding.verification_status}</p>
                </div>
                <div>
                  <span className="text-slate-500 text-[10px] uppercase">Module ID:</span>
                  <p className="text-slate-300 mt-0.5">{selectedFinding.tool_id}</p>
                </div>
                <div>
                  <span className="text-slate-500 text-[10px] uppercase">Detection Time:</span>
                  <p className="text-slate-400 mt-0.5">{selectedFinding.timestamp}</p>
                </div>
              </div>

              <div>
                <span className="text-slate-400 text-xs uppercase font-bold block mb-1">
                  Findings Summary:
                </span>
                <p className="p-3 bg-[#080d18] border border-[#1c273c] rounded-xl text-slate-200 leading-relaxed">
                  {selectedFinding.summary}
                </p>
              </div>

              <div>
                <span className="text-slate-400 text-xs uppercase font-bold block mb-1">
                  Technical Evidence:
                </span>
                <pre className="p-3 bg-[#050811] border border-[#1c273c] rounded-xl text-slate-300 overflow-x-auto whitespace-pre-wrap max-h-48">
                  {selectedFinding.evidence}
                </pre>
              </div>

              <div>
                <span className="text-emerald-400 text-xs uppercase font-bold block mb-1 flex items-center space-x-1">
                  <CheckCircle className="w-3.5 h-3.5 inline text-emerald-400 mr-1" />
                  Recommended Remediation:
                </span>
                <ul className="space-y-1.5">
                  {selectedFinding.recommendations.map((rec, i) => (
                    <li key={i} className="p-2.5 bg-emerald-950/20 border border-emerald-900/40 rounded-lg text-emerald-300">
                      {rec}
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            {/* Modal Footer */}
            <div className="bg-[#080d18] px-6 py-3 border-t border-[#1c273c] flex justify-end">
              <button
                onClick={() => setSelectedFinding(null)}
                className="px-4 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono rounded-lg transition"
              >
                Close Triage Detail
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default FindingsView;
