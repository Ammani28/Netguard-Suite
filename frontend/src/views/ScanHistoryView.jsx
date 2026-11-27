import React, { useState, useEffect } from 'react';
import {
  History, ArrowRight, RefreshCw, FileText, Download,
  CheckCircle, AlertTriangle, ShieldCheck, ChevronRight
} from 'lucide-react';
import SeverityBadge from '../components/SeverityBadge';
import { fetchAuditHistory, fetchAuditById, exportReportJSON, exportReportCSV } from '../services/api';

const ScanHistoryView = ({ onSelectAuditReport }) => {
  const [historyList, setHistoryList] = useState([]);
  const [loading, setLoading] = useState(false);
  const [selectedAuditDetail, setSelectedAuditDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);

  useEffect(() => {
    loadHistory();
  }, []);

  const loadHistory = async () => {
    setLoading(true);
    try {
      const res = await fetchAuditHistory();
      if (res && res.data) {
        setHistoryList(res.data);
      }
    } catch (err) {
      console.error('Failed to load audit history:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleInspectAudit = async (auditId) => {
    setDetailLoading(true);
    try {
      const res = await fetchAuditById(auditId);
      if (res && res.data) {
        setSelectedAuditDetail(res.data);
      }
    } catch (err) {
      console.error('Failed to load audit detail:', err);
    } finally {
      setDetailLoading(false);
    }
  };

  const handleExportCSV = async (auditId) => {
    try {
      const res = await exportReportCSV(auditId);
      const url = window.URL.createObjectURL(new Blob([res.data], { type: 'text/csv' }));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `NetGuard_Audit_${auditId}.csv`);
      document.body.appendChild(link);
      link.click();
      link.remove();
    } catch (err) {
      console.error('CSV export failed:', err);
    }
  };

  return (
    <div className="p-6 space-y-6 font-sans">
      {/* View Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#1c273c] pb-4">
        <div>
          <div className="flex items-center space-x-2 text-cyan-400 font-mono text-xs font-semibold mb-1">
            <History className="w-4 h-4 text-cyan-400" />
            <span>HISTORICAL AUDIT ARCHIVE</span>
          </div>
          <h2 className="text-2xl font-bold font-mono text-slate-100 tracking-tight">
            Security Scan History
          </h2>
          <p className="text-slate-400 text-xs sm:text-sm mt-1">
            Track historical audit iterations, risk score evolutions, and comparative perimeter postures.
          </p>
        </div>

        <button
          onClick={loadHistory}
          disabled={loading}
          className="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-mono font-medium flex items-center space-x-1.5 transition self-start sm:self-auto"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh History</span>
        </button>
      </div>

      {/* History Grid / List */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left 2 Cols: Audits Table */}
        <div className="lg:col-span-2 bg-[#0e1626] border border-[#1c273c] rounded-2xl overflow-hidden shadow-lg">
          <div className="p-4 border-b border-[#1c273c] flex items-center justify-between bg-[#080d18]">
            <span className="text-xs font-mono font-bold text-slate-200">
              Executed Audit Sessions ({historyList.length})
            </span>
            <span className="text-[11px] font-mono text-slate-500">Persistent Disk Storage</span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead>
                <tr className="border-b border-[#1c273c] text-slate-400 uppercase bg-[#080d18]/50 text-[11px]">
                  <th className="p-3">Audit ID</th>
                  <th className="p-3">Target Scope</th>
                  <th className="p-3">Risk Score</th>
                  <th className="p-3">Tools Run</th>
                  <th className="p-3">Generated At</th>
                  <th className="p-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c273c] text-slate-300">
                {historyList.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="p-8 text-center text-slate-500 italic">
                      No audit sessions stored yet. Trigger a security audit to create your first session.
                    </td>
                  </tr>
                ) : (
                  historyList.map((audit, idx) => {
                    const prevAudit = historyList[idx + 1];
                    const scoreDelta = prevAudit ? Math.round((audit.risk_score - prevAudit.risk_score) * 10) / 10 : null;
                    const isSelected = selectedAuditDetail?.audit_id === audit.audit_id;

                    return (
                      <tr
                        key={audit.audit_id}
                        onClick={() => handleInspectAudit(audit.audit_id)}
                        className={`hover:bg-[#131f37] cursor-pointer transition ${
                          isSelected ? 'bg-[#15233d] border-l-2 border-cyan-400' : ''
                        }`}
                      >
                        <td className="p-3 font-semibold text-cyan-400 whitespace-nowrap">
                          {audit.audit_id}
                        </td>
                        <td className="p-3 text-slate-300">{audit.target_scope}</td>
                        <td className="p-3">
                          <span className={`font-bold ${
                            audit.risk_score >= 90
                              ? 'text-emerald-400'
                              : audit.risk_score >= 70
                              ? 'text-amber-400'
                              : 'text-red-400'
                          }`}>
                            {audit.risk_score}/100
                          </span>
                          {scoreDelta !== null && (
                            <span className={`ml-1.5 text-[10px] ${
                              scoreDelta > 0 ? 'text-emerald-400' : scoreDelta < 0 ? 'text-red-400' : 'text-slate-500'
                            }`}>
                              ({scoreDelta > 0 ? `+${scoreDelta}` : scoreDelta})
                            </span>
                          )}
                        </td>
                        <td className="p-3 text-slate-400">
                          {audit.total_tools_run} {audit.modules_failed_count > 0 && (
                            <span className="text-red-400 text-[10px]">({audit.modules_failed_count} failed)</span>
                          )}
                        </td>
                        <td className="p-3 text-slate-500 text-[11px] whitespace-nowrap">
                          {audit.generated_at}
                        </td>
                        <td className="p-3 text-right">
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              handleInspectAudit(audit.audit_id);
                            }}
                            className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-[11px] font-mono transition"
                          >
                            View
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right 1 Col: Selected Audit Inspector */}
        <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-5 space-y-4">
          <div className="border-b border-[#1c273c] pb-3 flex items-center justify-between">
            <h3 className="font-mono font-bold text-slate-200 text-sm">Session Detail Inspector</h3>
            {selectedAuditDetail && (
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-800 text-emerald-400">
                {selectedAuditDetail.status}
              </span>
            )}
          </div>

          {detailLoading ? (
            <div className="py-12 text-center text-slate-500 font-mono text-xs animate-pulse">
              Loading session report details...
            </div>
          ) : selectedAuditDetail ? (
            <div className="space-y-4 font-mono text-xs">
              <div className="space-y-2 bg-[#080d18] p-3 rounded-xl border border-[#1c273c]">
                <div className="flex justify-between">
                  <span className="text-slate-500">Audit ID:</span>
                  <span className="text-cyan-400 font-bold">{selectedAuditDetail.audit_id}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Target:</span>
                  <span className="text-slate-200">{selectedAuditDetail.target_scope}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Risk Score:</span>
                  <span className="text-slate-100 font-bold">{selectedAuditDetail.risk_score} / 100</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Tools Run:</span>
                  <span className="text-slate-300">{selectedAuditDetail.total_tools_run} Modules</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Duration:</span>
                  <span className="text-slate-400">{selectedAuditDetail.estimated_time_seconds}s</span>
                </div>
              </div>

              {/* Threat Severity Breakdown */}
              <div>
                <span className="text-slate-400 uppercase text-[10px] block mb-1">
                  Threat Breakdown:
                </span>
                <div className="grid grid-cols-4 gap-1.5 text-center text-[10px]">
                  <div className="p-1.5 bg-red-950/40 border border-red-900 rounded">
                    <span className="text-red-400 font-bold block">{selectedAuditDetail.threat_breakdown?.Critical || 0}</span>
                    <span className="text-slate-500">Crit</span>
                  </div>
                  <div className="p-1.5 bg-amber-950/40 border border-amber-900 rounded">
                    <span className="text-amber-400 font-bold block">{selectedAuditDetail.threat_breakdown?.High || 0}</span>
                    <span className="text-slate-500">High</span>
                  </div>
                  <div className="p-1.5 bg-yellow-950/40 border border-yellow-900 rounded">
                    <span className="text-yellow-400 font-bold block">{selectedAuditDetail.threat_breakdown?.Medium || 0}</span>
                    <span className="text-slate-500">Med</span>
                  </div>
                  <div className="p-1.5 bg-emerald-950/40 border border-emerald-900 rounded">
                    <span className="text-emerald-400 font-bold block">{selectedAuditDetail.threat_breakdown?.Low || 0}</span>
                    <span className="text-slate-500">Low</span>
                  </div>
                </div>
              </div>

              {/* Actions */}
              <div className="pt-2 border-t border-[#1c273c] flex flex-col gap-2">
                <button
                  onClick={() => handleExportCSV(selectedAuditDetail.audit_id)}
                  className="w-full px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg flex items-center justify-center space-x-1.5 transition text-xs font-mono"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download CSV Findings</span>
                </button>
              </div>
            </div>
          ) : (
            <div className="py-12 text-center text-slate-500 font-mono text-xs italic">
              Select an audit from the list to inspect session telemetry and export data.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default ScanHistoryView;
