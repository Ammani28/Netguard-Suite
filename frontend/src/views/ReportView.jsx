import React, { useState, useEffect } from 'react';
import {
  FileText, Download, Printer, CheckCircle, RefreshCw,
  AlertTriangle, Shield, Clock, ArrowRight, ShieldCheck, Layers
} from 'lucide-react';
import SeverityBadge from '../components/SeverityBadge';
import { fetchExecutiveSummary, exportReportJSON, exportReportCSV, fetchAuditHistory } from '../services/api';

const ReportView = ({ scansHistory = [], systemRiskScore = 100.0 }) => {
  const [reportData, setReportData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [prevReport, setPrevReport] = useState(null);

  useEffect(() => {
    loadLatestReport();
  }, []);

  const loadLatestReport = async () => {
    setLoading(true);
    try {
      const [sumRes, histRes] = await Promise.all([
        fetchExecutiveSummary(),
        fetchAuditHistory()
      ]);

      if (sumRes && sumRes.data) {
        setReportData(sumRes.data);
      }

      // Find previous audit for comparison if available
      if (histRes && histRes.data && histRes.data.length > 1) {
        setPrevReport(histRes.data[1]);
      }
    } catch (err) {
      console.error('Failed to load executive summary:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleDownloadJSON = async () => {
    try {
      const res = await exportReportJSON(reportData?.audit_id);
      const dataToExport = res?.data || reportData;
      const blob = new Blob([JSON.stringify(dataToExport, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `NetGuard_Audit_${reportData?.audit_id || 'Report'}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      console.error('JSON export failed:', err);
    }
  };

  const handleDownloadCSV = async () => {
    try {
      const res = await exportReportCSV(reportData?.audit_id);
      const url = window.URL.createObjectURL(new Blob([res.data], { type: 'text/csv' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = `NetGuard_Audit_${reportData?.audit_id || 'Report'}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
    } catch (err) {
      console.error('CSV export failed:', err);
    }
  };

  const handlePrintPDF = () => {
    window.print();
  };

  const resultsList = Array.isArray(reportData?.scan_results) ? reportData.scan_results : [];

  return (
    <div className="p-6 space-y-6 font-sans">
      {/* Title & Exporter Actions (Hidden on Print) */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#1c273c] pb-4 no-print">
        <div>
          <div className="flex items-center space-x-2 text-cyan-400 font-mono text-xs font-semibold mb-1">
            <FileText className="w-4 h-4 text-cyan-400" />
            <span>OFFICIAL EXECUTIVE ASSESSMENT REPORT</span>
          </div>
          <h2 className="text-2xl font-bold text-slate-100 font-mono tracking-tight">
            Executive Security Audit Report
          </h2>
          <p className="text-slate-400 text-xs sm:text-sm mt-1">
            Formal technical evaluation, verified evidence documentation, and executive risk posture index.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={loadLatestReport}
            className="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono font-medium rounded-lg flex items-center space-x-1.5 transition"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh</span>
          </button>
          <button
            onClick={handleDownloadCSV}
            className="px-3.5 py-2 bg-[#141e34] hover:bg-[#1b2946] border border-[#243555] text-slate-200 text-xs font-mono font-medium rounded-lg flex items-center space-x-1.5 transition"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export CSV</span>
          </button>
          <button
            onClick={handleDownloadJSON}
            className="px-3.5 py-2 bg-[#141e34] hover:bg-[#1b2946] border border-[#243555] text-slate-200 text-xs font-mono font-medium rounded-lg flex items-center space-x-1.5 transition"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export JSON</span>
          </button>
          <button
            onClick={handlePrintPDF}
            className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-slate-950 text-xs font-mono font-bold rounded-lg flex items-center space-x-1.5 transition shadow-sm"
          >
            <Printer className="w-3.5 h-3.5" />
            <span>Print / PDF</span>
          </button>
        </div>
      </div>

      {loading ? (
        <div className="py-20 text-center text-slate-500 font-mono text-sm animate-pulse">
          Generating Executive Audit Report Summary...
        </div>
      ) : reportData ? (
        <div className="space-y-6">
          {/* Executive Report Metadata Card */}
          <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-[#1c273c] pb-3 gap-2">
              <div>
                <span className="text-xs font-mono text-cyan-400 font-semibold uppercase">
                  Session Identifier
                </span>
                <h3 className="text-xl font-bold font-mono text-slate-100 mt-0.5">
                  {reportData.audit_id}
                </h3>
              </div>
              <div className="flex items-center space-x-2">
                <span className="px-2.5 py-1 bg-emerald-950/60 border border-emerald-800 text-emerald-400 text-xs font-mono rounded-lg font-bold">
                  STATUS: {reportData.status}
                </span>
              </div>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 font-mono text-xs">
              <div className="p-3 bg-[#080d18] border border-[#1c273c] rounded-xl">
                <span className="text-slate-500 uppercase text-[10px] block">Target Scope</span>
                <span className="font-bold text-slate-200 mt-1 block truncate">
                  {reportData.target_scope}
                </span>
              </div>
              <div className="p-3 bg-[#080d18] border border-[#1c273c] rounded-xl">
                <span className="text-slate-500 uppercase text-[10px] block">Execution Duration</span>
                <span className="font-bold text-cyan-400 mt-1 block">
                  {reportData.estimated_time_seconds}s
                </span>
              </div>
              <div className="p-3 bg-[#080d18] border border-[#1c273c] rounded-xl">
                <span className="text-slate-500 uppercase text-[10px] block">Modules Executed</span>
                <span className="font-bold text-slate-200 mt-1 block">
                  {reportData.total_tools_run} ({reportData.modules_failed_count} failed)
                </span>
              </div>
              <div className="p-3 bg-[#080d18] border border-[#1c273c] rounded-xl">
                <span className="text-slate-500 uppercase text-[10px] block">Generated At</span>
                <span className="font-bold text-slate-400 mt-1 block truncate">
                  {reportData.generated_at}
                </span>
              </div>
            </div>
          </div>

          {/* Risk Score & Scoring Explanation */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-6 flex flex-col justify-between">
              <div>
                <span className="text-xs font-mono text-slate-400 uppercase font-semibold block">
                  Executive Risk Score
                </span>
                <div className="text-4xl font-bold font-mono text-slate-100 mt-2">
                  <span className={
                    reportData.risk_score >= 90
                      ? 'text-emerald-400'
                      : reportData.risk_score >= 70
                      ? 'text-amber-400'
                      : 'text-red-400'
                  }>
                    {reportData.risk_score}
                  </span>
                  <span className="text-sm font-normal text-slate-500 ml-1">/ 100</span>
                </div>
              </div>

              {prevReport && (
                <div className="mt-4 pt-3 border-t border-[#1c273c] text-xs font-mono text-slate-400 flex items-center justify-between">
                  <span>Prior Audit Comparison:</span>
                  <span className={`font-bold ${
                    reportData.risk_score >= prevReport.risk_score ? 'text-emerald-400' : 'text-red-400'
                  }`}>
                    {reportData.risk_score - prevReport.risk_score >= 0 ? '+' : ''}
                    {Math.round((reportData.risk_score - prevReport.risk_score) * 10) / 10} pts
                  </span>
                </div>
              )}
            </div>

            <div className="md:col-span-2 bg-[#0e1626] border border-[#1c273c] rounded-2xl p-6 space-y-3">
              <span className="text-xs font-mono text-cyan-400 uppercase font-semibold block">
                Documented Risk Algorithm Explanation
              </span>
              <p className="text-xs text-slate-300 leading-relaxed font-mono">
                {reportData.scoring_explanation}
              </p>

              {/* Threat Severity Distribution Badges */}
              <div className="grid grid-cols-5 gap-2 pt-2 text-center font-mono text-xs">
                <div className="p-2 bg-red-950/40 border border-red-900 rounded-lg">
                  <span className="text-base font-bold text-red-400 block">{reportData.threat_breakdown?.Critical || 0}</span>
                  <span className="text-[10px] text-slate-400">Critical</span>
                </div>
                <div className="p-2 bg-amber-950/40 border border-amber-900 rounded-lg">
                  <span className="text-base font-bold text-amber-400 block">{reportData.threat_breakdown?.High || 0}</span>
                  <span className="text-[10px] text-slate-400">High</span>
                </div>
                <div className="p-2 bg-yellow-950/40 border border-yellow-900 rounded-lg">
                  <span className="text-base font-bold text-yellow-300 block">{reportData.threat_breakdown?.Medium || 0}</span>
                  <span className="text-[10px] text-slate-400">Medium</span>
                </div>
                <div className="p-2 bg-emerald-950/40 border border-emerald-900 rounded-lg">
                  <span className="text-base font-bold text-emerald-400 block">{reportData.threat_breakdown?.Low || 0}</span>
                  <span className="text-[10px] text-slate-400">Low</span>
                </div>
                <div className="p-2 bg-slate-850 border border-slate-700 rounded-lg">
                  <span className="text-base font-bold text-slate-300 block">{reportData.threat_breakdown?.Info || 0}</span>
                  <span className="text-[10px] text-slate-400">Info</span>
                </div>
              </div>
            </div>
          </div>

          {/* Key Executive Recommendations */}
          <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-6 space-y-3">
            <div className="flex items-center space-x-2 text-emerald-400 font-mono font-bold text-xs uppercase">
              <CheckCircle className="w-4 h-4 text-emerald-400" />
              <span>Prioritized Executive Remediation Actions</span>
            </div>
            <ul className="space-y-2 text-xs font-mono text-slate-300">
              {(Array.isArray(reportData?.global_recommendations) ? reportData.global_recommendations : []).map((rec, i) => (
                <li key={i} className="flex items-start space-x-2 bg-[#080d18] p-3 rounded-xl border border-[#1c273c]">
                  <span className="text-emerald-400 font-bold select-none">{i + 1}.</span>
                  <span className="leading-relaxed">{rec}</span>
                </li>
              ))}
            </ul>
          </div>

          {/* Aggregated Scan Findings Table with Evidence */}
          <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-6 space-y-4">
            <h3 className="font-mono font-bold text-slate-200 text-sm">
              Comprehensive Finding & Technical Evidence Log ({resultsList.length})
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead>
                  <tr className="border-b border-[#1c273c] text-slate-400 uppercase tracking-wider bg-[#080d18] text-[11px]">
                    <th className="p-3">Module ID</th>
                    <th className="p-3">Tool Name</th>
                    <th className="p-3">Severity</th>
                    <th className="p-3">Verification</th>
                    <th className="p-3">Technical Finding</th>
                    <th className="p-3">Recommended Remediation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1c273c] text-slate-300">
                  {resultsList.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="p-6 text-center text-slate-500 italic">
                        No findings recorded in this audit report.
                      </td>
                    </tr>
                  ) : (
                    resultsList.map((res, idx) => (
                      <tr key={res?.tool_id || idx} className="hover:bg-[#131f37] transition">
                        <td className="p-3 text-cyan-400 font-semibold">{res?.tool_id || `AUD-${idx + 1}`}</td>
                        <td className="p-3 font-medium text-slate-200">{res?.tool_name}</td>
                        <td className="p-3">
                          <SeverityBadge level={res?.severity || 'Info'} />
                        </td>
                        <td className="p-3">
                          <span className="text-[10px] px-1.5 py-0.5 rounded border border-slate-700 bg-slate-800 text-slate-300">
                            {res?.verification_status || "Confirmed"}
                          </span>
                        </td>
                        <td className="p-3 max-w-xs truncate" title={res?.summary}>
                          {res?.summary}
                        </td>
                        <td className="p-3 max-w-xs truncate text-slate-400" title={res?.recommendations?.[0]}>
                          {Array.isArray(res?.recommendations) ? res.recommendations[0] : (res?.recommendations || 'N/A')}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
};

export default ReportView;
