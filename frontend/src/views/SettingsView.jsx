import React, { useState, useEffect } from 'react';
import {
  Settings, ShieldCheck, Plus, Trash2, CheckCircle,
  AlertTriangle, RefreshCw, Cpu, Globe, Server
} from 'lucide-react';
import {
  fetchSystemStatus, fetchSystemModules, fetchAuthorizedScopes,
  addAuthorizedScope, removeAuthorizedScope
} from '../services/api';

const SettingsView = () => {
  const [systemStatus, setSystemStatus] = useState(null);
  const [modulesList, setModulesList] = useState([]);
  const [authorizedScopes, setAuthorizedScopes] = useState([]);
  const [newScopeInput, setNewScopeInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [feedbackMsg, setFeedbackMsg] = useState('');

  useEffect(() => {
    loadSettingsData();
  }, []);

  const loadSettingsData = async () => {
    setLoading(true);
    try {
      const [statusRes, modulesRes, scopesRes] = await Promise.all([
        fetchSystemStatus(),
        fetchSystemModules(),
        fetchAuthorizedScopes()
      ]);
      if (statusRes?.data) setSystemStatus(statusRes.data);
      if (modulesRes?.data) setModulesList(modulesRes.data);
      if (scopesRes?.data) setAuthorizedScopes(scopesRes.data);
    } catch (err) {
      console.error('Failed to load settings data:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleAddScope = async (e) => {
    e.preventDefault();
    if (!newScopeInput.trim()) return;

    try {
      const res = await addAuthorizedScope(newScopeInput.trim());
      if (res?.data?.active_scopes) {
        setAuthorizedScopes(res.data.active_scopes);
        setFeedbackMsg(`Scope '${newScopeInput.trim()}' authorized successfully.`);
        setNewScopeInput('');
        setTimeout(() => setFeedbackMsg(''), 4000);
      }
    } catch (err) {
      setFeedbackMsg(`Failed to authorize scope: ${err.message}`);
      setTimeout(() => setFeedbackMsg(''), 4000);
    }
  };

  const handleRemoveScope = async (scope) => {
    try {
      const res = await removeAuthorizedScope(scope);
      if (res?.data?.active_scopes) {
        setAuthorizedScopes(res.data.active_scopes);
        setFeedbackMsg(`Scope '${scope}' removed.`);
        setTimeout(() => setFeedbackMsg(''), 4000);
      }
    } catch (err) {
      console.error('Failed to remove scope:', err);
    }
  };

  return (
    <div className="p-6 space-y-6 font-sans">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#1c273c] pb-4">
        <div>
          <div className="flex items-center space-x-2 text-cyan-400 font-mono text-xs font-semibold mb-1">
            <Settings className="w-4 h-4 text-cyan-400" />
            <span>CONFIGURATION & MODULE READINESS</span>
          </div>
          <h2 className="text-2xl font-bold font-mono text-slate-100 tracking-tight">
            Scope Authorization & Module Registry
          </h2>
          <p className="text-slate-400 text-xs sm:text-sm mt-1">
            Configure permitted audit targets and verify operational readiness across all 30 security inspection tools.
          </p>
        </div>

        <button
          onClick={loadSettingsData}
          disabled={loading}
          className="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-mono font-medium flex items-center space-x-1.5 transition self-start sm:self-auto"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Reload Configuration</span>
        </button>
      </div>

      {feedbackMsg && (
        <div className="p-3 bg-[#080d18] border border-cyan-800/80 rounded-xl text-xs font-mono text-cyan-300 flex items-center space-x-2">
          <CheckCircle className="w-4 h-4 text-cyan-400" />
          <span>{feedbackMsg}</span>
        </div>
      )}

      {/* Grid: Scope Manager + System Diagnostics */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left 2 Cols: Authorized Target Scope Registry */}
        <div className="lg:col-span-2 bg-[#0e1626] border border-[#1c273c] rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-[#1c273c] pb-3">
            <div className="flex items-center space-x-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <h3 className="font-mono font-bold text-slate-200 text-sm">
                Authorized Target Scopes (SOC Whitelist)
              </h3>
            </div>
            <span className="text-[10px] font-mono text-slate-500">Explicit Permission Enforcement</span>
          </div>

          <p className="text-xs text-slate-400 leading-relaxed">
            Per cybersecurity compliance policies, NetGuard enforces explicit authorization checks prior to conducting network scans or web vulnerability assessments.
          </p>

          {/* Add Scope Input */}
          <form onSubmit={handleAddScope} className="flex gap-2">
            <input
              type="text"
              value={newScopeInput}
              onChange={(e) => setNewScopeInput(e.target.value)}
              placeholder="Add IP (192.168.1.50), Subnet (10.0.0.0/24), or Domain (internal.test)..."
              className="flex-1 bg-[#080d18] border border-[#22334f] focus:border-cyan-500 rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none"
            />
            <button
              type="submit"
              className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-mono font-bold text-xs rounded-lg flex items-center space-x-1.5 transition whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Authorize Scope</span>
            </button>
          </form>

          {/* Active Scopes List */}
          <div className="space-y-2 max-h-60 overflow-y-auto">
            {authorizedScopes.map((scope) => (
              <div
                key={scope}
                className="flex items-center justify-between p-2.5 bg-[#080d18] border border-[#1c273c] rounded-lg font-mono text-xs text-slate-200"
              >
                <div className="flex items-center space-x-2">
                  <span className="w-2 h-2 rounded-full bg-emerald-400" />
                  <span className="font-semibold">{scope}</span>
                  {scope.includes('/') && (
                    <span className="text-[10px] text-slate-500">(CIDR Subnet)</span>
                  )}
                  {scope.startsWith('127.') && (
                    <span className="text-[10px] text-slate-500">(Loopback)</span>
                  )}
                </div>

                {!['127.0.0.1', 'localhost'].includes(scope) && (
                  <button
                    onClick={() => handleRemoveScope(scope)}
                    className="p-1 text-slate-500 hover:text-red-400 rounded transition"
                    title="Remove from authorized scope"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>

        {/* Right 1 Col: Platform Diagnostic Health */}
        <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-5 space-y-4">
          <div className="border-b border-[#1c273c] pb-3">
            <h3 className="font-mono font-bold text-slate-200 text-sm">Backend Engine Diagnostics</h3>
          </div>

          {systemStatus ? (
            <div className="space-y-3 font-mono text-xs">
              <div className="flex justify-between p-2 bg-[#080d18] rounded-lg border border-[#1c273c]">
                <span className="text-slate-400">Server Status:</span>
                <span className="text-emerald-400 font-bold">{systemStatus.status}</span>
              </div>
              <div className="flex justify-between p-2 bg-[#080d18] rounded-lg border border-[#1c273c]">
                <span className="text-slate-400">Python Runtime:</span>
                <span className="text-slate-200">{systemStatus.python_version}</span>
              </div>
              <div className="flex justify-between p-2 bg-[#080d18] rounded-lg border border-[#1c273c]">
                <span className="text-slate-400">Scapy Library:</span>
                <span className={systemStatus.scapy_installed ? 'text-emerald-400 font-bold' : 'text-amber-400'}>
                  {systemStatus.scapy_installed ? 'Installed (v2.8.0)' : 'Not Installed'}
                </span>
              </div>
              <div className="flex justify-between p-2 bg-[#080d18] rounded-lg border border-[#1c273c]">
                <span className="text-slate-400">Npcap Driver:</span>
                <span className={systemStatus.npcap_installed ? 'text-emerald-400 font-bold' : 'text-amber-400'}>
                  {systemStatus.npcap_installed ? 'Installed (NDIS 6)' : 'Missing (npcap.com)'}
                </span>
              </div>
              <div className="flex justify-between p-2 bg-[#080d18] rounded-lg border border-[#1c273c]">
                <span className="text-slate-400">Process Elevation:</span>
                <span className={systemStatus.admin_privileges ? 'text-emerald-400 font-bold' : 'text-blue-400'}>
                  {systemStatus.admin_privileges ? 'Administrator' : 'Standard User'}
                </span>
              </div>
              <div className="flex justify-between p-2 bg-[#080d18] rounded-lg border border-[#1c273c]">
                <span className="text-slate-400">Uptime:</span>
                <span className="text-slate-300">{Math.round(systemStatus.uptime_seconds)}s</span>
              </div>
              <div className="flex justify-between p-2 bg-[#080d18] rounded-lg border border-[#1c273c]">
                <span className="text-slate-400">Operational Tools:</span>
                <span className="text-cyan-400 font-bold">{systemStatus.modules_operational} / {systemStatus.total_modules}</span>
              </div>
            </div>
          ) : (
            <div className="py-6 text-center text-slate-500 font-mono text-xs animate-pulse">
              Retrieving diagnostics...
            </div>
          )}
        </div>
      </div>

      {/* Module Readiness Registry Table (All 30 Tools) */}
      <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl overflow-hidden shadow-lg space-y-3 p-5">
        <div className="flex items-center justify-between border-b border-[#1c273c] pb-3">
          <div>
            <h3 className="font-mono font-bold text-slate-200 text-sm">
              30 Security Modules Registry & Readiness Verification
            </h3>
            <p className="text-slate-400 text-xs mt-0.5">
              Live inspection of execution driver, data origin, and module dependency status.
            </p>
          </div>
          <span className="text-xs font-mono text-cyan-400 font-semibold">
            {modulesList.filter(m => m.operational_status === 'OPERATIONAL').length} / {modulesList.length} Operational
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead>
              <tr className="border-b border-[#1c273c] text-slate-400 uppercase bg-[#080d18] text-[11px]">
                <th className="p-3">Tool ID</th>
                <th className="p-3">Module Name</th>
                <th className="p-3">Category</th>
                <th className="p-3">Purpose</th>
                <th className="p-3">Data Origin</th>
                <th className="p-3 text-right">Readiness</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1c273c] text-slate-300">
              {modulesList.map((mod) => (
                <tr key={mod.id} className="hover:bg-[#131f37] transition">
                  <td className="p-3 font-semibold text-cyan-400 whitespace-nowrap">{mod.id}</td>
                  <td className="p-3 text-slate-200 font-medium whitespace-nowrap">{mod.name}</td>
                  <td className="p-3 text-slate-400 whitespace-nowrap">{mod.category}</td>
                  <td className="p-3 text-slate-300 max-w-sm truncate" title={mod.purpose}>{mod.purpose}</td>
                  <td className="p-3 text-[11px] text-slate-400 whitespace-nowrap">{mod.data_origin}</td>
                  <td className="p-3 text-right whitespace-nowrap">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                      mod.operational_status === 'OPERATIONAL'
                        ? 'bg-emerald-950/60 border-emerald-800 text-emerald-400'
                        : 'bg-amber-950/60 border-amber-800 text-amber-300'
                    }`}>
                      {mod.operational_status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

export default SettingsView;
