import React, { useState } from 'react';
import {
  Radio, Search, Play, AlertOctagon, Cpu, Wifi, ShieldAlert,
  Server, Network, MapPin, Activity, Zap, Lock, AlertTriangle,
  CheckCircle, ChevronRight, Layers, Eye
} from 'lucide-react';
import SeverityBadge from '../components/SeverityBadge';
import TerminalConsole from '../components/TerminalConsole';
import {
  fetchPacketSniffer, runPortScan, fetchIDSAlerts, fetchARPDetection,
  runDNSAnalysis, runPingSweep, lookupMACVendor, fetchBandwidthStats,
  fetchIPGeolocation, runDDoSStream, fetchWiFiAnalyzer, runTCPProtocolAnalysis,
  fetchTopologyMap, runPacketLossAnalysis, auditVPNConnection
} from '../services/api';

const NetworkSuiteView = ({ globalTarget = '192.168.1.10', onScanCompleted }) => {
  const [selectedToolId, setSelectedToolId] = useState('net-02');
  const [targetInput, setTargetInput] = useState(globalTarget);
  const [secondaryParam, setSecondaryParam] = useState('100');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState('ALL');
  const [loading, setLoading] = useState(false);
  const [validationError, setValidationError] = useState('');
  const [toolResult, setToolResult] = useState(null);
  const [logs, setLogs] = useState([]);

  const tools = [
    { id: 'net-01', name: '1. Packet Sniffer', category: 'Traffic & Telemetry', icon: Radio, desc: 'Capture and parse network packet headers.', status: 'SIMULATION_FALLBACK', origin: 'Demonstration Stream (Npcap required)' },
    { id: 'net-02', name: '2. Port Scanner', category: 'Perimeter Probing', icon: Server, desc: 'Multi-threaded TCP banner grabber & port enumeration.', status: 'OPERATIONAL', origin: 'Live TCP Socket' },
    { id: 'net-03', name: '3. Network IDS', category: 'Threat Detection', icon: ShieldAlert, desc: 'Real-time packet signature alert engine.', status: 'OPERATIONAL', origin: 'Rule Engine' },
    { id: 'net-04', name: '4. ARP Spoof Detector', category: 'Threat Detection', icon: AlertOctagon, desc: 'Monitor ARP cache & MAC address spoofing.', status: 'OPERATIONAL', origin: 'Windows Kernel ARP' },
    { id: 'net-05', name: '5. DNS Query Analyzer', category: 'Reconnaissance', icon: Search, desc: 'Dissect DNS records & detect high-entropy domains.', status: 'OPERATIONAL', origin: 'Live DNS Query' },
    { id: 'net-06', name: '6. Ping Sweep Tool', category: 'Perimeter Probing', icon: Zap, desc: 'Subnet host discovery probe for live nodes.', status: 'OPERATIONAL', origin: 'Windows ICMP Echo' },
    { id: 'net-07', name: '7. MAC Vendor Lookup', category: 'Reconnaissance', icon: Cpu, desc: 'Resolve device OUI hardware manufacturer details.', status: 'OPERATIONAL', origin: 'IEEE OUI Registry' },
    { id: 'net-08', name: '8. Bandwidth Monitor', category: 'Traffic & Telemetry', icon: Activity, desc: 'Interface throughput & system I/O tracking.', status: 'OPERATIONAL', origin: 'Live psutil Telemetry' },
    { id: 'net-09', name: '9. Geolocation IP Tracker', category: 'Reconnaissance', icon: MapPin, desc: 'Map IP addresses to geographical coordinates and ASN.', status: 'OPERATIONAL', origin: 'Live IP-API' },
    { id: 'net-10', name: '10. DDoS Attack Simulator', category: 'Threat Detection', icon: Zap, desc: 'Volumetric rate-limiting test harness model.', status: 'OPERATIONAL', origin: 'Simulation Model' },
    { id: 'net-11', name: '11. WiFi Network Analyzer', category: 'Reconnaissance', icon: Wifi, desc: 'Wireless AP signal strength and encryption audit.', status: 'OPERATIONAL', origin: 'Windows netsh wlan' },
    { id: 'net-12', name: '12. TCP/IP Protocol Analyzer', category: 'Traffic & Telemetry', icon: Network, desc: 'TCP 3-way handshake & flag header visualizer.', status: 'OPERATIONAL', origin: 'RFC 793 Protocol Engine' },
    { id: 'net-13', name: '13. Network Topology Mapper', category: 'Reconnaissance', icon: Network, desc: 'Auto-discover interconnect segment node maps.', status: 'OPERATIONAL', origin: 'Windows Route & ARP Map' },
    { id: 'net-14', name: '14. Packet Loss Analyzer', category: 'Perimeter Probing', icon: Activity, desc: 'TCP round-trip latency, jitter, and loss diagnostic.', status: 'OPERATIONAL', origin: 'Windows ICMP Round-Trip' },
    { id: 'net-15', name: '15. VPN Connection Monitor', category: 'Reconnaissance', icon: Lock, desc: 'Audit gateway integrity and virtual adapter status.', status: 'OPERATIONAL', origin: 'Live Routing & Interface Audit' },
  ];

  const categories = ['ALL', 'Perimeter Probing', 'Traffic & Telemetry', 'Threat Detection', 'Reconnaissance'];

  const filteredTools = tools.filter(t => {
    const matchesCat = selectedCategory === 'ALL' || t.category === selectedCategory;
    const matchesSearch = !searchQuery || t.name.toLowerCase().includes(searchQuery.toLowerCase()) || t.desc.toLowerCase().includes(searchQuery.toLowerCase());
    return matchesCat && matchesSearch;
  });

  const activeToolObj = tools.find(t => t.id === selectedToolId) || tools[0];

  const handleRunTool = async () => {
    if (loading) return;

    const noTargetRequired = ['net-01', 'net-03', 'net-04', 'net-08', 'net-11', 'net-13'].includes(selectedToolId);
    if (!noTargetRequired && (!targetInput || !targetInput.trim())) {
      setValidationError('Target IP or subnet parameter is required for this module.');
      return;
    }
    setValidationError('');
    setLoading(true);
    setToolResult(null);

    const target = targetInput.trim() || '127.0.0.1';
    addLog(`[EXEC] Triggering ${activeToolObj.name} on target: ${target}`);

    try {
      let res;
      switch (selectedToolId) {
        case 'net-01': res = await fetchPacketSniffer(15); break;
        case 'net-02': res = await runPortScan(target, 1, parseInt(secondaryParam) || 100); break;
        case 'net-03': res = await fetchIDSAlerts(); break;
        case 'net-04': res = await fetchARPDetection(); break;
        case 'net-05': res = await runDNSAnalysis(target); break;
        case 'net-06': res = await runPingSweep(target); break;
        case 'net-07': res = await lookupMACVendor(target); break;
        case 'net-08': res = await fetchBandwidthStats(); break;
        case 'net-09': res = await fetchIPGeolocation(target); break;
        case 'net-10': res = await runDDoSStream(target, parseInt(secondaryParam) || 5000); break;
        case 'net-11': res = await fetchWiFiAnalyzer(); break;
        case 'net-12': res = await runTCPProtocolAnalysis(target); break;
        case 'net-13': res = await fetchTopologyMap(); break;
        case 'net-14': res = await runPacketLossAnalysis(target); break;
        case 'net-15': res = await auditVPNConnection(target); break;
        default: break;
      }

      if (res && res.data) {
        setToolResult(res.data);
        addLog(`[SUCCESS] ${res.data.tool_name} completed with severity: ${res.data.severity}`);
        if (onScanCompleted) onScanCompleted(res.data);
      }
    } catch (err) {
      addLog(`[ERROR] Execution failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  const addLog = (msg) => {
    setLogs(prev => [...prev, `[${new Date().toLocaleTimeString()}] ${msg}`]);
  };

  return (
    <div className="p-6 space-y-6 font-sans">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#1c273c] pb-4">
        <div>
          <div className="flex items-center space-x-2 text-cyan-400 font-mono text-xs font-semibold mb-1">
            <Radio className="w-4 h-4 text-cyan-400" />
            <span>LAYER 3 & 4 SECURITY OPERATIONS</span>
          </div>
          <h2 className="text-2xl font-bold font-mono text-slate-100 tracking-tight">
            Network Defense Suite
          </h2>
          <p className="text-slate-400 text-xs sm:text-sm mt-1">
            15 specialized modules for port scanning, traffic analysis, intrusion detection, and topology mapping.
          </p>
        </div>

        <span className="px-3 py-1 bg-slate-900 border border-slate-800 text-xs font-mono text-slate-300 rounded-lg self-start sm:self-auto">
          15 Modules Integrated
        </span>
      </div>

      {/* Main Grid: Module Selector (Left 1 Col) + Execution Console (Right 2 Cols) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Module Catalog */}
        <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-4 space-y-3 flex flex-col h-[750px]">
          {/* Search & Category Filter */}
          <div className="space-y-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search modules..."
                className="w-full bg-[#080d18] border border-[#22334f] rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 font-mono focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap gap-1">
              {categories.map((cat) => (
                <button
                  key={cat}
                  onClick={() => setSelectedCategory(cat)}
                  className={`px-2 py-0.5 rounded text-[10px] font-mono transition ${
                    selectedCategory === cat
                      ? 'bg-cyan-950/70 text-cyan-300 border border-cyan-800'
                      : 'bg-[#080d18] text-slate-400 hover:text-slate-200 border border-[#1c273c]'
                  }`}
                >
                  {cat}
                </button>
              ))}
            </div>
          </div>

          {/* Module List */}
          <div className="flex-1 overflow-y-auto space-y-1.5 pr-1">
            {filteredTools.map((t) => {
              const Icon = t.icon;
              const isSelected = selectedToolId === t.id;
              return (
                <button
                  key={t.id}
                  onClick={() => {
                    setSelectedToolId(t.id);
                    setToolResult(null);
                  }}
                  className={`w-full text-left p-2.5 rounded-xl border transition ${
                    isSelected
                      ? 'bg-[#131f37] border-cyan-500/50 shadow-sm'
                      : 'bg-[#080d18] border-[#1c273c] hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2 min-w-0">
                      <Icon className={`w-3.5 h-3.5 flex-shrink-0 ${isSelected ? 'text-cyan-400' : 'text-slate-500'}`} />
                      <span className="font-mono text-xs font-semibold text-slate-200 truncate">
                        {t.name}
                      </span>
                    </div>
                    <span className={`text-[9px] font-mono px-1.5 py-0.2 rounded border ${
                      t.status === 'OPERATIONAL'
                        ? 'bg-emerald-950/60 border-emerald-800 text-emerald-400'
                        : 'bg-amber-950/60 border-amber-800 text-amber-400'
                    }`}>
                      {t.status === 'OPERATIONAL' ? 'READY' : 'SIM'}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 mt-1 line-clamp-1">
                    {t.desc}
                  </p>
                </button>
              );
            })}
          </div>
        </div>

        {/* Right 2 Columns: Execution Console & Results Inspector */}
        <div className="lg:col-span-2 space-y-5">
          {/* Active Module Execution Card */}
          <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-[#1c273c] pb-3 gap-2">
              <div>
                <span className="text-[10px] font-mono text-cyan-400 uppercase font-bold">
                  {activeToolObj.category}
                </span>
                <h3 className="text-lg font-bold font-mono text-slate-100 mt-0.5">
                  {activeToolObj.name}
                </h3>
              </div>
              <div className="flex items-center space-x-2 text-[10px] font-mono text-slate-400">
                <span>Driver:</span>
                <span className="px-2 py-0.5 bg-[#080d18] border border-slate-800 text-slate-300 rounded">
                  {activeToolObj.origin}
                </span>
              </div>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed font-mono">
              {activeToolObj.desc}
            </p>

            {/* Parameter Inputs */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="sm:col-span-2 space-y-1">
                <label className="text-[11px] font-mono text-slate-400">
                  Target Scope (IP / Subnet / Domain):
                </label>
                <input
                  type="text"
                  value={targetInput}
                  onChange={(e) => setTargetInput(e.target.value)}
                  placeholder="e.g. 192.168.1.10 or 127.0.0.1"
                  className="w-full bg-[#080d18] border border-[#22334f] focus:border-cyan-500 rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none"
                />
              </div>

              {['net-02', 'net-10'].includes(selectedToolId) && (
                <div className="space-y-1">
                  <label className="text-[11px] font-mono text-slate-400">
                    {selectedToolId === 'net-02' ? 'End Port (1-1024):' : 'PPS Rate (100-10000):'}
                  </label>
                  <input
                    type="number"
                    value={secondaryParam}
                    onChange={(e) => setSecondaryParam(e.target.value)}
                    className="w-full bg-[#080d18] border border-[#22334f] focus:border-cyan-500 rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none"
                  />
                </div>
              )}
            </div>

            {validationError && (
              <p className="text-xs font-mono text-red-400 flex items-center space-x-1">
                <AlertTriangle className="w-3.5 h-3.5 inline mr-1" />
                <span>{validationError}</span>
              </p>
            )}

            <div className="flex justify-end pt-1">
              <button
                onClick={handleRunTool}
                disabled={loading}
                className="px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-slate-950 font-mono font-bold text-xs rounded-xl flex items-center space-x-2 transition shadow-sm"
              >
                <Play className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
                <span>{loading ? 'EXECUTING MODULE...' : 'RUN MODULE SCAN'}</span>
              </button>
            </div>
          </div>

          {/* Result Inspector Panel */}
          {toolResult ? (
            <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-5 space-y-4">
              <div className="flex items-center justify-between border-b border-[#1c273c] pb-3">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge level={toolResult.severity} />
                  {toolResult.data_source && (
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono border font-semibold ${
                      toolResult.data_source === 'LIVE' ? 'bg-emerald-950/60 border-emerald-800 text-emerald-400' :
                      toolResult.data_source === 'OS_TELEMETRY' ? 'bg-cyan-950/60 border-cyan-800 text-cyan-400' :
                      toolResult.data_source === 'STATIC_ANALYSIS' ? 'bg-blue-950/60 border-blue-800 text-blue-400' :
                      toolResult.data_source === 'UNAVAILABLE' ? 'bg-red-950/60 border-red-800 text-red-400' :
                      'bg-amber-950/60 border-amber-800 text-amber-400'
                    }`}>
                      {toolResult.data_source}
                    </span>
                  )}
                  {toolResult.confidence && (
                    <span className="px-1.5 py-0.5 rounded text-[10px] font-mono border border-slate-700 bg-slate-800/80 text-slate-300">
                      {toolResult.confidence} CONFIDENCE
                    </span>
                  )}
                  <span className="font-mono text-sm font-bold text-slate-200">
                    {toolResult.tool_name} Result
                  </span>
                </div>
                <span className="text-[11px] font-mono text-slate-400">{toolResult.timestamp}</span>
              </div>

              <div className="p-3 bg-[#080d18] border border-[#1c273c] rounded-xl text-xs font-mono text-slate-200 leading-relaxed">
                <strong className="text-cyan-400">Summary:</strong> {toolResult.summary}
              </div>

              {/* Technical Details JSON */}
              <div>
                <span className="text-[11px] font-mono text-slate-400 uppercase font-semibold block mb-1">
                  Module Technical Telemetry:
                </span>
                <pre className="p-3 bg-[#050811] border border-[#1c273c] rounded-xl text-slate-300 font-mono text-xs overflow-x-auto max-h-60 whitespace-pre-wrap">
                  {JSON.stringify(toolResult.details, null, 2)}
                </pre>
              </div>

              {toolResult.recommendations?.length > 0 && (
                <div>
                  <span className="text-[11px] font-mono text-emerald-400 uppercase font-semibold block mb-1">
                    Remediation Guideline:
                  </span>
                  <div className="p-2.5 bg-emerald-950/20 border border-emerald-900/40 rounded-xl text-emerald-300 font-mono text-xs">
                    {toolResult.recommendations[0]}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-10 text-center text-slate-500 font-mono text-xs italic">
              Module execution output will appear here after triggering the tool scan.
            </div>
          )}

          {/* Terminal Logs */}
          <TerminalConsole logs={logs} title={`${activeToolObj.name} Execution Log`} />
        </div>
      </div>
    </div>
  );
};

export default NetworkSuiteView;
