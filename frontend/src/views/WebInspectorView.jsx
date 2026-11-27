import React, { useState } from 'react';
import {
  Globe, Code, ShieldCheck, Lock, FileCode, Search,
  Server, Key, AlertTriangle, Play, Layers, CheckCircle
} from 'lucide-react';
import SeverityBadge from '../components/SeverityBadge';
import TerminalConsole from '../components/TerminalConsole';
import {
  runSQLiScanner, runXSSDetector, runCSRFValidator, analyzeSSL,
  checkSecurityHeaders, runEthicalScraper, testAPIRateLimit, runOWASPScanner,
  analyzeCookies, validateFileUpload, testBrokenAuth, detectDeserialization,
  runXXEScanner, detectOpenRedirect, enumerateSubdomains
} from '../services/api';

const WebInspectorView = ({ globalTarget = 'https://example.com', onScanCompleted }) => {
  const [selectedToolId, setSelectedToolId] = useState('web-20');
  const [targetUrl, setTargetUrl] = useState(globalTarget.startsWith('http') ? globalTarget : `https://${globalTarget}`);
  const [textInputPayload, setTextInputPayload] = useState("admin' OR '1'='1");
  const [fileExtensionInput, setFileExtensionInput] = useState("payload.pdf.exe");
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState('ALL');
  const [loading, setLoading] = useState(false);
  const [validationError, setValidationError] = useState('');
  const [toolResult, setToolResult] = useState(null);
  const [logs, setLogs] = useState([]);

  const tools = [
    { id: 'web-16', name: '16. SQL Injection Scanner', category: 'Injection & Payloads', icon: Code, desc: 'Detect boolean, error, and union SQLi patterns.', status: 'OPERATIONAL' },
    { id: 'web-17', name: '17. XSS Detector', category: 'Injection & Payloads', icon: FileCode, desc: 'Identify reflected & stored XSS script tags.', status: 'OPERATIONAL' },
    { id: 'web-18', name: '18. CSRF Token Validator', category: 'Injection & Payloads', icon: ShieldCheck, desc: 'Audit HTML forms for missing anti-forgery tokens.', status: 'OPERATIONAL' },
    { id: 'web-19', name: '19. SSL/TLS Cert Analyzer', category: 'Transport & Crypto', icon: Lock, desc: 'Audit SSL validity, expiration, issuer & cipher strength.', status: 'OPERATIONAL' },
    { id: 'web-20', name: '20. Security Headers Checker', category: 'Transport & Crypto', icon: Globe, desc: 'Verify HSTS, CSP, X-Frame-Options, and Referrer policy.', status: 'OPERATIONAL' },
    { id: 'web-21', name: '21. Ethical Web Scraper', category: 'Perimeter & API', icon: Search, desc: 'Audit robots.txt compliance and metadata extraction.', status: 'OPERATIONAL' },
    { id: 'web-22', name: '22. API Rate Limit Tester', category: 'Perimeter & API', icon: Server, desc: 'Burst request throttling & HTTP 429 response verification.', status: 'OPERATIONAL' },
    { id: 'web-23', name: '23. OWASP Top 10 Scanner', category: 'Posture & Policy', icon: Layers, desc: 'Composite evaluation across OWASP 2021 vulnerability categories.', status: 'OPERATIONAL' },
    { id: 'web-24', name: '24. Cookie Security Analyzer', category: 'Transport & Crypto', icon: Key, desc: 'Inspect HttpOnly, Secure, and SameSite session cookie flags.', status: 'OPERATIONAL' },
    { id: 'web-25', name: '25. File Upload Validator', category: 'Posture & Policy', icon: FileCode, desc: 'Test double extension, MIME type, and executable bypasses.', status: 'OPERATIONAL' },
    { id: 'web-26', name: '26. Broken Auth Tester', category: 'Posture & Policy', icon: Key, desc: 'Session token entropy and password baseline evaluation.', status: 'OPERATIONAL' },
    { id: 'web-27', name: '27. Deserialization Detector', category: 'Injection & Payloads', icon: AlertTriangle, desc: 'Identify unsafe serialized object magic byte headers.', status: 'OPERATIONAL' },
    { id: 'web-28', name: '28. XXE Scanner', category: 'Injection & Payloads', icon: Code, desc: 'Detect XML External Entity DTD vulnerability constructs.', status: 'OPERATIONAL' },
    { id: 'web-29', name: '29. Open Redirect Detector', category: 'Posture & Policy', icon: Globe, desc: 'Detect unvalidated redirect parameters in URLs.', status: 'OPERATIONAL' },
    { id: 'web-30', name: '30. Subdomain Enumerator', category: 'Perimeter & API', icon: Search, desc: 'Discover active subdomains via live DNS queries.', status: 'OPERATIONAL' },
  ];

  const categories = ['ALL', 'Injection & Payloads', 'Transport & Crypto', 'Perimeter & API', 'Posture & Policy'];

  const filteredTools = tools.filter(t => {
    const matchesCat = selectedCategory === 'ALL' || t.category === selectedCategory;
    const matchesSearch = !searchQuery || t.name.toLowerCase().includes(searchQuery.toLowerCase()) || t.desc.toLowerCase().includes(searchQuery.toLowerCase());
    return matchesCat && matchesSearch;
  });

  const activeToolObj = tools.find(t => t.id === selectedToolId) || tools[0];

  const handleRunTool = async () => {
    if (loading) return;

    const isUrlBased = ['web-19', 'web-20', 'web-21', 'web-22', 'web-23', 'web-24', 'web-29', 'web-30'].includes(selectedToolId);
    if (isUrlBased && (!targetUrl || !targetUrl.trim())) {
      setValidationError('Target URL is required for this module.');
      return;
    }
    const isPayloadBased = ['web-16', 'web-17', 'web-26', 'web-27', 'web-28'].includes(selectedToolId);
    if (isPayloadBased && (!textInputPayload || !textInputPayload.trim())) {
      setValidationError('Audit payload or test input string is required.');
      return;
    }

    setValidationError('');
    setLoading(true);
    setToolResult(null);

    const url = targetUrl.trim() || 'https://example.com';
    addLog(`[EXEC] Running ${activeToolObj.name} inspection...`);

    try {
      let res;
      switch (selectedToolId) {
        case 'web-16': res = await runSQLiScanner(textInputPayload); break;
        case 'web-17': res = await runXSSDetector(textInputPayload); break;
        case 'web-18': res = await runCSRFValidator("<form action='/login'><input type='text' name='user'/></form>"); break;
        case 'web-19': res = await analyzeSSL(url); break;
        case 'web-20': res = await checkSecurityHeaders(url); break;
        case 'web-21': res = await runEthicalScraper(url); break;
        case 'web-22': res = await testAPIRateLimit(url); break;
        case 'web-23': res = await runOWASPScanner(url); break;
        case 'web-24': res = await analyzeCookies(url); break;
        case 'web-25': res = await validateFileUpload(fileExtensionInput, 'application/x-msdownload'); break;
        case 'web-26': res = await testBrokenAuth({ password: textInputPayload, session_token: "xyz123" }); break;
        case 'web-27': res = await detectDeserialization(textInputPayload); break;
        case 'web-28': res = await runXXEScanner(textInputPayload); break;
        case 'web-29': res = await detectOpenRedirect(url); break;
        case 'web-30': res = await enumerateSubdomains(url); break;
        default: break;
      }

      if (res && res.data) {
        setToolResult(res.data);
        addLog(`[SUCCESS] Web Inspection completed. Severity: ${res.data.severity}`);
        if (onScanCompleted) onScanCompleted(res.data);
      }
    } catch (err) {
      addLog(`[ERROR] Inspection failed: ${err.message}`);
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
            <Globe className="w-4 h-4 text-cyan-400" />
            <span>APPLICATION LAYER SECURITY OPERATIONS</span>
          </div>
          <h2 className="text-2xl font-bold font-mono text-slate-100 tracking-tight">
            Web Security Inspector
          </h2>
          <p className="text-slate-400 text-xs sm:text-sm mt-1">
            15 modules for web vulnerability scanning, header audits, SSL analysis, and OWASP evaluation.
          </p>
        </div>

        <span className="px-3 py-1 bg-slate-900 border border-slate-800 text-xs font-mono text-slate-300 rounded-lg self-start sm:self-auto">
          15 Modules Integrated
        </span>
      </div>

      {/* Grid: Left Module Selector (1 Col) + Right Execution Console (2 Cols) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Module Selector */}
        <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-4 space-y-3 flex flex-col h-[750px]">
          {/* Search & Categories */}
          <div className="space-y-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search web modules..."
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
                    <span className="text-[9px] font-mono px-1.5 py-0.2 rounded border bg-emerald-950/60 border-emerald-800 text-emerald-400">
                      READY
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

        {/* Execution & Output Console */}
        <div className="lg:col-span-2 space-y-5">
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
              <span className="px-2 py-0.5 bg-emerald-950/60 border border-emerald-800 text-emerald-400 text-[10px] font-mono rounded">
                SAFE INSPECTION DRIVER
              </span>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed font-mono">
              {activeToolObj.desc}
            </p>

            {/* Inputs based on tool requirements */}
            {['web-19', 'web-20', 'web-21', 'web-22', 'web-23', 'web-24', 'web-29', 'web-30'].includes(selectedToolId) ? (
              <div className="space-y-1">
                <label className="text-[11px] font-mono text-slate-400">
                  Target Web URL / Domain:
                </label>
                <input
                  type="text"
                  value={targetUrl}
                  onChange={(e) => setTargetUrl(e.target.value)}
                  placeholder="https://example.com"
                  className="w-full bg-[#080d18] border border-[#22334f] focus:border-cyan-500 rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none"
                />
              </div>
            ) : selectedToolId === 'web-25' ? (
              <div className="space-y-1">
                <label className="text-[11px] font-mono text-slate-400">
                  Test Filename Upload Specimen:
                </label>
                <input
                  type="text"
                  value={fileExtensionInput}
                  onChange={(e) => setFileExtensionInput(e.target.value)}
                  placeholder="document.pdf.exe"
                  className="w-full bg-[#080d18] border border-[#22334f] focus:border-cyan-500 rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none"
                />
              </div>
            ) : (
              <div className="space-y-1">
                <label className="text-[11px] font-mono text-slate-400">
                  Audit Test Payload:
                </label>
                <input
                  type="text"
                  value={textInputPayload}
                  onChange={(e) => setTextInputPayload(e.target.value)}
                  placeholder="Payload to audit..."
                  className="w-full bg-[#080d18] border border-[#22334f] focus:border-cyan-500 rounded-lg px-3 py-2 text-xs text-slate-200 font-mono focus:outline-none"
                />
              </div>
            )}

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
                <span>{loading ? 'RUNNING INSPECTOR...' : 'RUN WEB INSPECTION'}</span>
              </button>
            </div>
          </div>

          {/* Results Inspector */}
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
                <strong className="text-cyan-400">Verdict Summary:</strong> {toolResult.summary}
              </div>

              {/* Technical Details */}
              <div>
                <span className="text-[11px] font-mono text-slate-400 uppercase font-semibold block mb-1">
                  Inspection Technical Telemetry:
                </span>
                <pre className="p-3 bg-[#050811] border border-[#1c273c] rounded-xl text-slate-300 font-mono text-xs overflow-x-auto max-h-60 whitespace-pre-wrap">
                  {JSON.stringify(toolResult.details, null, 2)}
                </pre>
              </div>

              {toolResult.recommendations?.length > 0 && (
                <div>
                  <span className="text-[11px] font-mono text-emerald-400 uppercase font-semibold block mb-1">
                    Recommended Remediation:
                  </span>
                  <div className="p-2.5 bg-emerald-950/20 border border-emerald-900/40 rounded-xl text-emerald-300 font-mono text-xs">
                    {toolResult.recommendations[0]}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="bg-[#0e1626] border border-[#1c273c] rounded-2xl p-10 text-center text-slate-500 font-mono text-xs italic">
              Web inspection output will appear here after triggering the module.
            </div>
          )}

          {/* Terminal Console */}
          <TerminalConsole logs={logs} title={`${activeToolObj.name} Log`} />
        </div>
      </div>
    </div>
  );
};

export default WebInspectorView;
