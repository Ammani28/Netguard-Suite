import React, { useState, useEffect, useCallback, useRef } from 'react';
import Sidebar from './components/Sidebar';
import Header from './components/Header';
import AlertsModal from './components/AlertsModal';
import DashboardOverview from './views/DashboardOverview';
import NetworkSuiteView from './views/NetworkSuiteView';
import WebInspectorView from './views/WebInspectorView';
import ReportView from './views/ReportView';
import FindingsView from './views/FindingsView';
import ScanHistoryView from './views/ScanHistoryView';
import SettingsView from './views/SettingsView';
import {
  runFastAudit, fetchSystemStatus, fetchSystemModules,
  validateTarget, addAuthorizedScope, fetchExecutiveSummary,
  fetchAuditHistory
} from './services/api';

function App() {
  const [activeTab, setActiveTab] = useState('overview');
  const [globalTarget, setGlobalTarget] = useState('192.168.1.10');
  const [targetAuthStatus, setTargetAuthStatus] = useState({
    is_valid_format: true,
    is_authorized: true,
    scope_type: 'RFC1918_Private',
    authorization_reason: 'Default local private network scope'
  });
  const [telemetryLogs, setTelemetryLogs] = useState([]);
  const [throughputHistory, setThroughputHistory] = useState([
    { time: '00:00:00', mbps: 0.1 }
  ]);
  const [isWsConnected, setIsWsConnected] = useState(false);
  const [isAuditRunning, setIsAuditRunning] = useState(false);
  const [isAlertsModalOpen, setIsAlertsModalOpen] = useState(false);

  // Platform Diagnostics & Module Readiness
  const [systemStatus, setSystemStatus] = useState(null);
  const [modulesOperationalCount, setModulesOperationalCount] = useState(29);
  const [totalModulesCount, setTotalModulesCount] = useState(30);
  const [latestAudit, setLatestAudit] = useState(null);
  const [historyCount, setHistoryCount] = useState(1);

  // Centralized Scans & Posture State
  const [scansHistory, setScansHistory] = useState([]);
  const [systemRiskScore, setSystemRiskScore] = useState(100.0);
  const [activeAlertsCount, setActiveAlertsCount] = useState(0);
  const [activeAlertsList, setActiveAlertsList] = useState([]);
  const [systemPosture, setSystemPosture] = useState('SECURE');

  // Separated Port vs TLS states
  const [portAuditStats, setPortAuditStats] = useState({ open: 0, closed: 0, filtered: 0, unknown: 0 });
  const [tlsAuditStats, setTlsAuditStats] = useState({ tlsDetected: 0, tlsNotDetected: 0, certInvalid: 0, notAssessed: 0 });

  const wsRef = useRef(null);
  const reconnectTimeoutRef = useRef(null);

  const addTelemetryLog = useCallback((msg) => {
    setTelemetryLogs((prev) => [...prev.slice(-60), `[${new Date().toLocaleTimeString()}] ${msg}`]);
  }, []);

  // WebSocket Live Telemetry Listener with Reconnection
  const connectWebSocket = useCallback(() => {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.host;
    const wsUrl = `${protocol}//${host}/ws/telemetry`;

    try {
      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        setIsWsConnected(true);
        addTelemetryLog("[WS_CONNECT] Telemetry stream socket connected.");
      };

      ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          const timeLabel = (data.timestamp || new Date().toISOString()).slice(11, 19);

          addTelemetryLog(
            `[TELEMETRY] ${data.proto} ${data.src} -> ${data.dst} (${data.bytes} B) | Measured Rate: ${data.bandwidth_mbps} Mbps`
          );

          setThroughputHistory((prev) => [
            ...prev.slice(-14),
            { time: timeLabel, mbps: data.bandwidth_mbps }
          ]);
        } catch (e) {
          addTelemetryLog(event.data);
        }
      };

      ws.onclose = () => {
        setIsWsConnected(false);
        addTelemetryLog("[WS_DISCONNECT] Telemetry feed disconnected. Retrying in 4s...");
        reconnectTimeoutRef.current = setTimeout(connectWebSocket, 4000);
      };

      ws.onerror = () => {
        setIsWsConnected(false);
      };
    } catch (e) {
      console.warn("WebSocket initialization bypassed:", e);
    }
  }, [addTelemetryLog]);

  useEffect(() => {
    connectWebSocket();
    return () => {
      if (wsRef.current) wsRef.current.close();
      if (reconnectTimeoutRef.current) clearTimeout(reconnectTimeoutRef.current);
    };
  }, [connectWebSocket]);

  // Initial Platform Diagnostic Load
  useEffect(() => {
    const loadInitialData = async () => {
      try {
        const [statRes, modRes, sumRes, histRes] = await Promise.all([
          fetchSystemStatus(),
          fetchSystemModules(),
          fetchExecutiveSummary(),
          fetchAuditHistory()
        ]);

        if (statRes?.data) {
          setSystemStatus(statRes.data);
          if (statRes.data.total_modules) setTotalModulesCount(statRes.data.total_modules);
          if (statRes.data.modules_operational) setModulesOperationalCount(statRes.data.modules_operational);
        }
        if (modRes?.data) {
          setTotalModulesCount(modRes.data.length);
          setModulesOperationalCount(
            modRes.data.filter((m) => m.operational_status === 'OPERATIONAL').length
          );
        }
        if (sumRes?.data) {
          setLatestAudit(sumRes.data);
          if (Array.isArray(sumRes.data.scan_results) && sumRes.data.scan_results.length > 0) {
            setScansHistory(sumRes.data.scan_results);
          }
        }
        if (histRes?.data) {
          setHistoryCount(histRes.data.length);
        }
      } catch (err) {
        console.warn("Initial diagnostic fetch warning:", err.message);
      }
    };

    loadInitialData();
  }, []);

  // Target Validation & Authorization Debounced Check
  useEffect(() => {
    const timer = setTimeout(async () => {
      if (!globalTarget || !globalTarget.trim()) return;
      try {
        const res = await validateTarget(globalTarget.trim());
        if (res?.data) {
          setTargetAuthStatus(res.data);
        }
      } catch (err) {
        setTargetAuthStatus({
          is_valid_format: true,
          is_authorized: false,
          scope_type: 'Unknown',
          authorization_reason: 'Backend validation offline'
        });
      }
    }, 400);

    return () => clearTimeout(timer);
  }, [globalTarget]);

  // Handle Authorize Target Scope from Header
  const handleAuthorizeTargetScope = async () => {
    if (!globalTarget) return;
    try {
      const res = await addAuthorizedScope(globalTarget.trim(), "User Authorized Scope");
      if (res?.data?.success) {
        addTelemetryLog(`[SCOPE_AUTHORIZED] Added target scope '${globalTarget.trim()}' to authorized SOC registry.`);
        // Re-validate
        const valRes = await validateTarget(globalTarget.trim());
        if (valRes?.data) setTargetAuthStatus(valRes.data);
      }
    } catch (err) {
      console.error("Authorize scope failed:", err);
    }
  };

  // Recalculate global metrics & audit distributions whenever scansHistory updates
  useEffect(() => {
    let criticals = 0;
    let highs = 0;
    let mediums = 0;
    let lows = 0;
    let openCount = 0;
    let closedCount = 0;
    let filteredCount = 0;
    let unknownCount = 0;
    let tlsDet = 0;
    let tlsNotDet = 0;
    let certFail = 0;
    let notAssessed = 0;

    const filteredAlerts = [];

    scansHistory.forEach((scan) => {
      if (!scan) return;
      const sev = (scan.severity || '').toLowerCase();
      if (sev === 'critical') {
        criticals++;
        filteredAlerts.push(scan);
      } else if (sev === 'high') {
        highs++;
        filteredAlerts.push(scan);
      } else if (sev === 'medium') {
        mediums++;
      } else if (sev === 'low') {
        lows++;
      }

      // Check for port scan results specifically
      if (scan.tool_id === 'net-02' && scan.details) {
        openCount = scan.details.open_count || 0;
        const total = scan.details.total_scanned || 100;
        closedCount = Math.max(0, total - openCount);
      }

      // Check for SSL / TLS results specifically
      if (scan.tool_id === 'web-19' && scan.details) {
        if (scan.details.valid === true) tlsDet++;
        else if (scan.details.valid === false) certFail++;
        else tlsNotDet++;
      }
    });

    const totalActiveAlerts = criticals + highs;
    setActiveAlertsCount(totalActiveAlerts);
    setActiveAlertsList(filteredAlerts);

    // Documented Weighted Risk Penalty Calculation: Base = 100
    // Critical = -25, High = -15, Medium = -5, Low = -1
    const penalty = (criticals * 25) + (highs * 15) + (mediums * 5) + (lows * 1);
    const calculatedScore = Math.max(0.0, Math.min(100.0, Math.round((100.0 - penalty) * 10) / 10));
    setSystemRiskScore(calculatedScore);

    // Dynamic Posture State
    if (criticals > 0 || calculatedScore < 60) {
      setSystemPosture('CRITICAL');
    } else if (totalActiveAlerts > 0 || calculatedScore < 85) {
      setSystemPosture('WARNING');
    } else {
      setSystemPosture('SECURE');
    }

    // Accurate Port and TLS Stats
    setPortAuditStats({
      open: openCount,
      closed: closedCount,
      filtered: filteredCount,
      unknown: scansHistory.some(s => s.tool_id === 'net-02') ? 0 : 100
    });

    setTlsAuditStats({
      tlsDetected: tlsDet,
      tlsNotDetected: tlsNotDet,
      certInvalid: certFail,
      notAssessed: scansHistory.some(s => s.tool_id === 'web-19') ? 0 : 1
    });
  }, [scansHistory]);

  // Handle individual module scan completion
  const handleScanCompleted = useCallback((newScan) => {
    if (!newScan) return;

    setScansHistory((prev) => {
      const existingIdx = prev.findIndex(
        (item) => item.tool_id === newScan.tool_id && item.target === newScan.target
      );
      if (existingIdx !== -1) {
        const updated = [...prev];
        updated[existingIdx] = newScan;
        return updated;
      }
      return [newScan, ...prev];
    });

    addTelemetryLog(`[MODULE_COMPLETED] ${newScan.tool_name} finished [Severity: ${newScan.severity}]`);
  }, [addTelemetryLog]);

  // Run Security Audit Flow
  const handleRunSecurityAudit = async () => {
    const target = globalTarget || '127.0.0.1';
    setIsAuditRunning(true);
    addTelemetryLog(`[AUDIT_INIT] Initiating multi-module security audit against authorized target: ${target}`);

    try {
      const res = await runFastAudit(target);
      if (res && res.data) {
        const report = res.data;
        setLatestAudit(report);

        if (Array.isArray(report.scan_results)) {
          setScansHistory((prev) => {
            let merged = [...prev];
            report.scan_results.forEach((scan) => {
              const idx = merged.findIndex(
                (item) => item.tool_id === scan.tool_id && item.target === scan.target
              );
              if (idx !== -1) {
                merged[idx] = scan;
              } else {
                merged.unshift(scan);
              }
            });
            return merged;
          });
        }

        addTelemetryLog(`[AUDIT_COMPLETE] Session ${report.audit_id} finished in ${report.estimated_time_seconds}s. Risk Index: ${report.risk_score}/100`);
      }
    } catch (err) {
      addTelemetryLog(`[AUDIT_FAILED] Audit execution error: ${err.message}`);
    } finally {
      setIsAuditRunning(false);
    }
  };

  return (
    <div className="flex min-h-screen bg-[#090d16] text-slate-100 font-sans antialiased">
      {/* Refined SOC Navigation Sidebar */}
      <Sidebar
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        systemPosture={systemPosture}
        systemRiskScore={systemRiskScore}
        activeAlertsCount={activeAlertsCount}
        totalFindingsCount={scansHistory.length}
        historyCount={historyCount}
      />

      {/* Main Workspace Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <Header
          activeTab={activeTab}
          globalTarget={globalTarget}
          setGlobalTarget={setGlobalTarget}
          targetAuthStatus={targetAuthStatus}
          onQuickScan={handleRunSecurityAudit}
          activeAlerts={activeAlertsCount}
          isWsConnected={isWsConnected}
          isAuditRunning={isAuditRunning}
          estimatedTimeSeconds={1.5}
          onOpenAlertsModal={() => setActiveTab('findings')}
          onAuthorizeTargetScope={handleAuthorizeTargetScope}
        />

        <main className="flex-1 overflow-y-auto">
          {activeTab === 'overview' && (
            <DashboardOverview
              telemetryLogs={telemetryLogs}
              scansHistory={scansHistory}
              systemRiskScore={systemRiskScore}
              activeAlertsCount={activeAlertsCount}
              systemPosture={systemPosture}
              systemStatus={systemStatus}
              modulesOperationalCount={modulesOperationalCount}
              totalModulesCount={totalModulesCount}
              latestAudit={latestAudit}
              portAuditStats={portAuditStats}
              tlsAuditStats={tlsAuditStats}
              throughputHistory={throughputHistory}
              isAuditRunning={isAuditRunning}
              isWsConnected={isWsConnected}
              onTriggerAudit={handleRunSecurityAudit}
              onViewLatestReport={() => setActiveTab('reports')}
              onOpenAlertsModal={() => setActiveTab('findings')}
              onClearLogs={() => setTelemetryLogs([])}
            />
          )}

          {activeTab === 'network' && (
            <NetworkSuiteView
              globalTarget={globalTarget}
              onScanCompleted={handleScanCompleted}
            />
          )}

          {activeTab === 'web' && (
            <WebInspectorView
              globalTarget={globalTarget}
              onScanCompleted={handleScanCompleted}
            />
          )}

          {activeTab === 'findings' && (
            <FindingsView scansHistory={scansHistory} />
          )}

          {activeTab === 'reports' && (
            <ReportView
              scansHistory={scansHistory}
              systemRiskScore={systemRiskScore}
            />
          )}

          {activeTab === 'history' && (
            <ScanHistoryView
              onSelectAuditReport={(audit) => {
                setLatestAudit(audit);
                setActiveTab('reports');
              }}
            />
          )}

          {activeTab === 'settings' && (
            <SettingsView />
          )}
        </main>
      </div>

      {/* Active Alerts Modal Fallback */}
      <AlertsModal
        isOpen={isAlertsModalOpen}
        onClose={() => setIsAlertsModalOpen(false)}
        alerts={activeAlertsList}
      />
    </div>
  );
}

export default App;
