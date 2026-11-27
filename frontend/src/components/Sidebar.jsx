import React, { useState } from 'react';
import {
  Shield, LayoutDashboard, Radio, Globe, FileText,
  AlertTriangle, History, Settings, ChevronLeft, ChevronRight, Activity
} from 'lucide-react';

const Sidebar = ({
  activeTab,
  setActiveTab,
  systemPosture = 'SECURE',
  systemRiskScore = 100.0,
  activeAlertsCount = 0,
  totalFindingsCount = 0,
  historyCount = 0
}) => {
  const [isCollapsed, setIsCollapsed] = useState(false);

  const menuItems = [
    { id: 'overview', label: 'Dashboard Overview', icon: LayoutDashboard, category: 'Operations' },
    { id: 'network', label: 'Network Defense', icon: Radio, count: 15, category: 'Audit Suites' },
    { id: 'web', label: 'Web Security Inspector', icon: Globe, count: 15, category: 'Audit Suites' },
    { id: 'findings', label: 'Findings & Alerts', icon: AlertTriangle, count: totalFindingsCount, alertCount: activeAlertsCount, category: 'Analysis' },
    { id: 'reports', label: 'Audit Reports', icon: FileText, category: 'Reporting' },
    { id: 'history', label: 'Scan History', icon: History, count: historyCount, category: 'Reporting' },
    { id: 'settings', label: 'Scope & Settings', icon: Settings, category: 'Configuration' },
  ];

  const postureStyles = {
    SECURE: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30',
    WARNING: 'text-amber-400 bg-amber-500/10 border-amber-500/30',
    CRITICAL: 'text-red-400 bg-red-500/10 border-red-500/30'
  };

  const postureBarColors = {
    SECURE: 'bg-emerald-500',
    WARNING: 'bg-amber-500',
    CRITICAL: 'bg-red-500'
  };

  return (
    <aside
      className={`bg-[#0c1322] border-r border-[#1c273c] flex flex-col h-screen sticky top-0 transition-all duration-200 z-20 ${
        isCollapsed ? 'w-20' : 'w-64'
      }`}
      aria-label="SOC Navigation Sidebar"
    >
      {/* Brand Header */}
      <div className="p-4 border-b border-[#1c273c] flex items-center justify-between">
        <div className="flex items-center space-x-3 overflow-hidden">
          <div className="p-2 bg-emerald-500/10 border border-emerald-500/30 rounded-lg text-emerald-400 flex-shrink-0">
            <Shield className="w-5 h-5 text-emerald-400" />
          </div>
          {!isCollapsed && (
            <div className="min-w-0">
              <h1 className="font-bold text-base font-mono text-slate-100 tracking-wider truncate">
                NETGUARD
              </h1>
              <p className="text-[11px] text-cyan-400 font-mono tracking-tight truncate">
                SOC SUITE v1.0
              </p>
            </div>
          )}
        </div>

        <button
          onClick={() => setIsCollapsed(!isCollapsed)}
          className="p-1.5 text-slate-400 hover:text-slate-200 hover:bg-slate-800 rounded-lg transition"
          title={isCollapsed ? "Expand Sidebar" : "Collapse Sidebar"}
          aria-label={isCollapsed ? "Expand Sidebar" : "Collapse Sidebar"}
        >
          {isCollapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
        </button>
      </div>

      {/* Navigation List */}
      <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
        {menuItems.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <div key={item.id} className="relative group">
              <button
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center ${
                  isCollapsed ? 'justify-center px-2 py-3' : 'justify-between px-3 py-2.5'
                } rounded-lg text-sm transition-colors ${
                  isActive
                    ? 'bg-[#131f37] text-slate-100 font-medium border border-emerald-500/40'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
                }`}
                title={isCollapsed ? item.label : undefined}
                aria-current={isActive ? 'page' : undefined}
              >
                <div className="flex items-center space-x-3 min-w-0">
                  <Icon
                    className={`w-4 h-4 flex-shrink-0 ${
                      isActive ? 'text-emerald-400' : 'text-slate-400 group-hover:text-slate-300'
                    }`}
                  />
                  {!isCollapsed && (
                    <span className="truncate text-xs font-mono">{item.label}</span>
                  )}
                </div>

                {!isCollapsed && item.id === 'findings' && (
                  <div className="flex items-center space-x-1 ml-2">
                    {activeAlertsCount > 0 && (
                      <span
                        className="px-1.5 py-0.5 text-[10px] font-mono font-bold rounded bg-red-950/80 text-red-400 border border-red-800/80"
                        title={`${activeAlertsCount} Active Alerts (Critical & High)`}
                      >
                        {activeAlertsCount}
                      </span>
                    )}
                    {totalFindingsCount > 0 && (
                      <span
                        className={`px-1.5 py-0.5 text-[10px] font-mono rounded ${
                          isActive ? 'bg-emerald-500/20 text-emerald-400' : 'bg-slate-800 text-slate-400'
                        }`}
                        title={`${totalFindingsCount} Total Findings`}
                      >
                        {totalFindingsCount}
                      </span>
                    )}
                  </div>
                )}

                {!isCollapsed && item.id !== 'findings' && item.count !== undefined && item.count > 0 && (
                  <span
                    className={`ml-2 px-1.5 py-0.5 text-[10px] font-mono rounded ${
                      isActive
                        ? 'bg-emerald-500/20 text-emerald-400'
                        : 'bg-slate-800 text-slate-400'
                    }`}
                  >
                    {item.count}
                  </span>
                )}
              </button>

              {/* Tooltip on Collapsed Mode */}
              {isCollapsed && (
                <div className="absolute left-full ml-2 top-1/2 -translate-y-1/2 px-2.5 py-1 bg-slate-900 border border-slate-700 text-slate-200 text-xs font-mono rounded shadow-xl whitespace-nowrap opacity-0 pointer-events-none group-hover:opacity-100 transition z-50">
                  {item.label}
                  {item.id === 'findings'
                    ? ` (${activeAlertsCount} Alerts / ${totalFindingsCount} Total)`
                    : (item.count !== undefined && ` (${item.count})`)}
                </div>
              )}
            </div>
          );
        })}
      </nav>

      {/* System Posture Mini-Status Panel */}
      {!isCollapsed ? (
        <div className="p-3 m-3 bg-[#090e1a] border border-[#1c273c] rounded-xl space-y-2">
          <div className="flex items-center justify-between text-[11px] font-mono">
            <span className="text-slate-400">POSTURE:</span>
            <span className={`px-2 py-0.5 rounded border text-[10px] font-bold ${postureStyles[systemPosture] || postureStyles.SECURE}`}>
              {systemPosture}
            </span>
          </div>
          <div className="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-300 ${postureBarColors[systemPosture] || postureBarColors.SECURE}`}
              style={{ width: `${Math.max(5, Math.min(100, systemRiskScore))}%` }}
            />
          </div>
          <div className="flex items-center justify-between text-[10px] font-mono text-slate-500">
            <span>Risk Index:</span>
            <span className="text-slate-300 font-bold">{systemRiskScore} / 100</span>
          </div>
        </div>
      ) : (
        <div className="p-2 border-t border-[#1c273c] text-center">
          <span
            className={`inline-block w-2.5 h-2.5 rounded-full ${postureBarColors[systemPosture] || postureBarColors.SECURE}`}
            title={`Posture: ${systemPosture} (${systemRiskScore}/100)`}
          />
        </div>
      )}

      {/* Footer Info */}
      <div className="p-3 border-t border-[#1c273c] text-[10px] text-slate-500 font-mono text-center truncate">
        {!isCollapsed ? 'Cyber Ops Platform' : 'SOC'}
      </div>
    </aside>
  );
};

export default Sidebar;
