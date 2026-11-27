import React from 'react';

const StatCard = ({
  title,
  value,
  subtext,
  icon: Icon,
  badge,
  badgeType = 'info',
  isLoading = false,
  error = null,
  onClick,
  accent = 'slate'
}) => {
  const accentStyles = {
    emerald: 'border-slate-800 hover:border-emerald-500/40',
    cyan: 'border-slate-800 hover:border-cyan-500/40',
    amber: 'border-slate-800 hover:border-amber-500/40',
    red: 'border-slate-800 hover:border-red-500/40',
    slate: 'border-slate-800 hover:border-slate-700'
  };

  const iconColors = {
    emerald: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20',
    cyan: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/20',
    amber: 'text-amber-400 bg-amber-500/10 border-amber-500/20',
    red: 'text-red-400 bg-red-500/10 border-red-500/20',
    slate: 'text-slate-400 bg-slate-850 border-slate-750'
  };

  return (
    <div
      onClick={onClick}
      className={`bg-[#0e1626] border rounded-xl p-5 flex flex-col justify-between transition-colors ${
        onClick ? 'cursor-pointer' : ''
      } ${accentStyles[accent] || accentStyles.slate}`}
      tabIndex={onClick ? 0 : undefined}
      role={onClick ? 'button' : undefined}
      onKeyDown={(e) => {
        if (onClick && (e.key === 'Enter' || e.key === ' ')) {
          e.preventDefault();
          onClick();
        }
      }}
    >
      <div className="flex items-start justify-between">
        <div>
          <span className="text-[11px] font-mono uppercase text-slate-400 tracking-wider font-medium">
            {title}
          </span>
          {isLoading ? (
            <div className="h-8 w-24 bg-slate-800/80 rounded animate-pulse mt-1.5" />
          ) : error ? (
            <div className="text-red-400 text-xs font-mono mt-1">{error}</div>
          ) : (
            <div className="text-2xl font-bold font-mono text-slate-100 mt-1 tracking-tight">
              {value}
            </div>
          )}
        </div>

        {Icon && (
          <div className={`p-2.5 rounded-lg border ${iconColors[accent] || iconColors.slate}`}>
            <Icon className="w-5 h-5" />
          </div>
        )}
      </div>

      <div className="mt-3 pt-3 border-t border-slate-800/60 flex items-center justify-between text-xs">
        <span className="text-slate-400 truncate pr-2">{subtext}</span>
        {badge && (
          <span className="text-[10px] font-mono px-2 py-0.5 rounded border border-slate-700 bg-slate-800/80 text-slate-300 whitespace-nowrap">
            {badge}
          </span>
        )}
      </div>
    </div>
  );
};

export default StatCard;
