import React from 'react';

const SeverityBadge = ({ level = 'Low', size = 'sm' }) => {
  const norm = (level || 'Info').toLowerCase();

  const styles = {
    critical: 'bg-red-950/60 text-red-400 border-red-800/80',
    high: 'bg-amber-950/60 text-amber-400 border-amber-800/80',
    medium: 'bg-yellow-950/50 text-yellow-300 border-yellow-800/70',
    low: 'bg-emerald-950/50 text-emerald-400 border-emerald-800/70',
    info: 'bg-slate-800/60 text-slate-300 border-slate-700/80'
  };

  const badgeStyle = styles[norm] || styles.info;
  const sizeClasses = size === 'xs' ? 'px-1.5 py-0.5 text-[10px]' : 'px-2.5 py-0.5 text-xs';

  return (
    <span
      className={`inline-flex items-center font-mono font-medium rounded border ${sizeClasses} ${badgeStyle}`}
    >
      <span className="w-1.5 h-1.5 rounded-full mr-1.5 bg-current opacity-80"></span>
      {level.toUpperCase()}
    </span>
  );
};

export default SeverityBadge;
