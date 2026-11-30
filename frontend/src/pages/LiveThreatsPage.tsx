import React, { useState } from 'react';
import { Activity, Search } from 'lucide-react';
import type { SecurityIncident } from '../types';

interface LiveThreatsPageProps {
  incidents: SecurityIncident[];
  onSelectIncident: (inc: SecurityIncident) => void;
}

export const LiveThreatsPage: React.FC<LiveThreatsPageProps> = ({ incidents, onSelectIncident }) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [sevFilter, setSevFilter] = useState('all');

  const filtered = incidents.filter(i => {
    const matchesSearch = i.title.toLowerCase().includes(searchTerm.toLowerCase());
    const matchesSev = sevFilter === 'all' || i.severity === sevFilter;
    return matchesSearch && matchesSev;
  });

  return (
    <div className="p-4 sm:p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <div className="text-[11px] font-mono text-rose-600 font-bold uppercase tracking-wider flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5" />
            LIVE TELEMETRY STREAM &bull; NETWORK SENSORS ACTIVE
          </div>
          <h1 className="text-2xl font-black text-slate-900 tracking-tight mt-0.5">
            Live Threat Stream &amp; Ingestion Feed
          </h1>
          <p className="text-xs text-slate-500">
            Real-time normalized security events streaming from Wazuh Cloud Endpoint Agents and Suricata NIDS.
          </p>
        </div>

        <div className="flex items-center gap-2 text-xs font-mono">
          <span className="px-2.5 py-1 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-700 font-bold flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-emerald-500 animate-ping" />
            Live Ingestion: 654 Events
          </span>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-center justify-between gap-3 bg-white p-3.5 rounded-xl border border-slate-200 shadow-sm text-xs font-mono">
        <div className="relative w-full sm:w-72">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Filter by IP, rule name, or technique..."
            className="w-full bg-slate-50 border border-slate-200 rounded-lg pl-8 pr-3 py-1.5 text-slate-800 placeholder-slate-400 focus:outline-none focus:ring-1 focus:ring-blue-500"
          />
        </div>

        <div className="flex items-center gap-1.5 self-end sm:self-center">
          <span className="text-slate-400">Severity:</span>
          {['all', 'critical', 'high', 'medium'].map((s) => (
            <button
              key={s}
              onClick={() => setSevFilter(s)}
              className={`px-2.5 py-1 rounded-lg uppercase text-[10px] font-bold transition-all cursor-pointer ${
                sevFilter === s 
                  ? 'bg-slate-900 text-white shadow-sm' 
                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200'
              }`}
            >
              {s}
            </button>
          ))}
        </div>
      </div>

      {/* Threats Table */}
      <div className="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden font-mono text-xs">
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
              <tr>
                <th className="py-3 px-4">Case ID</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Event Signature &amp; Title</th>
                <th className="py-3 px-4">MITRE Technique</th>
                <th className="py-3 px-4">Risk Index</th>
                <th className="py-3 px-4">Timestamp (UTC)</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-slate-700">
              {filtered.slice(0, 20).map((inc) => {
                const isCrit = inc.severity === 'critical';
                return (
                  <tr key={inc.id} className="hover:bg-slate-50/80 transition-colors">
                    <td className="py-3 px-4 font-bold text-slate-900">INC-2026-{inc.id}</td>
                    <td className="py-3 px-4">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                        isCrit ? 'bg-rose-100 text-rose-700 border border-rose-300' : 'bg-amber-100 text-amber-700 border border-amber-300'
                      }`}>
                        {inc.severity}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-sans font-medium text-slate-900 max-w-md truncate">
                      {inc.title}
                    </td>
                    <td className="py-3 px-4">
                      <span className="px-2 py-0.5 rounded bg-blue-50 text-blue-700 font-bold border border-blue-200 text-[10px]">
                        {inc.title.includes('Port') ? 'T1046' : inc.title.includes('UDP') ? 'T1498' : 'T1110.001'}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-bold text-rose-600">
                      {Math.round(inc.overall_risk_score || 80)}/100
                    </td>
                    <td className="py-3 px-4 text-slate-400 text-[11px]">{inc.created_at}</td>
                    <td className="py-3 px-4 text-right">
                      <button
                        onClick={() => onSelectIncident(inc)}
                        className="px-2.5 py-1 rounded bg-slate-100 hover:bg-blue-600 hover:text-white text-slate-700 transition-colors font-bold text-[11px] cursor-pointer"
                      >
                        Inspect &rarr;
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
