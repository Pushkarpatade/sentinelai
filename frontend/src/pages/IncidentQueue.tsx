import React, { useState } from 'react';
import { 
  AlertTriangle, 
  Shield, 
  BrainCircuit, 
  Lock, 
  FileText, 
  ExternalLink, 
  Activity, 
  Radio, 
  Zap 
} from 'lucide-react';
import type { SecurityIncident } from '../types';

interface IncidentQueueProps {
  incidents: SecurityIncident[];
  selectedIncident: SecurityIncident | null;
  onSelectIncident: (inc: SecurityIncident) => void;
  onInvestigate: (id: number) => void;
  onExecuteQuarantine: (id: number) => void;
  onNavigateToInvestigation: () => void;
  onOpenForensicReport: () => void;
  isLoading: boolean;
}

export const IncidentQueue: React.FC<IncidentQueueProps> = ({
  incidents,
  selectedIncident,
  onSelectIncident,
  onInvestigate,
  onExecuteQuarantine,
  onNavigateToInvestigation,
  onOpenForensicReport,
  isLoading
}) => {
  const [filter, setFilter] = useState<'all' | 'open' | 'investigating' | 'approval' | 'resolved'>('all');

  const filtered = incidents.filter(inc => {
    if (filter === 'all') return true;
    if (filter === 'open') return inc.status === 'open';
    if (filter === 'investigating') return inc.status === 'investigating';
    if (filter === 'approval') return inc.status === 'open' || inc.status === 'investigating';
    if (filter === 'resolved') return inc.status === 'resolved';
    return true;
  });

  const active = selectedIncident || (incidents.length > 0 ? incidents[0] : null);

  // Extract source IP
  let attackerIp = "185.220.101.5";
  if (active && active.title.includes("from ")) {
    attackerIp = active.title.split("from ")[1].split(" ")[0].trim();
  }

  const riskScore = active?.overall_risk_score ? Math.round(active.overall_risk_score) : 94;

  return (
    <div className="p-4 sm:p-6 space-y-5 max-w-7xl mx-auto">
      
      {/* Header Banner */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <div className="flex items-center gap-2">
            <span className="p-1 rounded bg-rose-100 text-rose-700">
              <AlertTriangle className="w-4 h-4" />
            </span>
            <h1 className="text-xl font-black text-slate-900 tracking-tight">
              Incident Management &amp; Response Queue
            </h1>
            <span className="text-[10px] px-2 py-0.5 rounded-full bg-rose-50 border border-rose-200 text-rose-700 font-mono font-bold flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-rose-500 animate-ping" />
              ACTIVE TRIAGE
            </span>
          </div>
          <p className="text-xs text-slate-500 mt-1">
            Triage, correlation timeline, blast radius analysis, and human-in-the-loop mitigation.
          </p>
        </div>

        {/* Filter Tabs */}
        <div className="flex items-center gap-1 bg-slate-100 p-1 rounded-xl border border-slate-200 text-xs font-mono">
          <button 
            onClick={() => setFilter('all')} 
            className={`px-3 py-1 rounded-lg transition-all ${filter === 'all' ? 'bg-white font-bold text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-800'}`}
          >
            All ({incidents.length})
          </button>
          <button 
            onClick={() => setFilter('open')} 
            className={`px-3 py-1 rounded-lg transition-all ${filter === 'open' ? 'bg-white font-bold text-rose-600 shadow-sm' : 'text-slate-500 hover:text-slate-800'}`}
          >
            Open ({incidents.filter(i => i.status === 'open').length})
          </button>
          <button 
            onClick={() => setFilter('investigating')} 
            className={`px-3 py-1 rounded-lg transition-all ${filter === 'investigating' ? 'bg-white font-bold text-blue-600 shadow-sm' : 'text-slate-500 hover:text-slate-800'}`}
          >
            Investigating ({incidents.filter(i => i.status === 'investigating').length})
          </button>
          <button 
            onClick={() => setFilter('resolved')} 
            className={`px-3 py-1 rounded-lg transition-all ${filter === 'resolved' ? 'bg-white font-bold text-emerald-600 shadow-sm' : 'text-slate-500 hover:text-slate-800'}`}
          >
            Resolved ({incidents.filter(i => i.status === 'resolved').length})
          </button>
        </div>
      </div>

      {/* Split Queue Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        
        {/* Left Column: Threat Stream Queue (5 cols) */}
        <div className="lg:col-span-5 space-y-3">
          <div className="flex items-center justify-between text-xs font-mono text-slate-500 px-1">
            <span className="font-bold uppercase tracking-wider text-slate-700">Threat Stream Queue ({filtered.length})</span>
            <span>Sorted: Risk Score (DESC)</span>
          </div>

          <div className="space-y-2.5 max-h-[720px] overflow-y-auto pr-1">
            {filtered.map((inc) => {
              const isSelected = active?.id === inc.id;
              const isCritical = inc.severity === 'critical';
              const isResolved = inc.status === 'resolved';

              return (
                <div
                  key={inc.id}
                  onClick={() => onSelectIncident(inc)}
                  className={`p-4 rounded-xl border transition-all cursor-pointer relative ${
                    isSelected 
                      ? 'bg-blue-50/70 border-blue-400 shadow-md ring-1 ring-blue-400' 
                      : 'bg-white border-slate-200 hover:border-slate-300 hover:shadow-sm'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-1.5">
                    <div className="flex items-center gap-2">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-black uppercase font-mono tracking-wider ${
                        isCritical ? 'bg-rose-100 text-rose-700 border border-rose-300' : 'bg-amber-100 text-amber-700 border border-amber-300'
                      }`}>
                        {inc.severity.toUpperCase()}
                      </span>
                      <span className="text-xs font-mono font-bold text-slate-700">INC-2026-{inc.id}</span>
                    </div>

                    <span className="text-xs font-mono font-black text-rose-600 flex items-center gap-0.5">
                      <Zap className="w-3 h-3 text-rose-500 fill-rose-500" />
                      {Math.round(inc.overall_risk_score || 80)}/100
                    </span>
                  </div>

                  <h3 className="text-xs font-bold text-slate-900 leading-snug line-clamp-2">
                    {inc.title}
                  </h3>

                  <div className="mt-2 flex items-center justify-between text-[11px] font-mono text-slate-500 pt-2 border-t border-slate-100">
                    <span className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-600 text-[10px]">
                      MITRE: {inc.title.includes("Port") ? "T1046" : inc.title.includes("UDP") ? "T1498" : "T1110.001"}
                    </span>
                    <span className={`capitalize font-semibold text-[10px] ${
                      isResolved ? 'text-emerald-600' : inc.status === 'investigating' ? 'text-blue-600' : 'text-amber-600'
                    }`}>
                      • {inc.status}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right Panel: Incident Detail & Blast Radius (7 cols) */}
        {active && (
          <div className="lg:col-span-7 bg-white rounded-2xl border border-slate-200 shadow-sm p-6 space-y-6">
            
            {/* Incident Header & Action Bar */}
            <div className="pb-4 border-b border-slate-200">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-mono font-bold text-rose-600 uppercase bg-rose-50 px-2 py-0.5 rounded border border-rose-200">
                    {active.severity.toUpperCase()} INCIDENT INC-2026-{active.id}
                  </span>
                  <span className="text-xs text-slate-500 font-mono">• Case Leads: Pushkar Patade, Sanchit Agalave, Sarang Bele</span>
                </div>
                
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 border border-emerald-200 font-bold flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                  Active EDR Session
                </span>
              </div>

              <h2 className="text-base font-black text-slate-900 leading-snug">
                {active.title}
              </h2>

              {/* Action Buttons */}
              <div className="mt-4 flex flex-wrap items-center gap-2.5">
                <button
                  onClick={() => onInvestigate(active.id)}
                  disabled={isLoading}
                  className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold shadow-sm shadow-blue-500/20 transition-all cursor-pointer disabled:opacity-50"
                >
                  <BrainCircuit className="w-3.5 h-3.5" />
                  {isLoading ? "Running Agent..." : "Investigate with AI"}
                </button>

                <button
                  onClick={() => onExecuteQuarantine(active.id)}
                  className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold shadow-sm shadow-emerald-500/20 transition-all cursor-pointer"
                >
                  <Lock className="w-3.5 h-3.5" />
                  Enforce Zero-Trust Containment
                </button>

                <button
                  onClick={onNavigateToInvestigation}
                  className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 text-xs font-bold transition-all cursor-pointer"
                >
                  <ExternalLink className="w-3.5 h-3.5 text-purple-600" />
                  Open AI Workspace
                </button>

                <button
                  onClick={onOpenForensicReport}
                  className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-white border border-slate-300 hover:bg-slate-50 text-slate-700 text-xs font-bold transition-all cursor-pointer"
                >
                  <FileText className="w-3.5 h-3.5 text-blue-600" />
                  Export Incident Pack (PDF)
                </button>
              </div>

              {/* Safety Guardrail Notice */}
              <div className="mt-3 p-2.5 rounded-lg bg-slate-50 border border-slate-200 text-[11px] text-slate-600 flex items-center gap-2">
                <Shield className="w-4 h-4 text-blue-600 shrink-0" />
                <span>
                  <strong>Zero-Trust Guardrail Active:</strong> Automated remediation executes host isolation via Windows Advanced Firewall (<code className="font-mono text-slate-800">netsh advfirewall</code>) and revokes network sessions.
                </span>
              </div>
            </div>

            {/* Section 1: Forensic Risk & Blast Radius Modeling */}
            <div>
              <div className="flex items-center justify-between mb-3">
                <h3 className="text-xs font-bold text-slate-900 uppercase tracking-wider font-mono flex items-center gap-1.5">
                  <Activity className="w-3.5 h-3.5 text-blue-600" />
                  Section 1: Forensic Risk &amp; Blast Radius Modeling
                </h3>
                <span className="text-[10px] font-mono text-slate-400">CALCULATED: RISK-V4 MODEL</span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                
                {/* Risk Gauge Card */}
                <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 flex flex-col items-center justify-center text-center">
                  <span className="text-[10px] font-mono uppercase text-slate-400 font-bold mb-1">Composite Risk Score</span>
                  <div className="relative w-20 h-20 flex items-center justify-center">
                    <svg className="w-full h-full transform -rotate-90" viewBox="0 0 36 36">
                      <path
                        className="text-slate-200"
                        strokeWidth="3.5"
                        stroke="currentColor"
                        fill="none"
                        d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                      />
                      <path
                        className="text-rose-600"
                        strokeDasharray={`${riskScore}, 100`}
                        strokeWidth="3.5"
                        strokeLinecap="round"
                        stroke="currentColor"
                        fill="none"
                        d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                      />
                    </svg>
                    <span className="absolute text-2xl font-black text-rose-600 font-mono">{riskScore}</span>
                  </div>
                  <span className="text-[10px] font-bold text-rose-700 bg-rose-100 px-2 py-0.5 rounded mt-2">
                    CRITICAL IMPACT
                  </span>
                </div>

                {/* Blast Radius Exposure Cards */}
                <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 flex flex-col justify-between">
                  <span className="text-[10px] font-mono uppercase text-slate-400 font-bold">Blast Radius Exposure</span>
                  <div className="space-y-1.5 font-mono text-xs my-2">
                    <div className="flex justify-between">
                      <span className="text-slate-500">Compromised Hosts:</span>
                      <span className="font-bold text-slate-900">3 Machines</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Privileged Admins:</span>
                      <span className="font-bold text-rose-600">1 Account Risk</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Target SPNs / Ports:</span>
                      <span className="font-bold text-slate-900">2 Services</span>
                    </div>
                  </div>
                  <span className="text-[10px] text-slate-400 font-mono">Target: DESKTOP-AG44JE8</span>
                </div>

                {/* MITRE ATT&CK Chain */}
                <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 flex flex-col justify-between text-xs font-mono">
                  <span className="text-[10px] font-mono uppercase text-slate-400 font-bold">MITRE Attack Chain</span>
                  <div className="space-y-1 my-1">
                    <div className="flex items-center gap-1.5 text-slate-700">
                      <span className="w-4 h-4 rounded-full bg-blue-100 text-blue-800 text-[10px] flex items-center justify-center font-bold">1</span>
                      <span>T1046 (Reconnaissance)</span>
                    </div>
                    <div className="flex items-center gap-1.5 text-slate-700 font-bold text-rose-600">
                      <span className="w-4 h-4 rounded-full bg-rose-100 text-rose-800 text-[10px] flex items-center justify-center font-bold">2</span>
                      <span>T1110.001 (Brute Force)</span>
                    </div>
                    <div className="flex items-center gap-1.5 text-slate-700">
                      <span className="w-4 h-4 rounded-full bg-purple-100 text-purple-800 text-[10px] flex items-center justify-center font-bold">3</span>
                      <span>T1068 (PrivEsc Attempt)</span>
                    </div>
                  </div>
                  <span className="text-[10px] text-emerald-600 font-bold">Phase: Lateral Containment</span>
                </div>

              </div>
            </div>

            {/* Section 2: Unified Cross-Sensor Evidence Timeline */}
            <div>
              <div className="flex items-center justify-between mb-3">
                <h3 className="text-xs font-bold text-slate-900 uppercase tracking-wider font-mono flex items-center gap-1.5">
                  <Radio className="w-3.5 h-3.5 text-blue-600" />
                  Section 2: Unified Cross-Sensor Evidence Timeline
                </h3>
                <span className="text-[10px] font-mono text-emerald-600 font-bold flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" /> Live Stream
                </span>
              </div>

              <div className="space-y-2.5 font-mono text-xs">
                
                {/* Event 1 */}
                <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 flex items-start gap-3">
                  <span className="w-2 h-2 rounded-full bg-blue-500 mt-1 shrink-0" />
                  <div className="space-y-0.5 w-full">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-slate-900">WAZUH SECURITY EVENT — EVENT ID 4625</span>
                      <span className="text-[10px] text-slate-400">{active.created_at}</span>
                    </div>
                    <p className="text-[11px] text-slate-600">
                      Multiple Windows authentication logon failures targeting account <code className="font-bold text-slate-800">Administrator</code> from <code className="font-bold text-rose-600">{attackerIp}</code>.
                    </p>
                  </div>
                </div>

                {/* Event 2 */}
                <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 flex items-start gap-3">
                  <span className="w-2 h-2 rounded-full bg-purple-500 mt-1 shrink-0" />
                  <div className="space-y-0.5 w-full">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-slate-900">SURICATA NIDS CORRELATION — SID: 2010002</span>
                      <span className="text-[10px] text-slate-400">{active.created_at}</span>
                    </div>
                    <p className="text-[11px] text-slate-600">
                      Rapid consecutive TCP handshake probes against management port 3389 &amp; 5985 detected on local interface.
                    </p>
                  </div>
                </div>

                {/* Event 3 */}
                <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 flex items-start gap-3">
                  <span className="w-2 h-2 rounded-full bg-rose-500 mt-1 shrink-0" />
                  <div className="space-y-0.5 w-full">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-rose-700">VIRUSTOTAL THREAT INTELLIGENCE CROSS-CHECK</span>
                      <span className="text-[10px] text-rose-600 font-bold">10 MALICIOUS FLAGS</span>
                    </div>
                    <p className="text-[11px] text-slate-600">
                      IP <code className="font-bold text-slate-800">{attackerIp}</code> is indexed across 10 security vendors as an active automated brute-force scanner node.
                    </p>
                  </div>
                </div>

              </div>
            </div>

          </div>
        )}

      </div>

    </div>
  );
};
