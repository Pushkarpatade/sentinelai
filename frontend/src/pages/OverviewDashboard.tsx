import React from 'react';
import { 
  RefreshCw, 
  FileText, 
  Zap
} from 'lucide-react';
import { 
  AreaChart, 
  Area, 
  XAxis, 
  YAxis, 
  Tooltip, 
  ResponsiveContainer, 
  PieChart, 
  Pie, 
  Cell, 
  Line 
} from 'recharts';
import type { SecurityIncident } from '../types';

interface OverviewDashboardProps {
  incidents: SecurityIncident[];
  onTriggerSimulate: () => void;
  onOpenReport: () => void;
  onNavigateToIncidents: () => void;
}

export const OverviewDashboard: React.FC<OverviewDashboardProps> = ({
  incidents,
  onTriggerSimulate,
  onOpenReport,
  onNavigateToIncidents
}) => {
  // Telemetry time series mock data
  const telemetryData = [
    { time: '00:00', suricata: 3200, wazuh: 1100, cutoff: 14000 },
    { time: '04:00', suricata: 2800, wazuh: 950, cutoff: 14000 },
    { time: '08:00', suricata: 6400, wazuh: 2400, cutoff: 14000 },
    { time: '12:00', suricata: 11200, wazuh: 4800, cutoff: 14000 },
    { time: '16:00', suricata: 18420, wazuh: 8900, cutoff: 14000 }, // Anomaly spike
    { time: '20:00', suricata: 9100, wazuh: 3600, cutoff: 14000 },
    { time: 'NOW', suricata: 7200, wazuh: 2800, cutoff: 14000 }
  ];

  // MITRE & Severity breakdown
  const pieData = [
    { name: 'Critical (TA0006 Creds)', value: 19, color: '#ef4444' },
    { name: 'High (TA0008 Lateral)', value: 33, color: '#f97316' },
    { name: 'Medium (TA0001 Access)', value: 28, color: '#3b82f6' },
    { name: 'Low (TA0007 Discovery)', value: 20, color: '#10b981' }
  ];

  const criticalCount = incidents.filter(i => i.severity === 'critical').length || 2;
  const openCount = incidents.filter(i => i.status !== 'resolved').length || 7;

  return (
    <div className="p-4 sm:p-6 space-y-6 max-w-7xl mx-auto">
      
      {/* Top Banner & Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <div className="text-[11px] font-mono text-blue-600 font-bold uppercase tracking-wider flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full bg-blue-600" />
            SEC-OPS / DASHBOARD VIEWPORT 01
          </div>
          <h1 className="text-2xl font-black text-slate-900 tracking-tight mt-0.5">
            Security Operations Center
          </h1>
          <p className="text-xs text-slate-500 max-w-xl">
            Unified visibility into security events, telemetry streams, active incidents and defensive automation.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button 
            onClick={onNavigateToIncidents}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg bg-white border border-slate-200 text-slate-700 hover:bg-slate-50 hover:border-slate-300 shadow-sm transition-all"
          >
            <RefreshCw className="w-3.5 h-3.5 text-slate-500" />
            Run Threat Sweep
          </button>
          
          <button 
            onClick={onOpenReport}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg bg-white border border-slate-200 text-slate-700 hover:bg-slate-50 hover:border-slate-300 shadow-sm transition-all"
          >
            <FileText className="w-3.5 h-3.5 text-blue-600" />
            Export SOC Briefing (PDF)
          </button>

          <button 
            onClick={onTriggerSimulate}
            className="flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-blue-600 hover:bg-blue-500 text-white shadow-sm shadow-blue-500/20 transition-all cursor-pointer"
          >
            <Zap className="w-3.5 h-3.5" />
            Simulate Ingestion Wave
          </button>
        </div>
      </div>

      {/* KPI 6-Metric Cards Grid */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
        
        {/* Card 1 */}
        <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-sm">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-400">
            <span>EVENTS PROCESSED</span>
            <span className="text-emerald-600 bg-emerald-50 px-1.5 py-0.5 rounded text-[10px] font-bold">Nominal</span>
          </div>
          <div className="mt-2 text-xl font-black text-slate-900 font-mono tracking-tight">1,428,920</div>
          <div className="mt-1 text-[10px] text-slate-500 flex justify-between font-mono">
            <span>Peak: 16.4k/sec</span>
            <span className="text-emerald-600 font-bold">+12.4%</span>
          </div>
        </div>

        {/* Card 2 */}
        <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-sm">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-400">
            <span>ACTIVE ALERTS</span>
            <span className="text-rose-600 bg-rose-50 px-1.5 py-0.5 rounded text-[10px] font-bold">8 Critical</span>
          </div>
          <div className="mt-2 text-xl font-black text-slate-900 font-mono tracking-tight">42</div>
          <div className="mt-1 text-[10px] text-slate-400 flex gap-2 font-mono">
            <span className="text-rose-600 font-bold">8 Cr</span>
            <span className="text-amber-500 font-bold">14 Hi</span>
            <span className="text-blue-500 font-bold">12 Med</span>
          </div>
        </div>

        {/* Card 3 */}
        <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-sm">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-400">
            <span>OPEN INCIDENTS</span>
            <span className="text-blue-600 bg-blue-50 px-1.5 py-0.5 rounded text-[10px] font-bold">Triage Active</span>
          </div>
          <div className="mt-2 text-xl font-black text-slate-900 font-mono tracking-tight">{openCount}</div>
          <div className="mt-1 text-[10px] text-slate-500 font-mono flex justify-between">
            <span>2 Invest.</span>
            <span className="text-blue-600">3 Approval</span>
          </div>
        </div>

        {/* Card 4 */}
        <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-sm">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-400">
            <span>CRITICAL INCIDENTS</span>
            <span className="w-2 h-2 rounded-full bg-rose-500 animate-pulse" />
          </div>
          <div className="mt-2 text-xl font-black text-rose-600 font-mono tracking-tight">{criticalCount}</div>
          <div className="mt-1 text-[10px] text-rose-600 font-mono font-medium flex justify-between">
            <span>Breach Hazard</span>
            <span>SLA: 14m</span>
          </div>
        </div>

        {/* Card 5 */}
        <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-sm">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-400">
            <span>MTTD METRIC</span>
            <span className="text-purple-600 text-[10px] font-bold font-mono">LangGraph</span>
          </div>
          <div className="mt-2 text-xl font-black text-slate-900 font-mono tracking-tight">4.2m</div>
          <div className="mt-1 text-[10px] text-emerald-600 font-mono font-bold flex justify-between">
            <span>Correlation AI</span>
            <span>-32%</span>
          </div>
        </div>

        {/* Card 6 */}
        <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-sm">
          <div className="flex items-center justify-between text-[11px] font-semibold text-slate-400">
            <span>MTTR METRIC</span>
            <span className="text-emerald-600 text-[10px] font-bold font-mono">Auto-Playbook</span>
          </div>
          <div className="mt-2 text-xl font-black text-slate-900 font-mono tracking-tight">11.8m</div>
          <div className="mt-1 text-[10px] text-slate-500 font-mono flex justify-between">
            <span>SOAR Orchestration</span>
            <span className="text-emerald-600 font-bold">&lt;15m SLA</span>
          </div>
        </div>

      </div>

      {/* Main Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Chart (2 Cols): Telemetry Ingestion Spikes */}
        <div className="lg:col-span-2 p-5 rounded-2xl bg-white border border-slate-200 shadow-sm">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-bold text-slate-900">Security Telemetry Ingestion &amp; Anomaly Spikes</h2>
              <p className="text-xs text-slate-500 font-mono">Normalized aggregate EPS from core perimeter and endpoint agents</p>
            </div>
            <div className="flex items-center gap-1.5 text-xs text-slate-500 font-mono bg-slate-50 px-2 py-1 rounded-lg border border-slate-200">
              <span className="w-2 h-2 rounded-full bg-blue-500" />
              <span>Live 24h View</span>
            </div>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={telemetryData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="colorSuricata" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stop-color="#3b82f6" stop-opacity={0.3}/>
                    <stop offset="95%" stop-color="#3b82f6" stop-opacity={0.0}/>
                  </linearGradient>
                  <linearGradient id="colorWazuh" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stop-color="#10b981" stop-opacity={0.3}/>
                    <stop offset="95%" stop-color="#10b981" stop-opacity={0.0}/>
                  </linearGradient>
                </defs>
                <XAxis dataKey="time" stroke="#94a3b8" fontSize={11} tickLine={false} />
                <YAxis stroke="#94a3b8" fontSize={11} tickLine={false} />
                <Tooltip 
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#1e293b', borderRadius: '8px', color: '#fff', fontSize: '12px' }}
                />
                <Area type="monotone" dataKey="suricata" name="Suricata NIDS" stroke="#3b82f6" strokeWidth={2} fillOpacity={1} fill="url(#colorSuricata)" />
                <Area type="monotone" dataKey="wazuh" name="Wazuh Agent" stroke="#10b981" strokeWidth={2} fillOpacity={1} fill="url(#colorWazuh)" />
                <Line type="monotone" dataKey="cutoff" name="Anomaly Threshold" stroke="#ef4444" strokeWidth={1.5} strokeDasharray="4 4" dot={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>

          <div className="flex items-center justify-between text-xs font-mono text-slate-500 pt-3 border-t border-slate-100 mt-2">
            <div className="flex items-center gap-4">
              <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-sm bg-blue-500" /> Suricata IDS (Tap 1)</span>
              <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-sm bg-emerald-500" /> Wazuh Endpoint (001)</span>
              <span className="flex items-center gap-1.5"><span className="w-2.5 h-0.5 bg-rose-500" /> Anomaly Cutoff (14k eps)</span>
            </div>
            <span className="text-rose-600 font-bold">Spike Detected @ 16:00 UTC (18,420 eps)</span>
          </div>
        </div>

        {/* Right Chart (1 Col): Alerts by MITRE & Severity Donut */}
        <div className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-2">
              <h2 className="text-sm font-bold text-slate-900">Alerts by MITRE &amp; Severity</h2>
              <span className="text-xs text-slate-400 font-mono">42 TOTAL</span>
            </div>
            <p className="text-xs text-slate-500 mb-4 font-mono">Classified attack lifecycle events</p>

            <div className="h-44 w-full flex items-center justify-center relative">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={pieData}
                    cx="50%"
                    cy="50%"
                    innerRadius={50}
                    outerRadius={75}
                    paddingAngle={4}
                    dataKey="value"
                  >
                    {pieData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
              <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
                <span className="text-xl font-black text-slate-900 font-mono">42</span>
                <span className="text-[10px] text-slate-400 uppercase font-mono">TOTAL</span>
              </div>
            </div>
          </div>

          <div className="space-y-1.5 text-xs font-mono pt-2 border-t border-slate-100">
            {pieData.map((item, idx) => (
              <div key={idx} className="flex items-center justify-between text-slate-600">
                <span className="flex items-center gap-2">
                  <span className="w-2 h-2 rounded-full" style={{ backgroundColor: item.color }} />
                  {item.name}
                </span>
                <span className="font-bold text-slate-800">{item.value}%</span>
              </div>
            ))}
          </div>
        </div>

      </div>

      {/* Bottom Row: Top Detection Categories & Sensor Health */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Detection Categories (2 Cols) */}
        <div className="lg:col-span-2 p-5 rounded-2xl bg-white border border-slate-200 shadow-sm">
          <h2 className="text-sm font-bold text-slate-900 mb-1">Top Detection Categories</h2>
          <p className="text-xs text-slate-500 font-mono mb-4">Ranked signature triggers &amp; machine learning heuristics</p>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="py-2 px-3">MITRE Technique</th>
                  <th className="py-2 px-3">Detection Category</th>
                  <th className="py-2 px-3">Alert Volume</th>
                  <th className="py-2 px-3">Anomaly Score</th>
                  <th className="py-2 px-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-slate-700">
                <tr>
                  <td className="py-2.5 px-3 font-bold text-blue-600">T1046</td>
                  <td className="py-2.5 px-3">Network Service Discovery (Nmap Recon)</td>
                  <td className="py-2.5 px-3 font-bold">362 events</td>
                  <td className="py-2.5 px-3 text-amber-600 font-bold">0.84</td>
                  <td className="py-2.5 px-3"><span className="px-2 py-0.5 rounded bg-amber-50 text-amber-700 text-[10px] font-bold">Auto-Triage</span></td>
                </tr>
                <tr>
                  <td className="py-2.5 px-3 font-bold text-rose-600">T1498</td>
                  <td className="py-2.5 px-3">Network Denial of Service (UDP Volumetric Flood)</td>
                  <td className="py-2.5 px-3 font-bold">131 events</td>
                  <td className="py-2.5 px-3 text-rose-600 font-bold">0.95</td>
                  <td className="py-2.5 px-3"><span className="px-2 py-0.5 rounded bg-rose-50 text-rose-700 text-[10px] font-bold">Rate-Limited</span></td>
                </tr>
                <tr>
                  <td className="py-2.5 px-3 font-bold text-purple-600">T1110</td>
                  <td className="py-2.5 px-3">Brute Force Authentication (Windows Event 4625)</td>
                  <td className="py-2.5 px-3 font-bold">3 events</td>
                  <td className="py-2.5 px-3 text-rose-600 font-bold">0.91</td>
                  <td className="py-2.5 px-3"><span className="px-2 py-0.5 rounded bg-rose-50 text-rose-700 text-[10px] font-bold">Quarantined</span></td>
                </tr>
                <tr>
                  <td className="py-2.5 px-3 font-bold text-emerald-600">T1190</td>
                  <td className="py-2.5 px-3">Exploit Public-Facing Application (SQLi / Traversal)</td>
                  <td className="py-2.5 px-3 font-bold">1 event</td>
                  <td className="py-2.5 px-3 text-emerald-600 font-bold">0.72</td>
                  <td className="py-2.5 px-3"><span className="px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 text-[10px] font-bold">Playbook Active</span></td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        {/* Sensor Health (1 Col) */}
        <div className="p-5 rounded-2xl bg-white border border-slate-200 shadow-sm space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-bold text-slate-900">Integration Sensor Health</h2>
            <span className="text-[10px] px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 font-mono font-bold">4 OF 4 ONLINE</span>
          </div>

          <div className="space-y-3 font-mono text-xs">
            <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" />
                <div>
                  <p className="font-bold text-slate-800">Wazuh Cloud Agent (001)</p>
                  <p className="text-[10px] text-slate-400">DESKTOP-AG44JE8 (10.16.223.78)</p>
                </div>
              </div>
              <span className="text-[11px] font-bold text-emerald-600">CONNECTED</span>
            </div>

            <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" />
                <div>
                  <p className="font-bold text-slate-800">Suricata NIDS Engine</p>
                  <p className="text-[10px] text-slate-400">Network Interface eth0 (EVE JSON)</p>
                </div>
              </div>
              <span className="text-[11px] font-bold text-emerald-600">STREAMING</span>
            </div>

            <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <span className="w-2.5 h-2.5 rounded-full bg-blue-500" />
                <div>
                  <p className="font-bold text-slate-800">Qdrant Vector Cloud</p>
                  <p className="text-[10px] text-slate-400">AWS sa-east-1 (BGE-small-en-v1.5)</p>
                </div>
              </div>
              <span className="text-[11px] font-bold text-blue-600">TOP-K SYNCED</span>
            </div>

            <div className="p-3 rounded-xl bg-slate-50 border border-slate-200 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <span className="w-2.5 h-2.5 rounded-full bg-purple-500" />
                <div>
                  <p className="font-bold text-slate-800">LangGraph LLM Engine</p>
                  <p className="text-[10px] text-slate-400">Groq Qwen-2.5-27B + Gemini Fallback</p>
                </div>
              </div>
              <span className="text-[11px] font-bold text-purple-600">1.83s LATENCY</span>
            </div>
          </div>
        </div>

      </div>

    </div>
  );
};
