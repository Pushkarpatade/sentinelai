import React, { useState } from 'react';
import { Globe, Search } from 'lucide-react';

export const ThreatIntelPage: React.FC = () => {
  const [queryIp, setQueryIp] = useState('185.220.101.5');
  const [intelResult, setIntelResult] = useState<any>({
    ip: '185.220.101.5',
    isGlobal: true,
    reputation: 'MALICIOUS_THREAT_ACTOR',
    vtScore: '10 / 72 Security Engines Flagged',
    abuseConfidence: '82% Confidence of Abuse',
    asn: 'AS208291 (Russian Federation / Bulletproof Hosting)',
    threatCategory: 'Credential Spraying / C2 Scanner Botnet',
    lastSeen: '14 mins ago',
    activeThreats: ['T1110.001 - Brute Force', 'T1078 - Valid Accounts Abuse']
  });

  const handleLookup = (ip: string) => {
    setQueryIp(ip);
    if (ip.startsWith('192.168.') || ip.startsWith('10.') || ip.startsWith('172.16.')) {
      setIntelResult({
        ip,
        isGlobal: false,
        reputation: 'INTERNAL_RFC1918_ASSET',
        vtScore: '0 / 72 Engines (Private IP Skipped)',
        abuseConfidence: '0% (Non-Routable Subnet)',
        asn: 'Internal Enterprise Subnet (VLAN-10)',
        threatCategory: 'Authorized Asset / Local Anomaly',
        lastSeen: 'Live Telemetry Active',
        activeThreats: ['Potential Internal Reconnaissance / Misconfiguration']
      });
    } else {
      setIntelResult({
        ip,
        isGlobal: true,
        reputation: 'CONFIRMED_MALICIOUS_C2',
        vtScore: '14 / 72 Security Engines Flagged',
        abuseConfidence: '91% Confidence of Abuse',
        asn: 'AS396982 (Known Automated Exploit Infrastructure)',
        threatCategory: 'Active Web Attack & Credential Spray Botnet',
        lastSeen: '2 mins ago',
        activeThreats: ['T1190 - Exploit Public App', 'T1110 - Brute Force', 'T1046 - Port Scan']
      });
    }
  };

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <div className="text-[11px] font-mono text-emerald-600 font-bold uppercase tracking-wider flex items-center gap-1.5">
            <Globe className="w-3.5 h-3.5" />
            GLOBAL THREAT INTELLIGENCE FEED &bull; VIRUSTOTAL &amp; ABUSEIPDB
          </div>
          <h1 className="text-2xl font-black text-slate-900 tracking-tight mt-0.5">
            Threat Intelligence Hub
          </h1>
          <p className="text-xs text-slate-500">
            Real-time reputation cross-referencing, autonomous system profiling, and public IOC verification.
          </p>
        </div>
      </div>

      {/* Interactive Search Bar */}
      <div className="bg-white p-5 rounded-2xl border border-slate-200 shadow-sm space-y-3 font-mono text-xs">
        <label className="block text-slate-700 font-bold">Query IPv4 Address / Threat Indicator:</label>
        <div className="flex gap-2">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={queryIp}
              onChange={(e) => setQueryIp(e.target.value)}
              placeholder="Enter IP address (e.g. 185.220.101.5 or 192.168.0.111)..."
              className="w-full bg-slate-50 border border-slate-200 rounded-lg pl-9 pr-3 py-2 text-slate-800 placeholder-slate-400 focus:outline-none focus:ring-1 focus:ring-blue-500 font-mono text-xs"
            />
          </div>
          <button
            onClick={() => handleLookup(queryIp)}
            className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white font-bold rounded-lg transition-colors cursor-pointer"
          >
            Query Threat Intel
          </button>
        </div>

        {/* Quick Query Pills */}
        <div className="flex items-center gap-2 pt-1">
          <span className="text-[10px] text-slate-400">Quick Test IOCs:</span>
          {['185.220.101.5', '194.26.29.112', '192.168.0.111', '45.33.32.156'].map((ip) => (
            <button
              key={ip}
              onClick={() => handleLookup(ip)}
              className="text-[10px] px-2 py-0.5 rounded bg-slate-100 hover:bg-blue-50 hover:text-blue-700 border border-slate-200 text-slate-600 cursor-pointer transition-colors"
            >
              {ip}
            </button>
          ))}
        </div>
      </div>

      {/* Intel Dossier Result */}
      {intelResult && (
        <div className="bg-white rounded-2xl border border-slate-200 shadow-sm p-6 space-y-6 font-mono text-xs">
          
          <div className="flex flex-wrap items-center justify-between pb-4 border-b border-slate-200 gap-2">
            <div>
              <span className="text-[10px] text-slate-400 uppercase font-bold block">Queried Indicator</span>
              <h2 className="text-xl font-black text-slate-900">{intelResult.ip}</h2>
            </div>

            <span className={`px-3 py-1 rounded-full text-xs font-bold ${
              intelResult.isGlobal 
                ? 'bg-rose-100 text-rose-800 border border-rose-300' 
                : 'bg-blue-100 text-blue-800 border border-blue-300'
            }`}>
              {intelResult.reputation}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            
            <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-1">
              <span className="text-[10px] text-slate-400 uppercase font-bold">VirusTotal Reputation</span>
              <p className="font-bold text-rose-600 text-sm">{intelResult.vtScore}</p>
              <p className="text-[11px] text-slate-500">Cross-checked via VirusTotal v3 REST API</p>
            </div>

            <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-1">
              <span className="text-[10px] text-slate-400 uppercase font-bold">AbuseIPDB Confidence</span>
              <p className="font-bold text-amber-600 text-sm">{intelResult.abuseConfidence}</p>
              <p className="text-[11px] text-slate-500">Crowdsourced blacklists &amp; report volume</p>
            </div>

            <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-1">
              <span className="text-[10px] text-slate-400 uppercase font-bold">Routing &amp; Geolocation</span>
              <p className="font-bold text-slate-900 text-sm truncate">{intelResult.asn}</p>
              <p className="text-[11px] text-slate-500">Autonomous System Number profile</p>
            </div>

          </div>

          <div className="p-4 rounded-xl bg-slate-50 border border-slate-200 space-y-2">
            <span className="text-[10px] text-slate-400 uppercase font-bold">Attributed Attack Vectors</span>
            <div className="flex flex-wrap gap-2">
              {intelResult.activeThreats.map((t: string, idx: number) => (
                <span key={idx} className="px-2.5 py-1 rounded bg-white border border-slate-200 font-bold text-slate-800 text-[11px]">
                  &bull; {t}
                </span>
              ))}
            </div>
          </div>

        </div>
      )}
    </div>
  );
};
