import React from 'react';
import { Database, Radio } from 'lucide-react';

export const DataSourcesPage: React.FC = () => {
  const sources = [
    {
      name: "Wazuh Cloud Endpoint EDR",
      category: "Endpoint Telemetry",
      cluster: "1884udmsvhlz.cloud.wazuh.com",
      status: "ACTIVE",
      latency: "14 ms",
      events: "31 Ingested",
      agent: "001 (DESKTOP-AG44JE8 - 10.16.223.78)",
      health: "100% Operational"
    },
    {
      name: "Suricata Network IDS (NIDS)",
      category: "Perimeter Network Tap",
      cluster: "Promiscuous Interface eth0",
      status: "ACTIVE",
      latency: "2 ms",
      events: "623 Ingested",
      agent: "Local Sensor Node",
      health: "100% Operational"
    },
    {
      name: "Qdrant Cloud Vector Database",
      category: "RAG Knowledge Base",
      cluster: "5ce413c6-e63a-4efd-b94f-4d642b5a198c.us-east4-0.gcp.cloud.qdrant.io",
      status: "ACTIVE",
      latency: "142 ms",
      events: "5 Playbooks Indexed",
      agent: "BAAI/bge-small-en-v1.5 (384-dim)",
      health: "Cosine Threshold 0.70"
    },
    {
      name: "Groq Cloud Inference Engine",
      category: "Primary LLM",
      cluster: "api.groq.com (Qwen-2.5-27B-IT)",
      status: "ACTIVE",
      latency: "1,185 ms",
      events: "32 Triaged",
      agent: "Temperature 0.1, Structured JSON",
      health: "Online / Low Latency"
    },
    {
      name: "Google Gemini Cloud AI",
      category: "Fallback LLM",
      cluster: "generativelanguage.googleapis.com (Gemini 1.5 Pro)",
      status: "STANDBY",
      latency: "3,620 ms",
      events: "Failover Ready",
      agent: "Zero-Downtime High Capacity",
      health: "Healthy"
    },
    {
      name: "VirusTotal v3 API",
      category: "Global Threat Intelligence",
      cluster: "www.virustotal.com/api/v3",
      status: "ACTIVE",
      latency: "482 ms",
      events: "Automated Lookups",
      agent: "72 Detection Engines",
      health: "Quota Active (RFC1918 Bypass Enabled)"
    },
    {
      name: "AbuseIPDB v2 API",
      category: "IP Reputation & Abuse DB",
      cluster: "api.abuseipdb.com/api/v2",
      status: "ACTIVE",
      latency: "510 ms",
      events: "Automated Lookups",
      agent: "Confidence of Abuse Scoring",
      health: "Configured"
    },
    {
      name: "Windows Host Firewall SOAR",
      category: "Containment Actuator",
      cluster: "Kernel netsh advfirewall",
      status: "ACTIVE",
      latency: "8 ms",
      events: "18 Quarantines Enforced",
      agent: "Zero-Trust Drop Rule Engine",
      health: "Elevated"
    }
  ];

  return (
    <div className="p-4 sm:p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <div className="text-[11px] font-mono text-blue-600 font-bold uppercase tracking-wider flex items-center gap-1.5">
            <Database className="w-3.5 h-3.5" />
            TELEMETRY INGESTION ARCHITECTURE &bull; 8 CONNECTED SINKS
          </div>
          <h1 className="text-2xl font-black text-slate-900 tracking-tight mt-0.5">
            Data Sources &amp; Ingestion Pipeline
          </h1>
          <p className="text-xs text-slate-500">
            Real-time status of endpoint sensors, network taps, threat intelligence providers, vector storage, and inference models.
          </p>
        </div>
      </div>

      {/* Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 font-mono text-xs">
        {sources.map((src, idx) => (
          <div key={idx} className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <div className="w-8 h-8 rounded-lg bg-blue-50 text-blue-600 flex items-center justify-center shrink-0">
                  <Radio className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="font-bold text-slate-900 text-sm leading-none">{src.name}</h3>
                  <span className="text-[10px] text-slate-400">{src.category}</span>
                </div>
              </div>
              <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                src.status === 'ACTIVE' ? 'bg-emerald-50 text-emerald-700 border border-emerald-200' : 'bg-slate-100 text-slate-600 border border-slate-200'
              }`}>
                {src.status}
              </span>
            </div>

            <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-100 text-[11px] space-y-1">
              <div className="text-slate-500 truncate">Endpoint / Host: <strong className="text-slate-800">{src.cluster}</strong></div>
              <div className="text-slate-500 truncate">Details / Specs: <strong className="text-slate-800">{src.agent}</strong></div>
            </div>

            <div className="grid grid-cols-3 gap-2 pt-1 text-[10px]">
              <div>
                <span className="text-slate-400 block">Latency</span>
                <span className="font-bold text-slate-800">{src.latency}</span>
              </div>
              <div>
                <span className="text-slate-400 block">Volume / State</span>
                <span className="font-bold text-blue-600">{src.events}</span>
              </div>
              <div>
                <span className="text-slate-400 block">Health Rating</span>
                <span className="font-bold text-emerald-600">{src.health}</span>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
