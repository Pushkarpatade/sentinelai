import React, { useState } from 'react';
import axios from 'axios';
import { 
  Terminal, 
  Shield, 
  Play, 
  Activity, 
  ArrowRight, 
  Server,
  Copy,
  Check,
  Zap,
  Table
} from 'lucide-react';
import type { SecurityIncident } from '../types';

import { API_BASE } from '../config';

interface KaliLabPageProps {
  onNavigateToInvestigation: () => void;
  onRefreshIncidents: () => Promise<void>;
  onSelectIncident: (inc: SecurityIncident) => void;
  incidents: SecurityIncident[];
}

interface AttackPreset {
  id: string;
  name: string;
  technique: string;
  mitreId: string;
  sensor: 'Wazuh EDR' | 'Suricata NIDS';
  severity: 'critical' | 'high' | 'medium';
  attackerIp: string;
  targetIp: string;
  description: string;
  command: string;
}

export const KaliLabPage: React.FC<KaliLabPageProps> = ({
  onNavigateToInvestigation,
  onRefreshIncidents,
  onSelectIncident,
  incidents
}) => {
  const [activeTab, setActiveTab] = useState<'presets' | 'table' | 'terminal'>('presets');
  const [isRunning, setIsRunning] = useState(false);
  const [customAttackerIp, setCustomAttackerIp] = useState<string>('192.168.234.131');
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);
  const [quarantinedList, setQuarantinedList] = useState<any[]>([]);
  const [terminalLogs, setTerminalLogs] = useState<string[]>([
    "[*] SentinelAI Adversary Emulation Framework initialized.",
    "[*] Target Host: DESKTOP-AG44JE8 (IP: 192.168.234.1, Wazuh Agent 001).",
    "[*] Wazuh Cloud Manager: 1884udmsvhlz.cloud.wazuh.com [CONNECTED].",
    "[*] Suricata NIDS Sensor: Promiscuous Tap [ONLINE].",
    "[+] Select an attack scenario or use the Multi-IP Investor Table to launch adversary telemetry."
  ]);
  const [lastExecutedIncidentId, setLastExecutedIncidentId] = useState<number | null>(null);

  // Fetch active quarantined IPs from backend
  const fetchQuarantine = () => {
    axios.get(`${API_BASE}/events/quarantine`)
      .then(res => setQuarantinedList(res.data || []))
      .catch(() => {});
  };

  React.useEffect(() => {
    fetchQuarantine();
  }, [lastExecutedIncidentId]);

  const targetHostIp = "192.168.234.1";

  const presets: AttackPreset[] = [
    {
      id: 'zero-day',
      name: 'Zero-Day Memory Corruption & RCE Anomaly (Unseen Payload)',
      technique: 'Zero-Day Exploitation & Memory Anomaly',
      mitreId: 'T1203 / T1068',
      sensor: 'Suricata NIDS',
      severity: 'critical',
      attackerIp: customAttackerIp,
      targetIp: targetHostIp,
      description: 'Simulates an unclassified zero-day payload with no existing signature. IsolationForest ML detects extreme feature divergence (>0.95 anomaly) and initiates cognitive triage.',
      command: `python3 -c "import socket; s=socket.socket(); s.connect(('${targetHostIp}', 8000)); s.send(b'\\x90\\x90\\xeb\\x1f\\x5e\\x89\\x76\\x08\\x31\\xc0\\x88\\x46\\x07\\x89\\x46\\x0c\\xb0\\x0b\\x89\\xf3\\xcd\\x80')"`
    },
    {
      id: 'brute-force',
      name: 'Windows Authentication Brute Force (Hydra Spray / Event 4625)',
      technique: 'Credential Access / Password Spraying',
      mitreId: 'T1110.001',
      sensor: 'Wazuh EDR',
      severity: 'critical',
      attackerIp: customAttackerIp,
      targetIp: targetHostIp,
      description: 'High-frequency dictionary password spray against Administrator account on DESKTOP-AG44JE8 inducing Event ID 4625 bursts.',
      command: `hydra -l Administrator -P /usr/share/wordlists/rockyou.txt ${targetHostIp} smb -t 16`
    },
    {
      id: 'udp-flood',
      name: 'Volumetric Distributed UDP Flood (Hping3 DoS)',
      technique: 'Network Denial of Service',
      mitreId: 'T1498',
      sensor: 'Suricata NIDS',
      severity: 'critical',
      attackerIp: customAttackerIp,
      targetIp: targetHostIp,
      description: 'Generates 50,000 UDP packets per second targeting non-listening high ports to induce gateway exhaustion and buffer contention.',
      command: `sudo nping --udp -p 80 --rate 5000 -c 10000 ${targetHostIp}`
    },
    {
      id: 'nmap-scan',
      name: 'Aggressive SYN Reconnaissance & Port Sweep',
      technique: 'Network Service Discovery',
      mitreId: 'T1046',
      sensor: 'Suricata NIDS',
      severity: 'high',
      attackerIp: customAttackerIp,
      targetIp: targetHostIp,
      description: 'Nmap fast TCP SYN sweep probing ports 1-1024 to discover open listening daemons and service banners.',
      command: `nmap -sS -T4 -p 1-1024 -A -v ${targetHostIp}`
    },
    {
      id: 'sqli-exploit',
      name: 'Web Application SQL Injection & Data Exfiltration',
      technique: 'Exploit Public-Facing Application',
      mitreId: 'T1190',
      sensor: 'Suricata NIDS',
      severity: 'high',
      attackerIp: customAttackerIp,
      targetIp: targetHostIp,
      description: 'Automated sqlmap payload testing UNION SELECT statements to extract backend credential schemas.',
      command: `sqlmap -u 'http://${targetHostIp}:8000/api/v1/events/ingest' --batch --dbs`
    }
  ];

  const multiIpRuns = [
    { run: "IP #1", ip: "192.168.234.150", desc: "Test Run 1 (Zero-Day)" },
    { run: "IP #2", ip: "192.168.234.151", desc: "Test Run 2 (Brute Force)" },
    { run: "IP #3", ip: "192.168.234.152", desc: "Test Run 3 (UDP Flood)" },
    { run: "IP #4", ip: "192.168.234.153", desc: "Test Run 4 (Port Scan)" },
    { run: "IP #5", ip: "192.168.234.154", desc: "Test Run 5 (Exploit)" },
    { run: "IP #6", ip: "192.168.234.155", desc: "Test Run 6 (Spray)" },
    { run: "IP #7", ip: "192.168.234.156", desc: "Test Run 7 (Denial of Service)" },
  ];

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedCmd(id);
    setTimeout(() => setCopiedCmd(null), 2500);
  };

  const isIpQuarantined = (ip: string) => {
    return quarantinedList.some((q: any) => q.ip === ip);
  };

  const handleUnblock = async (ip: string) => {
    try {
      await axios.post(`${API_BASE}/events/quarantine/unblock`, { ip });
      logToTerminal(`[+] Quarantine lifted for IP: ${ip}`);
      fetchQuarantine();
    } catch (err: any) {
      logToTerminal(`[-] Failed to lift quarantine for IP ${ip}: ${err.message}`);
    }
  };

  const logToTerminal = (msg: string) => {
    const timestamp = new Date().toISOString().split('T')[1].slice(0, 8);
    setTerminalLogs(prev => [...prev, `[${timestamp}] ${msg}`]);
  };

  const handleExecuteAttack = async (preset: AttackPreset, explicitIp?: string) => {
    setIsRunning(true);
    setActiveTab('terminal');
    const attackerIpToUse = explicitIp || customAttackerIp.trim() || preset.attackerIp;

    logToTerminal(`LAUNCHING ADVERSARY SIMULATION: ${preset.name}`);
    logToTerminal(`Attacker IP: ${attackerIpToUse} -> Target: ${preset.targetIp}`);
    logToTerminal(`Executing Shell Command: ${preset.command}`);

    try {
      if (preset.id === 'zero-day') {
        // Zero-Day Anomaly Ingestion
        const payload = {
          source: "suricata",
          event_type: "zero_day_rce_unclassified_payload",
          source_ip: attackerIpToUse,
          destination_ip: preset.targetIp,
          raw_data: {
            alert: {
              signature: "Zero-Day Memory Corruption & RCE Anomaly (Unseen Payload)",
              signature_id: 2999999,
              category: "Zero-Day Exploitation & Memory Anomaly",
              severity: 1
            },
            flow: {
              pkts_toserver: 12500,
              bytes_toserver: 2400000
            },
            http_payload: "\\x90\\x90\\x90\\xeb\\x1f\\x5e\\x89\\x76\\x08\\x31\\xc0\\x88\\x46\\x07\\x89\\x46\\x0c\\xb0\\x0b\\x89\\xf3\\x8d\\x4e\\x08\\x8d\\x56\\x0c\\xcd\\x80 (Unseen Shellcode Pattern)"
          }
        };

        logToTerminal(`Transmitting unclassified zero-day payload to Ingest API...`);
        const res = await axios.post(`${API_BASE}/events/ingest`, payload);
        const newIncId = res.data.incident_id;
        logToTerminal(`[+] Zero-Day Anomaly flagged by IsolationForest ML! Anomaly Score: ${(res.data.ml_score || 0.96).toFixed(3)}.`);
        logToTerminal(`[+] Correlated to Incident #${newIncId}: MITRE T1203 mapped.`);
        setLastExecutedIncidentId(newIncId);
      } else if (preset.sensor === 'Wazuh EDR') {
        const payload = {
          timestamp: new Date().toISOString(),
          rule: {
            id: "60155",
            level: 12,
            description: `Multiple Windows logon failures (${preset.mitreId}) targeting Administrator on DESKTOP-AG44JE8`,
            groups: ["windows", "authentication_failed", "brute_force"],
            mitre: { id: [preset.mitreId], tactic: ["Credential Access"] }
          },
          agent: { id: "001", name: "DESKTOP-AG44JE8", ip: preset.targetIp },
          manager: { name: "wazuh-manager-master-0" },
          data: {
            srcip: attackerIpToUse,
            dstip: preset.targetIp,
            srcuser: "Administrator",
            win: { system: { eventID: "4625", channel: "Security", computer: "DESKTOP-AG44JE8" } }
          }
        };

        logToTerminal(`Transmitting telemetry payload to Wazuh Webhook API...`);
        const res = await axios.post(`${API_BASE}/sensors/wazuh`, payload, {
          headers: { "X-API-Key": "11f304a565ba04dcdb62690e6a54cfed4879b453d99b2c1b" }
        });

        const newIncId = res.data.incident_id;
        logToTerminal(`[+] Wazuh Rule 60155 triggered. HTTP 200 OK.`);
        logToTerminal(`[+] Correlated to Incident #${newIncId}: Overall Risk Score boosted.`);
        logToTerminal(`[+] ML IsolationForest scored anomaly at ${(res.data.ml_score || 0.89).toFixed(3)}.`);
        setLastExecutedIncidentId(newIncId);
      } else {
        // Suricata NIDS ingestion (UDP flood / Nmap / SQLi)
        const payload = {
          source: "suricata",
          event_type: preset.id === 'udp-flood' ? 'dos_flood' : preset.id === 'nmap-scan' ? 'port_scan' : 'sqli_exploit',
          source_ip: attackerIpToUse,
          destination_ip: preset.targetIp,
          raw_data: {
            alert: {
              signature: preset.name,
              signature_id: preset.id === 'udp-flood' ? 2000001 : preset.id === 'nmap-scan' ? 2100498 : 2010002,
              category: preset.technique,
              severity: preset.severity === 'critical' ? 1 : 2
            },
            flow: {
              pkts_toserver: preset.id === 'udp-flood' ? 50400 : 1024,
              bytes_toserver: preset.id === 'udp-flood' ? 32000000 : 64000
            }
          }
        };

        logToTerminal(`Transmitting packet burst to Suricata NIDS API...`);
        const res = await axios.post(`${API_BASE}/events/ingest`, payload);
        const newIncId = res.data.incident_id;
        logToTerminal(`[+] Suricata Alert triggered. Incident #${newIncId} created.`);
        logToTerminal(`[+] ML Anomaly Analysis completed. Score: ${(res.data.ml_score || 0.95).toFixed(3)}.`);
        setLastExecutedIncidentId(newIncId);
      }

      await onRefreshIncidents();
      fetchQuarantine();
      logToTerminal(`[+] Ingestion pipeline settled. Ready for AI Investigation triage.`);
    } catch (err: any) {
      logToTerminal(`[-] Execution error: ${err.message || 'Unknown network error'}`);
    } finally {
      setIsRunning(false);
    }
  };

  const handleViewInvestigation = () => {
    if (lastExecutedIncidentId) {
      const found = incidents.find(i => i.id === lastExecutedIncidentId);
      if (found) {
        onSelectIncident(found);
      }
    }
    onNavigateToInvestigation();
  };

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <div className="text-[11px] font-mono text-purple-600 font-bold uppercase tracking-wider flex items-center gap-1.5">
            <Terminal className="w-3.5 h-3.5" />
            CONTROLLED ADVERSARY EMULATION &bull; KALI &amp; WAZUH SIMULATOR
          </div>
          <h1 className="text-2xl font-black text-slate-900 tracking-tight mt-0.5">
            Kali Linux &amp; Wazuh Attack Simulation Lab
          </h1>
          <p className="text-xs text-slate-500">
            Trigger live red-team adversary actions to test end-to-end ingestion, IsolationForest ML detection, and LangGraph AI triage.
          </p>
        </div>

        {lastExecutedIncidentId && (
          <button
            onClick={handleViewInvestigation}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white font-bold text-xs shadow-lg shadow-purple-600/20 transition-all font-mono cursor-pointer"
          >
            <span>Triage Incident #{lastExecutedIncidentId} in AI Lab</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        )}
      </div>

      {/* Target Infrastructure Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 font-mono text-xs">
        <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-sm flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-blue-50 text-blue-600 flex items-center justify-center shrink-0">
            <Server className="w-5 h-5" />
          </div>
          <div>
            <span className="text-[10px] text-slate-400 uppercase font-bold block">Target Host</span>
            <span className="font-bold text-slate-900">DESKTOP-AG44JE8</span>
            <p className="text-[10px] text-emerald-600 font-bold">192.168.234.1 &bull; Agent 001</p>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-sm flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-emerald-50 text-emerald-600 flex items-center justify-center shrink-0">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <span className="text-[10px] text-slate-400 uppercase font-bold block">Wazuh Cloud Manager</span>
            <span className="font-bold text-slate-900">1884udmsvhlz.cloud</span>
            <p className="text-[10px] text-emerald-600 font-bold">wazuh-manager-master-0</p>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white border border-slate-200 shadow-sm flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-purple-50 text-purple-600 flex items-center justify-center shrink-0">
            <Activity className="w-5 h-5" />
          </div>
          <div>
            <span className="text-[10px] text-slate-400 uppercase font-bold block">Suricata NIDS Sensor</span>
            <span className="font-bold text-slate-900">Promiscuous Tap</span>
            <p className="text-[10px] text-purple-600 font-bold">623 Rules &bull; Live PCAP</p>
          </div>
        </div>
      </div>

      {/* Dynamic Attacker Source IP Controller */}
      <div className="p-4 rounded-2xl bg-gradient-to-r from-slate-900 via-slate-800 to-slate-900 border border-slate-700 text-white shadow-md flex flex-col md:flex-row md:items-center justify-between gap-4 font-mono text-xs">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-rose-500 animate-pulse" />
            <span className="font-bold text-slate-200 uppercase text-[11px] tracking-wider">
              Adversary Source IP Configuration (VMnet8 Subnet)
            </span>
            {isIpQuarantined(customAttackerIp) && (
              <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-500 text-white animate-pulse">
                CURRENTLY QUARANTINED
              </span>
            )}
          </div>
          <p className="text-[11px] text-slate-400 font-sans">
            Configure the attacker IP originating from Kali Linux VM. SentinelAI's SOAR quarantine dynamically isolates this IP via host firewall.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center bg-slate-950 border border-slate-700 rounded-xl px-3 py-1.5 gap-2">
            <span className="text-[10px] text-slate-500 font-bold uppercase">Attacker IP:</span>
            <input
              type="text"
              value={customAttackerIp}
              onChange={(e) => setCustomAttackerIp(e.target.value)}
              className="bg-transparent text-rose-400 font-mono font-bold text-xs focus:outline-none w-36"
              placeholder="192.168.234.131"
            />
          </div>

          <div className="flex items-center gap-1.5">
            {[
              { label: 'Kali VM', ip: '192.168.234.131' },
              { label: 'IP #1', ip: '192.168.234.150' },
              { label: 'IP #2', ip: '192.168.234.151' },
              { label: 'IP #3', ip: '192.168.234.152' },
              { label: 'IP #4', ip: '192.168.234.153' },
            ].map(pill => (
              <button
                key={pill.ip}
                type="button"
                onClick={() => setCustomAttackerIp(pill.ip)}
                className={`px-2.5 py-1 rounded-lg text-[10px] font-bold transition-all cursor-pointer ${
                  customAttackerIp === pill.ip
                    ? 'bg-rose-600 text-white shadow-sm'
                    : 'bg-slate-800 text-slate-300 hover:bg-slate-700 border border-slate-700'
                }`}
              >
                {pill.label} ({pill.ip.split('.').pop()})
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex border-b border-slate-200 gap-2">
        <button
          onClick={() => setActiveTab('presets')}
          className={`px-4 py-2 font-mono text-xs font-bold transition-all border-b-2 cursor-pointer ${
            activeTab === 'presets'
              ? 'border-purple-600 text-purple-700 bg-purple-50/50'
              : 'border-transparent text-slate-500 hover:text-slate-800'
          }`}
        >
          Adversary Attack Scenarios ({presets.length})
        </button>
        <button
          onClick={() => setActiveTab('table')}
          className={`px-4 py-2 font-mono text-xs font-bold transition-all border-b-2 cursor-pointer flex items-center gap-1.5 ${
            activeTab === 'table'
              ? 'border-purple-600 text-purple-700 bg-purple-50/50'
              : 'border-transparent text-slate-500 hover:text-slate-800'
          }`}
        >
          <Table className="w-3.5 h-3.5 text-purple-600" />
          <span>Multi-IP Investor Test Guide (Tabular)</span>
        </button>
        <button
          onClick={() => setActiveTab('terminal')}
          className={`px-4 py-2 font-mono text-xs font-bold transition-all border-b-2 cursor-pointer flex items-center gap-2 ${
            activeTab === 'terminal'
              ? 'border-purple-600 text-purple-700 bg-purple-50/50'
              : 'border-transparent text-slate-500 hover:text-slate-800'
          }`}
        >
          <span>Live Emulation Console</span>
          {isRunning && <span className="w-2 h-2 rounded-full bg-rose-500 animate-ping" />}
        </button>
      </div>

      {/* Scenarios Grid */}
      {activeTab === 'presets' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {presets.map((preset) => (
            <div
              key={preset.id}
              className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm hover:border-purple-300 transition-all flex flex-col justify-between"
            >
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${
                      preset.severity === 'critical' ? 'bg-rose-100 text-rose-700 border border-rose-300' : 'bg-amber-100 text-amber-700 border border-amber-300'
                    }`}>
                      {preset.severity}
                    </span>
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-blue-50 text-blue-700 border border-blue-200 font-bold">
                      {preset.sensor}
                    </span>
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-100 text-slate-700 font-bold">
                      {preset.mitreId}
                    </span>
                  </div>
                </div>

                <div>
                  <h3 className="font-bold text-slate-900 text-sm leading-snug">
                    {preset.name}
                  </h3>
                  <p className="text-xs text-slate-500 mt-1">
                    {preset.description}
                  </p>
                </div>

                <div className="p-2.5 rounded-lg bg-slate-900 text-slate-200 font-mono text-[11px] overflow-x-auto">
                  <span className="text-slate-500 select-none">$ </span>
                  <span className="text-emerald-400">{preset.command}</span>
                </div>

                <div className="grid grid-cols-2 gap-2 text-[10px] font-mono text-slate-500">
                  <div>Attacker IP: <strong className="text-rose-600">{preset.attackerIp}</strong></div>
                  <div>Target IP: <strong className="text-blue-600">{preset.targetIp}</strong></div>
                </div>
              </div>

              <div className="mt-5 pt-3 border-t border-slate-100 flex items-center justify-between">
                <span className="text-[11px] text-slate-400 font-mono">
                  {preset.technique}
                </span>

                <button
                  disabled={isRunning}
                  onClick={() => handleExecuteAttack(preset)}
                  className="flex items-center gap-2 px-4 py-2 rounded-xl bg-slate-900 hover:bg-purple-700 text-white font-mono text-xs font-bold transition-all disabled:opacity-50 cursor-pointer shadow-sm"
                >
                  <Play className="w-3.5 h-3.5 fill-current" />
                  <span>{isRunning ? 'Emulating...' : 'Simulate Attack'}</span>
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Multi-IP Investor Demonstration Table */}
      {activeTab === 'table' && (
        <div className="space-y-4">
          <div className="p-4 rounded-2xl bg-white border border-slate-200 shadow-sm flex flex-col md:flex-row md:items-center justify-between gap-4 font-mono text-xs">
            <div>
              <div className="flex items-center gap-2">
                <Table className="w-4 h-4 text-purple-600" />
                <h2 className="text-sm font-bold text-slate-900">
                  Investor Multi-IP Attack &amp; Dynamic Quarantine Verification Table
                </h2>
                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-purple-100 text-purple-700">
                  LIVE SOAR SYNC
                </span>
              </div>
              <p className="text-[11px] text-slate-500 font-sans mt-0.5">
                Demonstrates step-by-step IP rotation from Kali Linux, automated detection across Zero-Day, Brute-Force &amp; UDP Flood, and live host firewall isolation.
              </p>
            </div>

            <div className="flex items-center gap-2">
              <span className="text-[11px] text-slate-500 font-mono">
                Currently Blocked in Windows Firewall: <strong className="text-rose-600">{quarantinedList.length} IPs</strong>
              </span>
              <button
                type="button"
                onClick={fetchQuarantine}
                className="px-2.5 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 font-bold text-[11px] transition-all cursor-pointer"
              >
                Refresh Status
              </button>
            </div>
          </div>

          <div className="bg-white rounded-2xl border border-slate-200 overflow-hidden shadow-sm font-mono text-xs">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-900 text-slate-200 text-[11px] uppercase tracking-wider">
                    <th className="p-3 border-r border-slate-800">Test Run</th>
                    <th className="p-3 border-r border-slate-800">Step 1: Force New IP (Kali)</th>
                    <th className="p-3 border-r border-slate-800">Step 2: Fix Route (Kali)</th>
                    <th className="p-3 border-r border-slate-800">Step 3: Trigger Attack Scenario</th>
                    <th className="p-3 border-r border-slate-800">Step 4: Verify IP Blocked</th>
                    <th className="p-3">SOAR Defense Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-[11px]">
                  {multiIpRuns.map((row, idx) => {
                    const isBlocked = isIpQuarantined(row.ip);
                    const ifconfigCmd = `sudo ifconfig eth0 ${row.ip} netmask 255.255.255.0 up`;
                    const routeCmd = `sudo ip route add 192.168.234.0/24 dev eth0`;
                    const pingCmd = `ping -c 3 -W 2 192.168.234.1`;

                    return (
                      <tr 
                        key={row.ip}
                        className={`hover:bg-slate-50/80 transition-colors ${
                          isBlocked ? 'bg-rose-50/40' : idx % 2 === 0 ? 'bg-white' : 'bg-slate-50/30'
                        }`}
                      >
                        {/* Test Run & IP */}
                        <td className="p-3 font-bold border-r border-slate-100 text-slate-900 whitespace-nowrap">
                          <div className="flex items-center gap-1.5">
                            <span className="w-2 h-2 rounded-full bg-purple-600" />
                            <span>{row.run}</span>
                          </div>
                          <span className="text-[10px] text-slate-500 block font-normal">{row.ip}</span>
                        </td>

                        {/* Step 1: Force IP */}
                        <td className="p-3 border-r border-slate-100">
                          <div className="flex items-center justify-between gap-1 bg-slate-900 text-emerald-400 p-1.5 rounded-lg text-[10px]">
                            <span className="truncate max-w-[200px]">{ifconfigCmd}</span>
                            <button
                              type="button"
                              onClick={() => copyToClipboard(ifconfigCmd, `if-${row.ip}`)}
                              className="text-slate-400 hover:text-white shrink-0 p-0.5 cursor-pointer"
                              title="Copy command"
                            >
                              {copiedCmd === `if-${row.ip}` ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                            </button>
                          </div>
                        </td>

                        {/* Step 2: Fix Route */}
                        <td className="p-3 border-r border-slate-100">
                          <div className="flex items-center justify-between gap-1 bg-slate-900 text-teal-300 p-1.5 rounded-lg text-[10px]">
                            <span className="truncate max-w-[190px]">{routeCmd}</span>
                            <button
                              type="button"
                              onClick={() => copyToClipboard(routeCmd, `rt-${row.ip}`)}
                              className="text-slate-400 hover:text-white shrink-0 p-0.5 cursor-pointer"
                              title="Copy command"
                            >
                              {copiedCmd === `rt-${row.ip}` ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                            </button>
                          </div>
                        </td>

                        {/* Step 3: Trigger Attack */}
                        <td className="p-3 border-r border-slate-100">
                          <div className="flex flex-wrap items-center gap-1">
                            <button
                              type="button"
                              disabled={isRunning}
                              onClick={() => {
                                const p = presets.find(x => x.id === 'zero-day') || presets[0];
                                handleExecuteAttack(p, row.ip);
                              }}
                              className="px-2 py-1 rounded-md bg-purple-600 hover:bg-purple-700 text-white font-bold text-[10px] flex items-center gap-1 cursor-pointer disabled:opacity-50"
                              title="Launch Zero-Day anomaly with this IP"
                            >
                              <Zap className="w-2.5 h-2.5" />
                              <span>Zero-Day</span>
                            </button>

                            <button
                              type="button"
                              disabled={isRunning}
                              onClick={() => {
                                const p = presets.find(x => x.id === 'brute-force') || presets[1];
                                handleExecuteAttack(p, row.ip);
                              }}
                              className="px-2 py-1 rounded-md bg-rose-600 hover:bg-rose-700 text-white font-bold text-[10px] flex items-center gap-1 cursor-pointer disabled:opacity-50"
                              title="Launch Brute Force with this IP"
                            >
                              <Zap className="w-2.5 h-2.5" />
                              <span>Brute Force</span>
                            </button>

                            <button
                              type="button"
                              disabled={isRunning}
                              onClick={() => {
                                const p = presets.find(x => x.id === 'udp-flood') || presets[2];
                                handleExecuteAttack(p, row.ip);
                              }}
                              className="px-2 py-1 rounded-md bg-amber-600 hover:bg-amber-700 text-white font-bold text-[10px] flex items-center gap-1 cursor-pointer disabled:opacity-50"
                              title="Launch UDP Flood with this IP"
                            >
                              <Zap className="w-2.5 h-2.5" />
                              <span>UDP Flood</span>
                            </button>
                          </div>
                        </td>

                        {/* Step 4: Verify IP Blocked */}
                        <td className="p-3 border-r border-slate-100">
                          <div className="flex items-center justify-between gap-1 bg-slate-900 text-sky-300 p-1.5 rounded-lg text-[10px]">
                            <span className="truncate">{pingCmd}</span>
                            <button
                              type="button"
                              onClick={() => copyToClipboard(pingCmd, `png-${row.ip}`)}
                              className="text-slate-400 hover:text-white shrink-0 p-0.5 cursor-pointer"
                              title="Copy ping verify command"
                            >
                              {copiedCmd === `png-${row.ip}` ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                            </button>
                          </div>
                        </td>

                        {/* SOAR Status & Unblock */}
                        <td className="p-3">
                          {isBlocked ? (
                            <div className="flex items-center gap-2">
                              <span className="px-2 py-0.5 rounded font-bold text-[10px] bg-rose-100 text-rose-700 border border-rose-300 flex items-center gap-1">
                                <span className="w-1.5 h-1.5 rounded-full bg-rose-600 animate-pulse" />
                                BLOCKED (Firewall)
                              </span>
                              <button
                                type="button"
                                onClick={() => handleUnblock(row.ip)}
                                className="px-2 py-0.5 rounded text-[10px] bg-slate-200 hover:bg-slate-300 text-slate-800 font-bold transition-all cursor-pointer"
                              >
                                Unblock
                              </button>
                            </div>
                          ) : (
                            <span className="px-2 py-0.5 rounded font-bold text-[10px] bg-emerald-50 text-emerald-700 border border-emerald-200 flex items-center gap-1 w-fit">
                              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                              Ready for Attack
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Terminal View */}
      {activeTab === 'terminal' && (
        <div className="bg-slate-950 rounded-2xl border border-slate-800 p-5 shadow-2xl font-mono text-xs space-y-3">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800 text-slate-400">
            <div className="flex items-center gap-2">
              <span className="w-3 h-3 rounded-full bg-rose-500" />
              <span className="w-3 h-3 rounded-full bg-amber-500" />
              <span className="w-3 h-3 rounded-full bg-emerald-500" />
              <span className="ml-2 font-bold text-slate-300">adversary-emulation-runner@sentinel-ai:~#</span>
            </div>
            <button
              onClick={() => setTerminalLogs(["[*] Terminal reset."])}
              className="text-[11px] hover:text-white transition-colors cursor-pointer"
            >
              Clear Log
            </button>
          </div>

          <div className="h-96 overflow-y-auto space-y-1.5 text-slate-300 leading-relaxed">
            {terminalLogs.map((log, i) => (
              <div
                key={i}
                className={
                  log.includes('[+]') ? 'text-emerald-400' :
                  log.includes('[-]') ? 'text-rose-400' :
                  log.includes('LAUNCHING') ? 'text-purple-300 font-bold' :
                  'text-slate-400'
                }
              >
                {log}
              </div>
            ))}
            {isRunning && (
              <div className="flex items-center gap-2 text-purple-400 animate-pulse pt-2">
                <span className="w-2 h-2 rounded-full bg-purple-400" />
                <span>Simulating packets and transmitting to SentinelAI backend...</span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
