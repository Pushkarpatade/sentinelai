import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { Lock, Unlock, CheckCircle, RefreshCw } from 'lucide-react';
import type { QuarantinedHost } from '../types';

import { API_BASE } from '../config';

export const ResponseCenterPage: React.FC = () => {
  const [quarantined, setQuarantined] = useState<QuarantinedHost[]>([]);
  const [newIp, setNewIp] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');

  useEffect(() => {
    fetchQuarantine();
  }, []);

  const fetchQuarantine = async () => {
    try {
      const res = await axios.get(`${API_BASE}/events/quarantine`);
      setQuarantined(res.data);
    } catch (e) {
      console.error(e);
    }
  };

  const handleUnblock = async (ip: string) => {
    setIsLoading(true);
    try {
      await axios.post(`${API_BASE}/events/quarantine/unblock`, { ip });
      setStatusMsg(`Host ${ip} has been released and firewall rule removed.`);
      await fetchQuarantine();
    } catch (e) {
      console.error(e);
      setStatusMsg(`Failed to unblock ${ip}.`);
    } finally {
      setIsLoading(false);
      setTimeout(() => setStatusMsg(''), 4000);
    }
  };

  const handleManualBlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newIp.trim()) return;
    setIsLoading(true);
    try {
      // Create a test alert with that IP to trigger quarantine
      const payload = {
        timestamp: new Date().toISOString(),
        rule: {
          id: "99999",
          level: 12,
          description: `Manual SOC quarantine enforced on ${newIp}`,
          groups: ["manual_containment"],
          mitre: { id: ["T1078"], tactic: ["Defense"] }
        },
        agent: { id: "001", name: "DESKTOP-AG44JE8", ip: "10.16.223.78" },
        data: { srcip: newIp, dstip: "10.16.223.78" }
      };

      const res = await axios.post(`${API_BASE}/sensors/wazuh`, payload, {
        headers: { "X-API-Key": "11f304a565ba04dcdb62690e6a54cfed4879b453d99b2c1b" }
      });
      const incId = res.data.incident_id;
      await axios.post(`${API_BASE}/events/incidents/${incId}/execute_response`);
      
      setStatusMsg(`Success: Host ${newIp} quarantined via Windows Firewall.`);
      setNewIp('');
      await fetchQuarantine();
    } catch (err) {
      console.error(err);
      setStatusMsg(`Error applying quarantine.`);
    } finally {
      setIsLoading(false);
      setTimeout(() => setStatusMsg(''), 4000);
    }
  };

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <div className="text-[11px] font-mono text-amber-600 font-bold uppercase tracking-wider flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5" />
            ZERO-TRUST SOAR &bull; HOST CONTAINMENT &amp; FIREWALL DROP GATE
          </div>
          <h1 className="text-2xl font-black text-slate-900 tracking-tight mt-0.5">
            SOAR Response Center
          </h1>
          <p className="text-xs text-slate-500">
            Real-time control over Windows Advanced Firewall (<code className="font-mono text-slate-700">netsh advfirewall</code>) kernel block rules and Zero-Trust isolation.
          </p>
        </div>

        <button
          onClick={fetchQuarantine}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 text-xs font-bold font-mono transition-all shadow-sm cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh Block Table
        </button>
      </div>

      {statusMsg && (
        <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-xl text-emerald-800 text-xs font-mono font-bold flex items-center gap-2">
          <CheckCircle className="w-4 h-4 text-emerald-600" />
          {statusMsg}
        </div>
      )}

      {/* Manual Isolation Form */}
      <div className="bg-white p-5 rounded-2xl border border-slate-200 shadow-sm space-y-3 font-mono text-xs">
        <h2 className="text-sm font-bold text-slate-900">Immediate Threat Isolation Dispatcher</h2>
        <form onSubmit={handleManualBlock} className="flex gap-2">
          <input
            type="text"
            value={newIp}
            onChange={(e) => setNewIp(e.target.value)}
            placeholder="Enter hostile IPv4 to enforce immediate Windows Firewall DROP rule..."
            className="flex-1 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 text-slate-800 placeholder-slate-400 focus:outline-none focus:ring-1 focus:ring-rose-500 text-xs"
          />
          <button
            type="submit"
            disabled={!newIp.trim() || isLoading}
            className="px-4 py-2 bg-rose-600 hover:bg-rose-500 text-white font-bold rounded-lg transition-colors cursor-pointer disabled:opacity-40 flex items-center gap-1.5"
          >
            <Lock className="w-3.5 h-3.5" />
            Quarantine Host
          </button>
        </form>
      </div>

      {/* Quarantined Hosts Table */}
      <div className="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden font-mono text-xs">
        <div className="p-4 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-bold text-slate-900">Active Quarantined Hosts ({quarantined.length})</h2>
          <span className="text-[10px] text-slate-400">Kernel Firewall Block Active</span>
        </div>

        {quarantined.length === 0 ? (
          <div className="p-8 text-center text-slate-400">
            No hosts currently under quarantine isolation.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="py-3 px-4">Isolated IP</th>
                  <th className="py-3 px-4">Windows Firewall Rule Name</th>
                  <th className="py-3 px-4">Isolation Reason &amp; Case</th>
                  <th className="py-3 px-4">Enforced At</th>
                  <th className="py-3 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-slate-700">
                {quarantined.map((item, idx) => (
                  <tr key={idx} className="hover:bg-slate-50/80">
                    <td className="py-3 px-4 font-bold text-rose-600">{item.ip}</td>
                    <td className="py-3 px-4 text-slate-800 font-medium">
                      <span className="px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-[11px]">
                        {item.firewall_rule || `SentinelAI_Block_${item.ip}`}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-slate-600 max-w-sm truncate">{item.reason}</td>
                    <td className="py-3 px-4 text-slate-400 text-[11px]">{item.blocked_at}</td>
                    <td className="py-3 px-4 text-right">
                      <button
                        onClick={() => handleUnblock(item.ip)}
                        disabled={isLoading}
                        className="px-3 py-1 rounded-lg bg-emerald-50 hover:bg-emerald-600 hover:text-white text-emerald-700 border border-emerald-300 font-bold transition-all text-[11px] cursor-pointer disabled:opacity-50 inline-flex items-center gap-1"
                      >
                        <Unlock className="w-3 h-3" />
                        Unblock Host
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

    </div>
  );
};
