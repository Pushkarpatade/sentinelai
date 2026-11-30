import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { History, RefreshCw } from 'lucide-react';
import type { AuditLogEntry } from '../types';

import { API_BASE } from '../config';

export const AuditLogsPage: React.FC = () => {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [isLoading, setIsLoading] = useState(false);

  const fetchLogs = async () => {
    setIsLoading(true);
    try {
      const res = await axios.get(`${API_BASE}/auth/audit-logs`);
      setLogs(res.data);
    } catch (err) {
      console.error(err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchLogs();
    const interval = setInterval(fetchLogs, 5000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <div className="text-[11px] font-mono text-purple-600 font-bold uppercase tracking-wider flex items-center gap-1.5">
            <History className="w-3.5 h-3.5" />
            IMMUTABLE SECURITY AUDIT TRAIL &bull; ZERO TRUST GOVERNANCE
          </div>
          <h1 className="text-2xl font-black text-slate-900 tracking-tight mt-0.5">
            System, RBAC &amp; Geofence Audit Logs
          </h1>
          <p className="text-xs text-slate-500">
            Real-time persisted ledger tracking AES-256 vault logins, MFA verifications, geofence blocks, and SOAR quarantine actions.
          </p>
        </div>

        <button
          onClick={fetchLogs}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-200 hover:bg-slate-50 text-slate-700 text-xs font-bold font-mono transition-all shadow-sm cursor-pointer self-start md:self-center"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
          <span>Refresh Audit Trail</span>
        </button>
      </div>

      {/* Audit Log Table */}
      <div className="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden font-mono text-xs">
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
              <tr>
                <th className="py-3 px-4">Timestamp (UTC)</th>
                <th className="py-3 px-4">Actor</th>
                <th className="py-3 px-4">Role</th>
                <th className="py-3 px-4">Action Event</th>
                <th className="py-3 px-4">Target / Zone</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Audit Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-slate-700">
              {logs.map((log) => {
                const isBlocked = log.status.startsWith('BLOCKED');
                const isSuccess = log.status === 'SUCCESS';
                const statusBadge = isSuccess
                  ? 'bg-emerald-100 text-emerald-800 border-emerald-300'
                  : isBlocked
                  ? 'bg-rose-100 text-rose-800 border-rose-300 font-bold'
                  : 'bg-blue-100 text-blue-800 border-blue-300';

                return (
                  <tr key={log.id} className="hover:bg-slate-50 transition-colors">
                    <td className="py-3 px-4 text-slate-500 whitespace-nowrap text-[11px]">
                      {log.timestamp ? log.timestamp.replace('T', ' ').slice(0, 19) : ''}
                    </td>
                    <td className="py-3 px-4 font-bold text-slate-900 whitespace-nowrap">
                      {log.actor_username}
                    </td>
                    <td className="py-3 px-4">
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 font-bold">
                        {log.actor_role}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <span className="font-bold text-slate-800 text-[11px]">{log.action}</span>
                    </td>
                    <td className="py-3 px-4 text-blue-700 font-medium whitespace-nowrap">
                      {log.target}
                    </td>
                    <td className="py-3 px-4">
                      <span className={`px-2 py-0.5 rounded text-[10px] border ${statusBadge}`}>
                        {log.status}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-slate-600 font-mono text-[11px] max-w-md truncate">
                      {log.details}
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
