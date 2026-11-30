import React from 'react';
import { FileText, Download, Printer } from 'lucide-react';
import type { SecurityIncident } from '../types';

interface ReportsArchivePageProps {
  incidents: SecurityIncident[];
  onSelectIncident: (inc: SecurityIncident) => void;
  onOpenReportModal: () => void;
}

export const ReportsArchivePage: React.FC<ReportsArchivePageProps> = ({
  incidents,
  onSelectIncident,
  onOpenReportModal
}) => {
  const investigated = incidents.filter(i => i.summary || i.recommendation);

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <div className="text-[11px] font-mono text-blue-600 font-bold uppercase tracking-wider flex items-center gap-1.5">
            <FileText className="w-3.5 h-3.5" />
            DIGITAL FORENSICS &amp; INCIDENT RESPONSE (DFIR) &bull; OFFICIAL DOSSIER ARCHIVE
          </div>
          <h1 className="text-2xl font-black text-slate-900 tracking-tight mt-0.5">
            Forensic Reports &amp; Evidence Dossiers
          </h1>
          <p className="text-xs text-slate-500">
            Cryptographically sealed, audit-grade DFIR reports with SHA-256 integrity verification, chain-of-custody, and MITRE ATT&amp;CK mappings.
          </p>
        </div>
      </div>

      {/* IEEE Experimental Evaluation Download Banner */}
      <div className="bg-gradient-to-r from-slate-900 to-indigo-950 text-white rounded-2xl p-6 shadow-xl border border-indigo-900/50 flex flex-col md:flex-row md:items-center justify-between gap-4 font-mono">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-indigo-500/20 text-indigo-300 border border-indigo-400/30">
              IEEE PAPER ARTIFACT
            </span>
            <span className="text-xs text-slate-400">experimental_metrics.json &bull; fig1_architecture.svg</span>
          </div>
          <h2 className="text-lg font-black tracking-tight text-white">
            SentinelAI Controlled Experimental Results &amp; Ablation Suite
          </h2>
          <p className="text-xs text-slate-300 font-sans">
            Exported evaluation logs over 32 controlled ablation incidents (T1046, T1498, T1110, T1190) and latency benchmarks.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <a
            href="/experimental_metrics.json"
            download
            className="flex items-center gap-1.5 px-4 py-2 rounded-xl bg-white/10 hover:bg-white/20 text-white text-xs font-bold transition-all border border-white/10"
          >
            <Download className="w-4 h-4" />
            <span>Metrics JSON</span>
          </a>
          <a
            href="/incidents_evaluation.csv"
            download
            className="flex items-center gap-1.5 px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-bold transition-all shadow-md shadow-indigo-600/30"
          >
            <Download className="w-4 h-4" />
            <span>Evaluation CSV</span>
          </a>
        </div>
      </div>

      {/* Forensic Reports Table */}
      <div className="bg-white rounded-2xl border border-slate-200 shadow-sm overflow-hidden font-mono text-xs">
        <div className="p-4 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
          <h3 className="font-bold text-slate-900 text-sm">
            Investigated Incident Dossiers ({investigated.length} Seated)
          </h3>
          <span className="text-slate-500 text-[11px]">Click "Generate Official Report" for printable DFIR view</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
              <tr>
                <th className="py-3 px-4">Case Docket</th>
                <th className="py-3 px-4">Severity</th>
                <th className="py-3 px-4">Incident Title</th>
                <th className="py-3 px-4">Lead Analyst</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-slate-700">
              {investigated.map((inc) => (
                <tr key={inc.id} className="hover:bg-slate-50 transition-colors">
                  <td className="py-3 px-4 font-bold text-slate-900">
                    CASE-2026-FR-000{inc.id}
                  </td>
                  <td className="py-3 px-4">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                      inc.severity === 'critical' ? 'bg-rose-100 text-rose-700 border border-rose-300' : 'bg-amber-100 text-amber-700 border border-amber-300'
                    }`}>
                      {inc.severity}
                    </span>
                  </td>
                  <td className="py-3 px-4 font-sans font-medium text-slate-900 max-w-xs truncate">
                    {inc.title}
                  </td>
                  <td className="py-3 px-4 text-slate-600 font-medium">
                    Pushkar, Sanchit, Sarang
                  </td>
                  <td className="py-3 px-4">
                    <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-100 text-emerald-800 border border-emerald-300">
                      FORENSIC COMPLETE
                    </span>
                  </td>
                  <td className="py-3 px-4 text-right">
                    <button
                      onClick={() => {
                        onSelectIncident(inc);
                        onOpenReportModal();
                      }}
                      className="px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-bold text-[11px] transition-colors inline-flex items-center gap-1.5 cursor-pointer shadow-sm"
                    >
                      <Printer className="w-3.5 h-3.5" />
                      <span>Print DFIR Dossier</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
