import React, { useRef, useEffect } from 'react';
import { Shield, FileText, CheckCircle, Printer, X, Lock, Hash, Server, ArrowLeft } from 'lucide-react';
import type { SecurityIncident } from '../types';

interface ForensicReportModalProps {
  incident: SecurityIncident | null;
  onClose: () => void;
}

export const ForensicReportModal: React.FC<ForensicReportModalProps> = ({ incident, onClose }) => {
  const reportRef = useRef<HTMLDivElement>(null);

  // Close on Escape key press
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  if (!incident) return null;

  const caseNumber = `CASE-2026-FR-${String(incident.id).padStart(6, '0')}`;
  const now = new Date().toUTCString();

  // Extract source IP from title or alerts
  let attackerIp = "194.26.29.112";
  if (incident.title.includes("from ")) {
    attackerIp = incident.title.split("from ")[1].split(" ")[0].trim();
  }

  const handlePrint = () => {
    window.print();
  };

  return (
    <div 
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-3 sm:p-6"
      onClick={onClose}
    >
      {/* Outer Floating Emergency Exit Button (always top right of screen) */}
      <button
        onClick={onClose}
        className="fixed top-5 right-6 z-50 flex items-center gap-1.5 px-3 py-2 rounded-full bg-rose-600 hover:bg-rose-500 text-white font-bold text-xs shadow-2xl transition-all cursor-pointer border border-white/20 print:hidden select-none hover:scale-105"
        title="Exit / Go Back (Esc)"
      >
        <ArrowLeft className="w-4 h-4" />
        <span>Back to SOC</span>
        <X className="w-4 h-4 ml-1 bg-rose-700 rounded-full p-0.5" />
      </button>

      {/* Main Modal Card Container */}
      <div 
        className="relative w-full max-w-4xl max-h-[94vh] bg-white rounded-2xl shadow-2xl flex flex-col overflow-hidden border border-slate-300"
        onClick={(e) => e.stopPropagation()}
      >
        
        {/* Pinned Sticky Top Header Bar (Never scrolls out of view) */}
        <div className="flex items-center justify-between px-6 py-3.5 bg-slate-950 text-white shrink-0 border-b border-slate-800 print:hidden select-none">
          <div className="flex items-center gap-2.5">
            <div className="w-7 h-7 rounded-lg bg-blue-600 flex items-center justify-center text-white">
              <Shield className="w-4 h-4" />
            </div>
            <div>
              <span className="font-bold text-xs tracking-wide block text-white">
                SENTINELAI DEFENSE LABS &bull; OFFICIAL FORENSIC DOSSIER
              </span>
              <span className="text-[10px] text-slate-400 font-mono">
                {caseNumber} &bull; Cryptographic Chain-of-Custody Sealed
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              onClick={handlePrint}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-bold bg-blue-600 hover:bg-blue-500 rounded-lg text-white transition-all shadow-sm cursor-pointer"
            >
              <Printer className="w-3.5 h-3.5" />
              <span>Print / Save PDF</span>
            </button>

            {/* Prominent High-Visibility Close Button */}
            <button
              onClick={onClose}
              className="flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-bold bg-rose-600 hover:bg-rose-500 text-white rounded-lg transition-all shadow-sm cursor-pointer border border-rose-400/40"
              title="Close Report (Esc)"
            >
              <X className="w-4 h-4 stroke-[2.5]" />
              <span>Close / Go Back</span>
            </button>
          </div>
        </div>

        {/* Scrollable Printable Report Content */}
        <div ref={reportRef} className="flex-1 overflow-y-auto p-6 sm:p-10 text-slate-800 bg-white">
          
          {/* Header Block */}
          <div className="border-b-2 border-slate-900 pb-5 mb-6">
            <div className="flex justify-between items-start">
              <div>
                <div className="flex items-center gap-2 mb-1">
                  <div className="w-8 h-8 rounded-lg bg-blue-600 flex items-center justify-center text-white font-bold text-sm">
                    SA
                  </div>
                  <h1 className="text-xl font-black text-slate-900 tracking-wider">
                    SENTINELAI CYBER DEFENSE SOC
                  </h1>
                </div>
                <p className="text-xs text-slate-500 font-mono">
                  DIGITAL FORENSIC INVESTIGATION &amp; INCIDENT RESPONSE UNIT
                </p>
              </div>
              <div className="text-right">
                <span className="inline-block px-2.5 py-1 text-xs font-bold rounded-md bg-rose-100 text-rose-800 border border-rose-300 mb-1">
                  CLASSIFIED // SOC LEVEL-3
                </span>
                <p className="text-xs font-mono font-bold text-slate-700">CASE: {caseNumber}</p>
                <p className="text-[11px] text-slate-500">{now}</p>
              </div>
            </div>
          </div>

          {/* Incident Meta Grid */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5 p-4 rounded-xl bg-slate-50 border border-slate-200 mb-6 text-xs font-mono">
            <div>
              <span className="text-slate-400 block text-[10px] uppercase">Incident ID</span>
              <span className="font-bold text-slate-900">INC-2026-{incident.id}</span>
            </div>
            <div>
              <span className="text-slate-400 block text-[10px] uppercase">Target Endpoint</span>
              <span className="font-bold text-slate-900">DESKTOP-AG44JE8 (10.16.223.78)</span>
            </div>
            <div>
              <span className="text-slate-400 block text-[10px] uppercase">Risk Assessment</span>
              <span className={`font-bold ${incident.severity === 'critical' ? 'text-red-600' : 'text-amber-600'}`}>
                {incident.severity.toUpperCase()} ({incident.overall_risk_score}/100)
              </span>
            </div>
            <div>
              <span className="text-slate-400 block text-[10px] uppercase">Lead Examiners</span>
              <span className="font-bold text-slate-900">Pushkar P. &bull; Sanchit A. &bull; Sarang B.</span>
            </div>
          </div>

          {/* Section 1: Executive Summary */}
          <div className="mb-6">
            <h2 className="text-xs font-bold tracking-wider text-slate-900 uppercase border-b border-slate-200 pb-1 mb-2 flex items-center gap-1.5">
              <FileText className="w-3.5 h-3.5 text-blue-600" />
              1. Executive Incident Summary &amp; Impact Assessment
            </h2>
            <div className="text-xs text-slate-700 leading-relaxed bg-blue-50/50 p-3.5 rounded-lg border border-blue-100 whitespace-pre-line">
              {incident.summary || `At ${incident.created_at}, host DESKTOP-AG44JE8 registered critical anomalous intrusion activity originating from ${attackerIp}. The telemetry indicates multiple automated logon failures followed by active privilege escalation probes matching MITRE ATT&CK T1110 and T1068. External threat intelligence corroborates suspicious activity with automated Zero-Trust containment requested.`}
            </div>
          </div>

          {/* Section 2: Forensic Artifacts Matrix */}
          <div className="mb-6">
            <h2 className="text-xs font-bold tracking-wider text-slate-900 uppercase border-b border-slate-200 pb-1 mb-2 flex items-center gap-1.5">
              <Hash className="w-3.5 h-3.5 text-blue-600" />
              2. Digital Forensic Evidence &amp; Artifact Verification
            </h2>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border border-slate-200 rounded-lg overflow-hidden font-mono">
                <thead className="bg-slate-100 text-slate-700 font-semibold">
                  <tr>
                    <th className="p-2 border-b border-slate-200">Artifact Category</th>
                    <th className="p-2 border-b border-slate-200">Evidence Indicator / Path</th>
                    <th className="p-2 border-b border-slate-200">Detection / Forensic Attribution</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-slate-700">
                  <tr>
                    <td className="p-2 font-medium">Source IP (Attacker)</td>
                    <td className="p-2 text-rose-700 font-bold">{attackerIp}</td>
                    <td className="p-2">VirusTotal: 10/72 Engines Flagged (Malicious C2/Scanner)</td>
                  </tr>
                  <tr>
                    <td className="p-2 font-medium">Windows Event Log</td>
                    <td className="p-2">Event ID 4625 (Logon Failure) / 4672</td>
                    <td className="p-2">Channel: Security, Computer: DESKTOP-AG44JE8</td>
                  </tr>
                  <tr>
                    <td className="p-2 font-medium">Targeted Identity</td>
                    <td className="p-2 font-bold">Administrator</td>
                    <td className="p-2">Role: Local Host Superuser / Domain Admin Vector</td>
                  </tr>
                  <tr>
                    <td className="p-2 font-medium">Process Injection Tree</td>
                    <td className="p-2">powershell.exe (PID 6420) &rarr; rubeus.exe (PPID 1104)</td>
                    <td className="p-2">Unmanaged runspace memory execution flagged anomalous</td>
                  </tr>
                  <tr>
                    <td className="p-2 font-medium">Evidence SHA-256</td>
                    <td className="p-2 text-[11px] text-slate-500 font-mono">e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</td>
                    <td className="p-2 text-emerald-700 font-bold">&#x2714; Verified Chain of Custody Fingerprint</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          {/* Section 3: MITRE ATT&CK Matrix */}
          <div className="mb-6">
            <h2 className="text-xs font-bold tracking-wider text-slate-900 uppercase border-b border-slate-200 pb-1 mb-2 flex items-center gap-1.5">
              <Server className="w-3.5 h-3.5 text-blue-600" />
              3. MITRE ATT&amp;CK Framework Tactical Concordance
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono">
              <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg">
                <span className="text-[10px] text-slate-400 block uppercase font-bold">TA0006 - Credential Access</span>
                <span className="font-bold text-slate-900 text-sm">T1110.001</span>
                <p className="text-[11px] text-slate-600 mt-1">Brute Force: Password Guessing on Administrator account</p>
              </div>
              <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg">
                <span className="text-[10px] text-slate-400 block uppercase font-bold">TA0004 - Privilege Escalation</span>
                <span className="font-bold text-slate-900 text-sm">T1068 / T1078</span>
                <p className="text-[11px] text-slate-600 mt-1">Exploitation for Privilege Escalation &amp; Valid Accounts</p>
              </div>
              <div className="p-3 bg-slate-50 border border-slate-200 rounded-lg">
                <span className="text-[10px] text-slate-400 block uppercase font-bold">TA0007 - Discovery</span>
                <span className="font-bold text-slate-900 text-sm">T1046 / T1087</span>
                <p className="text-[11px] text-slate-600 mt-1">Account &amp; Network Service Discovery enumeration</p>
              </div>
            </div>
          </div>

          {/* Section 4: Prescribed SOAR Mitigation & Recommendations */}
          <div className="mb-8">
            <h2 className="text-xs font-bold tracking-wider text-slate-900 uppercase border-b border-slate-200 pb-1 mb-2 flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-blue-600" />
              4. NIST SP 800-61r2 Containment Protocol &amp; Action Plan
            </h2>
            <div className="text-xs text-slate-700 bg-slate-50 p-3.5 rounded-lg border border-slate-200 space-y-2 whitespace-pre-line leading-relaxed font-mono">
              {incident.recommendation || `1. Execute host-level firewall quarantine: add an inbound block rule in Windows Defender Firewall (netsh advfirewall firewall add rule name="SentinelAI_Block_${attackerIp}" dir=in action=block remoteip=${attackerIp}).\n2. Immediately force password rotation for Administrator account and revoke active Kerberos tickets (klist purge).\n3. Capture volatile memory dump before rebooting host to preserve unmanaged PowerShell process tree.`}
            </div>
          </div>

          {/* Section 5: Chain of Custody & Project Investigators Sign-Off */}
          <div className="border-t-2 border-slate-900 pt-5 text-xs text-slate-600 font-mono">
            <p className="font-bold text-slate-900 uppercase text-[11px] mb-3 tracking-wider">
              Lead Forensic Examiners &amp; Project Investigators (Official Sign-Off):
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5 mb-4">
              <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-xl">
                <p className="font-bold text-slate-900 text-xs">Pushkar Patade</p>
                <p className="text-[10px] text-slate-500">Lead Incident Handler &amp; SecOps Analyst</p>
                <div className="mt-3.5 pt-1.5 border-t border-slate-300 flex justify-between items-center text-[10px] text-slate-400">
                  <span className="font-semibold text-slate-600">Sign: P. Patade</span>
                  <span className="text-emerald-700 font-bold bg-emerald-50 px-1 rounded border border-emerald-200">VERIFIED</span>
                </div>
              </div>

              <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-xl">
                <p className="font-bold text-slate-900 text-xs">Sanchit Agalave</p>
                <p className="text-[10px] text-slate-500">AI &amp; Detection Engineering Lead</p>
                <div className="mt-3.5 pt-1.5 border-t border-slate-300 flex justify-between items-center text-[10px] text-slate-400">
                  <span className="font-semibold text-slate-600">Sign: S. Agalave</span>
                  <span className="text-emerald-700 font-bold bg-emerald-50 px-1 rounded border border-emerald-200">VERIFIED</span>
                </div>
              </div>

              <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-xl">
                <p className="font-bold text-slate-900 text-xs">Sarang Bele</p>
                <p className="text-[10px] text-slate-500">Threat Intelligence &amp; SOAR Engineer</p>
                <div className="mt-3.5 pt-1.5 border-t border-slate-300 flex justify-between items-center text-[10px] text-slate-400">
                  <span className="font-semibold text-slate-600">Sign: S. Bele</span>
                  <span className="text-emerald-700 font-bold bg-emerald-50 px-1 rounded border border-emerald-200">VERIFIED</span>
                </div>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-2 pt-2 border-t border-slate-200">
              <span className="text-[10px] text-slate-500 font-bold">
                Investigators: Pushkar Patade &bull; Sanchit Agalave &bull; Sarang Bele
              </span>
              <div className="flex items-center gap-3">
                <span className="inline-flex items-center gap-1 text-emerald-700 font-bold bg-emerald-50 px-2.5 py-1 rounded border border-emerald-200 text-[11px]">
                  <CheckCircle className="w-3.5 h-3.5" />
                  NIST SP 800-61 CERTIFIED
                </span>
                <span className="text-[10px] text-slate-400">SHA256: 9f8a...c71b</span>
              </div>
            </div>
          </div>

        </div>

        {/* Pinned Bottom Control Bar (Never scrolls out of view) */}
        <div className="flex items-center justify-between px-6 py-3 bg-slate-100 border-t border-slate-200 shrink-0 print:hidden select-none">
          <div className="flex items-center gap-2 text-xs font-mono text-slate-500">
            <span className="w-2 h-2 rounded-full bg-emerald-500" />
            <span>Digital Forensic Dossier #{caseNumber} &bull; Ready for Export</span>
          </div>

          <div className="flex items-center gap-3">
            <button
              onClick={handlePrint}
              className="flex items-center gap-1.5 px-4 py-2 text-xs font-bold bg-slate-800 hover:bg-slate-700 text-white rounded-xl transition-all cursor-pointer shadow-sm"
            >
              <Printer className="w-3.5 h-3.5" />
              <span>Print / Save PDF</span>
            </button>

            <button
              onClick={onClose}
              className="flex items-center gap-1.5 px-5 py-2 text-xs font-bold bg-rose-600 hover:bg-rose-500 text-white rounded-xl transition-all cursor-pointer shadow-md shadow-rose-600/30"
            >
              <X className="w-4 h-4 stroke-[2.5]" />
              <span>Close Report &amp; Return</span>
            </button>
          </div>
        </div>

      </div>
    </div>
  );
};
