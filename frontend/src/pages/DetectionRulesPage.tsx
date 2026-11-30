import React from 'react';
import { Sliders, BrainCircuit } from 'lucide-react';

export const DetectionRulesPage: React.FC = () => {
  const contamination = 0.05;

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <div className="text-[11px] font-mono text-blue-600 font-bold uppercase tracking-wider flex items-center gap-1.5">
            <Sliders className="w-3.5 h-3.5" />
            DETECTION ENGINEERING &bull; DUAL-LAYER TELEMETRY INSPECTION
          </div>
          <h1 className="text-2xl font-black text-slate-900 tracking-tight mt-0.5">
            Detection Rules &amp; ML Heuristics
          </h1>
          <p className="text-xs text-slate-500">
            Deterministic Wazuh/Suricata signature matching combined with Scikit-Learn IsolationForest unsupervised anomaly detection.
          </p>
        </div>
      </div>

      {/* ML Model Parameters Card */}
      <div className="bg-white p-6 rounded-2xl border border-slate-200 shadow-sm space-y-5 font-mono text-xs">
        <div className="flex items-center justify-between pb-3 border-b border-slate-100">
          <div className="flex items-center gap-2">
            <BrainCircuit className="w-5 h-5 text-purple-600" />
            <div>
              <h2 className="text-sm font-bold text-slate-900">Unsupervised IsolationForest Engine</h2>
              <p className="text-[11px] text-slate-400">Trained on live packet vectors in backend/core/ml_model.py</p>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded bg-purple-50 text-purple-700 font-bold border border-purple-200">
            MODEL ACTIVE (ONLINE)
          </span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200">
            <span className="text-[10px] text-slate-400 uppercase font-bold block">Contamination Rate</span>
            <span className="text-base font-black text-slate-900">{contamination}</span>
            <p className="text-[10px] text-slate-500 mt-0.5">Expected anomaly ratio (5%)</p>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200">
            <span className="text-[10px] text-slate-400 uppercase font-bold block">Estimator Trees</span>
            <span className="text-base font-black text-slate-900">100 Trees</span>
            <p className="text-[10px] text-slate-500 mt-0.5">Randomized isolation forest</p>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200">
            <span className="text-[10px] text-slate-400 uppercase font-bold block">Pre-Processing</span>
            <span className="text-base font-black text-blue-600">StandardScaler</span>
            <p className="text-[10px] text-slate-500 mt-0.5">Zero-mean unit variance</p>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-50 border border-slate-200">
            <span className="text-[10px] text-slate-400 uppercase font-bold block">Inference Speed</span>
            <span className="text-base font-black text-emerald-600">4.1 ms</span>
            <p className="text-[10px] text-slate-500 mt-0.5">Real-time packet evaluation</p>
          </div>
        </div>

        {/* Feature Vector Table */}
        <div className="space-y-2 pt-2">
          <span className="text-slate-700 font-bold block">Inspected Feature Vectors:</span>
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2 text-[11px]">
            <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
              <strong className="text-slate-800">1. Packet Inter-Arrival Frequency</strong>
              <p className="text-slate-500 text-[10px]">Identifies high-cadence SYN/UDP volumetric bursts</p>
            </div>
            <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
              <strong className="text-slate-800">2. Destination Port Cardinality</strong>
              <p className="text-slate-500 text-[10px]">Flags sequential/random port scanning behavior (T1046)</p>
            </div>
            <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
              <strong className="text-slate-800">3. Authentication Failure Cadence</strong>
              <p className="text-slate-500 text-[10px]">Scores repeated Windows Event 4625 login anomalies (T1110)</p>
            </div>
          </div>
        </div>
      </div>

      {/* Active Signature Rules Table */}
      <div className="bg-white rounded-2xl border border-slate-200 shadow-sm p-6 space-y-4 font-mono text-xs">
        <h2 className="text-sm font-bold text-slate-900">Active High-Priority Detection Signatures</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
              <tr>
                <th className="py-2.5 px-3">Engine</th>
                <th className="py-2.5 px-3">Rule ID</th>
                <th className="py-2.5 px-3">Signature Title</th>
                <th className="py-2.5 px-3">Target MITRE</th>
                <th className="py-2.5 px-3">Native Severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-slate-700">
              <tr>
                <td className="py-2.5 px-3 font-bold text-blue-600">Wazuh Manager</td>
                <td className="py-2.5 px-3">60155</td>
                <td className="py-2.5 px-3">Multiple Windows logon failures (Event ID 4625)</td>
                <td className="py-2.5 px-3 font-bold">T1110.001</td>
                <td className="py-2.5 px-3 text-rose-600 font-bold">Level 12 (Critical)</td>
              </tr>
              <tr>
                <td className="py-2.5 px-3 font-bold text-emerald-600">Suricata NIDS</td>
                <td className="py-2.5 px-3">2100498</td>
                <td className="py-2.5 px-3">ET SCAN Nmap SYN Stealth Port Scan Probe</td>
                <td className="py-2.5 px-3 font-bold">T1046</td>
                <td className="py-2.5 px-3 text-amber-600 font-bold">Level 8 (High)</td>
              </tr>
              <tr>
                <td className="py-2.5 px-3 font-bold text-emerald-600">Suricata NIDS</td>
                <td className="py-2.5 px-3">2000001</td>
                <td className="py-2.5 px-3">DDoS UDP Volumetric Bandwidth Saturation</td>
                <td className="py-2.5 px-3 font-bold">T1498</td>
                <td className="py-2.5 px-3 text-rose-600 font-bold">Level 12 (Critical)</td>
              </tr>
              <tr>
                <td className="py-2.5 px-3 font-bold text-purple-600">SentinelAI ML</td>
                <td className="py-2.5 px-3">ML-IF-01</td>
                <td className="py-2.5 px-3">Unsupervised Multi-Vector Outlier Anomaly</td>
                <td className="py-2.5 px-3 font-bold">TA0001 - Initial Access</td>
                <td className="py-2.5 px-3 text-rose-600 font-bold">Dynamic Score</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
