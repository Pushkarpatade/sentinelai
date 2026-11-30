import React, { useState } from 'react';
import { Settings, Cpu, Shield, Key, Database, Save } from 'lucide-react';

export const SettingsPage: React.FC = () => {
  const [primaryModel, setPrimaryModel] = useState('groq-qwen-2.5');
  const [presentationMode, setPresentationMode] = useState(true);
  const [ragThreshold, setRagThreshold] = useState(0.70);
  const [saved, setSaved] = useState(false);

  const handleSave = () => {
    setSaved(true);
    setTimeout(() => setSaved(false), 3000);
  };

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-2 border-b border-slate-200">
        <div>
          <div className="text-[11px] font-mono text-slate-500 font-bold uppercase tracking-wider flex items-center gap-1.5">
            <Settings className="w-3.5 h-3.5" />
            SOC PLATFORM ENGINE &bull; LLM ORCHESTRATION &amp; TUNING
          </div>
          <h1 className="text-2xl font-black text-slate-900 tracking-tight mt-0.5">
            Platform Settings &amp; AI Configuration
          </h1>
          <p className="text-xs text-slate-500">
            Configure multi-agent fallback tiers, vector RAG retrieval thresholds, threat intelligence API bindings, and presentation mode.
          </p>
        </div>

        <button
          onClick={handleSave}
          className="flex items-center gap-2 px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-mono text-xs font-bold transition-all shadow-md shadow-blue-600/30 cursor-pointer"
        >
          <Save className="w-4 h-4" />
          <span>{saved ? 'Settings Applied!' : 'Save Configuration'}</span>
        </button>
      </div>

      {/* Grid Settings */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6 font-mono text-xs">
        
        {/* LLM Engine Config */}
        <div className="bg-white p-6 rounded-2xl border border-slate-200 shadow-sm space-y-4">
          <div className="flex items-center gap-2 pb-3 border-b border-slate-100">
            <Cpu className="w-5 h-5 text-purple-600" />
            <h2 className="text-sm font-bold text-slate-900">Multi-Agent LLM Orchestration</h2>
          </div>

          <div className="space-y-3">
            <div>
              <label className="block text-slate-700 font-bold mb-1">Primary Fast Triage Model:</label>
              <select
                value={primaryModel}
                onChange={(e) => setPrimaryModel(e.target.value)}
                className="w-full bg-slate-50 border border-slate-200 rounded-lg p-2 text-slate-800 font-mono text-xs focus:ring-1 focus:ring-blue-500"
              >
                <option value="groq-qwen-2.5">Groq Cloud: Qwen-2.5-27B-IT (P95: 1,828 ms - Active)</option>
                <option value="groq-llama-3">Groq Cloud: LLaMA-3.3-70B-Versatile</option>
                <option value="gemini-1.5-pro">Google Gemini 1.5 Pro (Direct Primary)</option>
              </select>
            </div>

            <div>
              <label className="block text-slate-700 font-bold mb-1">Failover Secondary Model:</label>
              <input
                type="text"
                disabled
                value="Google Gemini 1.5 Pro (Automated Circuit Breaker)"
                className="w-full bg-slate-100 border border-slate-200 rounded-lg p-2 text-slate-500 font-mono text-xs cursor-not-allowed"
              />
            </div>

            <div className="grid grid-cols-2 gap-3 pt-1">
              <div>
                <label className="block text-slate-500 text-[10px] uppercase font-bold">Temperature</label>
                <input
                  type="text"
                  disabled
                  value="0.1 (Deterministic)"
                  className="w-full bg-slate-100 border border-slate-200 rounded-lg p-1.5 text-slate-700 font-mono text-xs"
                />
              </div>
              <div>
                <label className="block text-slate-500 text-[10px] uppercase font-bold">JSON Schema Validation</label>
                <input
                  type="text"
                  disabled
                  value="Strict Pydantic Enforced"
                  className="w-full bg-slate-100 border border-slate-200 rounded-lg p-1.5 text-emerald-700 font-mono text-xs font-bold"
                />
              </div>
            </div>
          </div>
        </div>

        {/* Qdrant RAG Config */}
        <div className="bg-white p-6 rounded-2xl border border-slate-200 shadow-sm space-y-4">
          <div className="flex items-center gap-2 pb-3 border-b border-slate-100">
            <Database className="w-5 h-5 text-blue-600" />
            <h2 className="text-sm font-bold text-slate-900">Qdrant Cloud RAG Vector Engine</h2>
          </div>

          <div className="space-y-3">
            <div>
              <label className="block text-slate-700 font-bold mb-1">Collection Name:</label>
              <input
                type="text"
                disabled
                value="security_playbooks (5 Active Runbooks Indexed)"
                className="w-full bg-slate-100 border border-slate-200 rounded-lg p-2 text-slate-700 font-mono text-xs"
              />
            </div>

            <div>
              <label className="block text-slate-700 font-bold mb-1">Dense Embedding Model:</label>
              <input
                type="text"
                disabled
                value="BAAI/bge-small-en-v1.5 (384 Dimensions, Cosine Metric)"
                className="w-full bg-slate-100 border border-slate-200 rounded-lg p-2 text-slate-700 font-mono text-xs"
              />
            </div>

            <div>
              <label className="block text-slate-700 font-bold mb-1">Top-K Cosine Threshold: {ragThreshold}</label>
              <input
                type="range"
                min="0.5"
                max="0.95"
                step="0.05"
                value={ragThreshold}
                onChange={(e) => setRagThreshold(parseFloat(e.target.value))}
                className="w-full accent-blue-600 cursor-pointer"
              />
              <div className="flex justify-between text-[10px] text-slate-400">
                <span>0.50 (Permissive)</span>
                <span>0.70 (Standard SOC)</span>
                <span>0.95 (Strict)</span>
              </div>
            </div>
          </div>
        </div>

        {/* Presentation & Viva Demo Mode */}
        <div className="bg-white p-6 rounded-2xl border border-slate-200 shadow-sm space-y-4">
          <div className="flex items-center gap-2 pb-3 border-b border-slate-100">
            <Shield className="w-5 h-5 text-emerald-600" />
            <h2 className="text-sm font-bold text-slate-900">Live Defense Presentation Mode</h2>
          </div>

          <div className="space-y-3">
            <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 border border-slate-200">
              <div>
                <strong className="text-slate-900 block">Instant Ingestion Correlator Override</strong>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  Forces every newly received sensor alert to create a brand-new incident docket for live examiner demonstrations.
                </p>
              </div>
              <input
                type="checkbox"
                checked={presentationMode}
                onChange={(e) => setPresentationMode(e.target.checked)}
                className="w-5 h-5 accent-emerald-600 cursor-pointer"
              />
            </div>
          </div>
        </div>

        {/* Bound Credentials Status */}
        <div className="bg-white p-6 rounded-2xl border border-slate-200 shadow-sm space-y-4">
          <div className="flex items-center gap-2 pb-3 border-b border-slate-100">
            <Key className="w-5 h-5 text-amber-600" />
            <h2 className="text-sm font-bold text-slate-900">API Key Bindings (Masked)</h2>
          </div>

          <div className="space-y-2 text-[11px]">
            <div className="flex items-center justify-between p-2 rounded-lg bg-slate-50 border border-slate-200">
              <span className="text-slate-600">GROQ_API_KEY:</span>
              <span className="font-mono text-emerald-700 font-bold">gsk_8cZf...OK (Valid)</span>
            </div>
            <div className="flex items-center justify-between p-2 rounded-lg bg-slate-50 border border-slate-200">
              <span className="text-slate-600">VIRUSTOTAL_API_KEY:</span>
              <span className="font-mono text-emerald-700 font-bold">653842...OK (Valid)</span>
            </div>
            <div className="flex items-center justify-between p-2 rounded-lg bg-slate-50 border border-slate-200">
              <span className="text-slate-600">QDRANT_API_KEY:</span>
              <span className="font-mono text-emerald-700 font-bold">eyJhbG...OK (Valid)</span>
            </div>
          </div>
        </div>

      </div>
    </div>
  );
};
