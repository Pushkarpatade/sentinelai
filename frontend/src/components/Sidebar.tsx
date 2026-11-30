import React from 'react';
import { 
  Shield, 
  Activity, 
  AlertTriangle, 
  BrainCircuit, 
  Globe, 
  Sliders, 
  Crosshair, 
  Terminal, 
  Layers,
  Database,
  FileText,
  History,
  Settings,
  MessageCircle,
  X
} from 'lucide-react';
import type { ActiveTab } from '../types';

interface SidebarProps {
  activeTab: ActiveTab;
  setActiveTab: (tab: ActiveTab) => void;
  openIncidentsCount: number;
  onOpenChat?: () => void;
  isOpen?: boolean;
  onClose?: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({ 
  activeTab, 
  setActiveTab, 
  openIncidentsCount,
  onOpenChat,
  isOpen = false,
  onClose,
}) => {
  const handleNavClick = (tab: ActiveTab) => {
    setActiveTab(tab);
    if (onClose) {
      onClose();
    }
  };

  return (
    <>
      {/* Mobile Backdrop Overlay */}
      {isOpen && (
        <div
          onClick={onClose}
          className="fixed inset-0 bg-slate-950/75 backdrop-blur-sm z-40 md:hidden transition-opacity"
          aria-hidden="true"
        />
      )}

      {/* Main Sidebar (Desktop fixed, Mobile sliding drawer) */}
      <aside
        className={`
          fixed md:static inset-y-0 left-0 z-50
          w-72 md:w-64 bg-slate-950 text-slate-300
          flex flex-col justify-between border-r border-slate-800
          min-h-screen select-none overflow-y-auto shrink-0
          transform transition-transform duration-300 ease-in-out
          ${isOpen ? 'translate-x-0 shadow-2xl' : '-translate-x-full md:translate-x-0'}
        `}
      >
        <div>
          {/* Logo & Cluster Header */}
          <div className="p-4 border-b border-slate-800/80">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-gradient-to-tr from-blue-700 to-indigo-500 flex items-center justify-center text-white shadow-md shadow-blue-900/30">
                  <Shield className="w-5 h-5" />
                </div>
                <div>
                  <div className="font-extrabold text-sm text-white tracking-wider flex items-center gap-1.5">
                    SentinelAI <span className="text-[10px] px-1.5 py-0.5 rounded bg-blue-500/20 text-blue-400 border border-blue-500/30 font-mono">Shield</span>
                  </div>
                  <p className="text-[10px] text-slate-400 tracking-tight font-mono">AUTONOMOUS CYBER DEFENCE</p>
                </div>
              </div>

              {/* Mobile Close Button */}
              <button
                onClick={onClose}
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 md:hidden cursor-pointer"
                aria-label="Close sidebar"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="mt-3.5 p-2 rounded-lg bg-slate-900/90 border border-slate-800 text-[11px]">
            <div className="flex items-center justify-between text-slate-400">
              <span className="flex items-center gap-1.5 font-medium text-emerald-400">
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                MONITORING ACTIVE
              </span>
              <span className="font-mono text-[10px] text-slate-400">99.98%</span>
            </div>
            <div className="mt-1 font-mono text-[10px] text-slate-500 flex justify-between">
              <span>CLUSTER: SEC-NODE-01</span>
              <span className="text-blue-400 font-semibold">SYNCED</span>
            </div>
          </div>
        </div>

        {/* Navigation Sections */}
        <div className="px-3 py-3 space-y-1">
          
          {/* SECTION 1: CORE SECOPS */}
          <p className="px-3 pb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400 font-mono">
            Core SecOps
          </p>

          <button
            onClick={() => handleNavClick('overview')}
            className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer ${
              activeTab === 'overview'
                ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30 font-semibold'
                : 'hover:bg-slate-900 hover:text-white text-slate-400'
            }`}
          >
            <div className="flex items-center gap-2.5">
              <Layers className="w-4 h-4 text-blue-400" />
              <span>Overview</span>
            </div>
          </button>

          <button
            onClick={() => handleNavClick('incidents')}
            className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer ${
              activeTab === 'incidents'
                ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30 font-semibold'
                : 'hover:bg-slate-900 hover:text-white text-slate-400'
            }`}
          >
            <div className="flex items-center gap-2.5">
              <AlertTriangle className="w-4 h-4 text-amber-400" />
              <span>Incidents</span>
            </div>
            {openIncidentsCount > 0 && (
              <span className="px-1.5 py-0.5 rounded-full text-[10px] bg-amber-500/20 text-amber-300 border border-amber-500/30 font-mono font-bold">
                {openIncidentsCount}
              </span>
            )}
          </button>

          <button
            onClick={() => handleNavClick('investigation')}
            className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer ${
              activeTab === 'investigation'
                ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30 font-semibold'
                : 'hover:bg-slate-900 hover:text-white text-slate-400'
            }`}
          >
            <div className="flex items-center gap-2.5">
              <BrainCircuit className="w-4 h-4 text-purple-400" />
              <span>AI Investigation</span>
            </div>
            <span className="px-1.5 py-0.5 rounded text-[9px] bg-purple-500/20 text-purple-300 border border-purple-500/30 font-mono font-bold">
              AI AUTO
            </span>
          </button>

          {onOpenChat && (
            <button
              onClick={onOpenChat}
              className="w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer hover:bg-slate-900 hover:text-white text-slate-400 group"
            >
              <div className="flex items-center gap-2.5">
                <MessageCircle className="w-4 h-4 text-emerald-400 group-hover:scale-110 transition-transform" />
                <span>AI SOC Chatbot</span>
              </div>
              <span className="px-1.5 py-0.5 rounded text-[9px] bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 font-mono font-bold">
                LIVE
              </span>
            </button>
          )}

          {/* SECTION 2: THREAT INFRASTRUCTURE */}
          <div className="pt-2">
            <p className="px-3 pb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400 font-mono">
              Threat Infrastructure
            </p>
            
            <button
              onClick={() => handleNavClick('threats')}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                activeTab === 'threats'
                  ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30 font-semibold'
                  : 'hover:bg-slate-900 hover:text-white text-slate-400'
              }`}
            >
              <div className="flex items-center gap-2.5">
                <Activity className="w-4 h-4 text-rose-400" />
                <span>Live Threats</span>
              </div>
              <span className="text-[10px] text-slate-400 font-mono font-bold">14</span>
            </button>

            <button
              onClick={() => handleNavClick('intel')}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                activeTab === 'intel'
                  ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30 font-semibold'
                  : 'hover:bg-slate-900 hover:text-white text-slate-400'
              }`}
            >
              <div className="flex items-center gap-2.5">
                <Globe className="w-4 h-4 text-emerald-400" />
                <span>Threat Intelligence</span>
              </div>
              <span className="text-[9px] px-1 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-mono font-bold">
                VT / ABUSE
              </span>
            </button>

            <button
              onClick={() => handleNavClick('rules')}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                activeTab === 'rules'
                  ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30 font-semibold'
                  : 'hover:bg-slate-900 hover:text-white text-slate-400'
              }`}
            >
              <div className="flex items-center gap-2.5">
                <Sliders className="w-4 h-4 text-blue-400" />
                <span>Detection Rules &amp; ML</span>
              </div>
              <span className="text-[9px] px-1 py-0.5 rounded bg-blue-500/20 text-blue-300 font-mono font-bold">
                IFOREST
              </span>
            </button>

            <button
              onClick={() => handleNavClick('response')}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                activeTab === 'response'
                  ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30 font-semibold'
                  : 'hover:bg-slate-900 hover:text-white text-slate-400'
              }`}
            >
              <div className="flex items-center gap-2.5">
                <Crosshair className="w-4 h-4 text-amber-400" />
                <span>Response Center</span>
              </div>
              <span className="text-[9px] px-1 py-0.5 rounded bg-amber-500/20 text-amber-300 font-mono font-bold">
                SOAR
              </span>
            </button>

            <button
              onClick={() => handleNavClick('lab')}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                activeTab === 'lab'
                  ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30 font-semibold'
                  : 'hover:bg-slate-900 hover:text-white text-slate-400'
              }`}
            >
              <div className="flex items-center gap-2.5">
                <Terminal className="w-4 h-4 text-purple-400" />
                <span>Kali &amp; Wazuh Lab</span>
              </div>
              <span className="text-[9px] px-1 py-0.5 rounded bg-purple-500/20 text-purple-300 font-mono font-bold">
                LAB
              </span>
            </button>
          </div>

          {/* SECTION 3: SYSTEM & REPOSITORY */}
          <div className="pt-2">
            <p className="px-3 pb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400 font-mono">
              System &amp; Intelligence
            </p>

            <button
              onClick={() => handleNavClick('sources')}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                activeTab === 'sources'
                  ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30 font-semibold'
                  : 'hover:bg-slate-900 hover:text-white text-slate-400'
              }`}
            >
              <div className="flex items-center gap-2.5">
                <Database className="w-4 h-4 text-cyan-400" />
                <span>Data Sources</span>
              </div>
              <span className="text-[9px] px-1 py-0.5 rounded bg-cyan-500/20 text-cyan-300 font-mono font-bold">
                8 ACTIVE
              </span>
            </button>

            <button
              onClick={() => handleNavClick('reports')}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                activeTab === 'reports'
                  ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30 font-semibold'
                  : 'hover:bg-slate-900 hover:text-white text-slate-400'
              }`}
            >
              <div className="flex items-center gap-2.5">
                <FileText className="w-4 h-4 text-emerald-400" />
                <span>Reports &amp; Dossiers</span>
              </div>
              <span className="text-[9px] px-1 py-0.5 rounded bg-emerald-500/20 text-emerald-300 font-mono font-bold">
                DFIR
              </span>
            </button>

            <button
              onClick={() => handleNavClick('audit')}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                activeTab === 'audit'
                  ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30 font-semibold'
                  : 'hover:bg-slate-900 hover:text-white text-slate-400'
              }`}
            >
              <div className="flex items-center gap-2.5">
                <History className="w-4 h-4 text-indigo-400" />
                <span>Audit Logs</span>
              </div>
              <span className="text-[9px] px-1 py-0.5 rounded bg-indigo-500/20 text-indigo-300 font-mono font-bold">
                SEC
              </span>
            </button>

            <button
              onClick={() => handleNavClick('settings')}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                activeTab === 'settings'
                  ? 'bg-blue-600/20 text-blue-300 border border-blue-500/30 font-semibold'
                  : 'hover:bg-slate-900 hover:text-white text-slate-400'
              }`}
            >
              <div className="flex items-center gap-2.5">
                <Settings className="w-4 h-4 text-slate-400" />
                <span>Platform Settings</span>
              </div>
            </button>
          </div>

        </div>
      </div>

      {/* Footer Sensor Status */}
      <div className="p-3 border-t border-slate-800/80 bg-slate-950/90 text-[11px] shrink-0">
        <div className="text-[10px] text-slate-400 uppercase tracking-wider mb-1.5 font-bold font-mono">
          Integration Health
        </div>
        <div className="flex items-center justify-between py-0.5">
          <span className="flex items-center gap-1.5 text-slate-300">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
            Wazuh Manager:
          </span>
          <span className="text-emerald-400 font-mono text-[10px] font-bold">UP (v4.14.0)</span>
        </div>
        <div className="flex items-center justify-between py-0.5">
          <span className="flex items-center gap-1.5 text-slate-300">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
            Suricata NIDS:
          </span>
          <span className="text-emerald-400 font-mono text-[10px] font-bold">UP (PCAP TAP)</span>
        </div>
        <div className="flex items-center justify-between py-0.5">
          <span className="flex items-center gap-1.5 text-slate-300">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
            Qdrant Vector Cloud:
          </span>
          <span className="text-emerald-400 font-mono text-[10px] font-bold">SYNCED</span>
        </div>
      </div>
    </aside>
    </>
  );
};
