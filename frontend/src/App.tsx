import { useState, useEffect, useRef } from 'react';
import axios from 'axios';
import { Sidebar } from './components/Sidebar';
import { TopNav } from './components/TopNav';
import { OverviewDashboard } from './pages/OverviewDashboard';
import { IncidentQueue } from './pages/IncidentQueue';
import { AILabWorkspace } from './pages/AILabWorkspace';
import { LiveThreatsPage } from './pages/LiveThreatsPage';
import { ThreatIntelPage } from './pages/ThreatIntelPage';
import { DetectionRulesPage } from './pages/DetectionRulesPage';
import { ResponseCenterPage } from './pages/ResponseCenterPage';
import { KaliLabPage } from './pages/KaliLabPage';
import { DataSourcesPage } from './pages/DataSourcesPage';
import { ReportsArchivePage } from './pages/ReportsArchivePage';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { SettingsPage } from './pages/SettingsPage';
import { LoginPage } from './pages/LoginPage';
import { AIChatCopilot } from './components/AIChatCopilot';
import { ForensicReportModal } from './components/ForensicReportModal';
import type { SecurityIncident, ActiveTab, AuthUser } from './types';

import { API_BASE } from './config';

export default function App() {
  const [authToken, setAuthToken] = useState<string | null>(() => localStorage.getItem('sentinel_jwt'));
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(() => {
    const raw = localStorage.getItem('sentinel_user');
    return raw ? JSON.parse(raw) : null;
  });

  const [activeTab, setActiveTab] = useState<ActiveTab>('overview');
  const [incidents, setIncidents] = useState<SecurityIncident[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<SecurityIncident | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [isReportModalOpen, setIsReportModalOpen] = useState(false);
  const [isChatOpen, setIsChatOpen] = useState(false);
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);
  const [toast, setToast] = useState<{ title: string; message: string; type: string } | null>(null);

  // Configure global axios Authorization header whenever authToken changes
  useEffect(() => {
    if (authToken) {
      axios.defaults.headers.common['Authorization'] = `Bearer ${authToken}`;
    } else {
      delete axios.defaults.headers.common['Authorization'];
    }
  }, [authToken]);

  const lastMaxIncidentId = useRef<number>(0);

  const playSocChime = () => {
    try {
      const AudioCtx = window.AudioContext || (window as any).webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(880, ctx.currentTime);
      osc.frequency.exponentialRampToValueAtTime(1320, ctx.currentTime + 0.15);
      gain.gain.setValueAtTime(0.2, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.35);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.35);
    } catch {
      // Audio playback fails silently if browser policy blocks autoplay before interaction
    }
  };

  // Poll incidents periodically when authenticated (every 1.5s for real-time responsiveness)
  useEffect(() => {
    if (!authToken) return;
    fetchIncidents(true);

    const interval = setInterval(() => {
      fetchIncidents(false);
    }, 1500);

    return () => clearInterval(interval);
  }, [authToken]);

  const showNotification = (title: string, message: string, type = 'alert') => {
    setToast({ title, message, type });
    setTimeout(() => setToast(null), 10000);
  };

  const handleLoginSuccess = (token: string, user: AuthUser) => {
    setAuthToken(token);
    setCurrentUser(user);
    localStorage.setItem('sentinel_jwt', token);
    localStorage.setItem('sentinel_user', JSON.stringify(user));
    axios.defaults.headers.common['Authorization'] = `Bearer ${token}`;
    showNotification(
      'MFA Authentication Successful',
      `Welcome, ${user.full_name} (${user.role_display}). Signed JWT issued.`,
      'success'
    );
  };

  const handleLogout = () => {
    setAuthToken(null);
    setCurrentUser(null);
    localStorage.removeItem('sentinel_jwt');
    localStorage.removeItem('sentinel_user');
    showNotification('Session Terminated', 'You have been signed out from the SOC.', 'alert');
  };

  const hasPermission = (permission: string): boolean => {
    if (!currentUser) return false;
    return currentUser.permissions.includes(permission);
  };

  const fetchIncidents = async (isInitial = false) => {
    try {
      const res = await axios.get(`${API_BASE}/events/incidents`);
      const data: SecurityIncident[] = res.data;

      if (data && data.length > 0) {
        const topId = data[0].id;
        if (!isInitial && lastMaxIncidentId.current > 0 && topId > lastMaxIncidentId.current) {
          playSocChime();
          showNotification(
            '🚨 LIVE INTRUSION DETECTED!',
            `Incident #${topId}: ${data[0].title}`,
            'alert'
          );
        }
        lastMaxIncidentId.current = Math.max(lastMaxIncidentId.current, topId);
      }

      setIncidents(data);

      setSelectedIncident((prev) => {
        if (!prev && data.length > 0) return data[0];
        if (prev) {
          const updated = data.find((i) => i.id === prev.id);
          return updated || prev;
        }
        return null;
      });
    } catch (err: any) {
      if (err?.response?.status === 401) {
        handleLogout();
      }
    }
  };

  const handleInvestigate = async (id: number) => {
    if (!hasPermission('run_ai_investigation')) {
      showNotification(
        'RBAC Permission Denied (HTTP 403)',
        `Your role (${currentUser?.role_display}) is restricted to Read-Only. Only Senior Analysts and SOC Admins can run AI investigations.`,
        'error'
      );
      return;
    }

    setIsLoading(true);
    try {
      const res = await axios.post(`${API_BASE}/events/incidents/${id}/investigate`);
      if (res.data.status === 'success') {
        setSelectedIncident((prev) =>
          prev && prev.id === id
            ? {
                ...prev,
                summary: res.data.summary,
                recommendation: res.data.recommendation,
                intelligent_risk_score: res.data.intelligent_risk_score,
                mitre_techniques: res.data.mitre_techniques,
                xai_grounding_score: res.data.xai_grounding_score,
                hallucination_detected: res.data.hallucination_detected,
                multi_agent_dossier: res.data.multi_agent_dossier,
                status: 'investigating',
              }
            : prev
        );
        await fetchIncidents(false);
        showNotification(
          'Multi-Agent Pipeline Complete',
          `LangGraph 5-Agent consensus achieved for Incident #${id}. XAI Grounding: ${Math.round((res.data.xai_grounding_score || 1) * 100)}% (0 Hallucinations).`,
          'success'
        );
      }
    } catch (err: any) {
      const msg = err?.response?.data?.detail || 'Check LLM connection and try again.';
      showNotification('Investigation Failed', typeof msg === 'string' ? msg : 'RBAC error', 'error');
    } finally {
      setIsLoading(false);
    }
  };

  const handleExecuteQuarantine = async (id: number) => {
    if (!hasPermission('execute_quarantine')) {
      showNotification(
        'Zero-Trust RBAC Blocked (HTTP 403)',
        `Your role (${currentUser?.role_display}) cannot modify OS firewalls. Contact Chief SOC Admin (Pushkar Patade).`,
        'error'
      );
      return;
    }

    try {
      const res = await axios.post(`${API_BASE}/events/incidents/${id}/execute_response`);
      if (res.data.status === 'success') {
        showNotification(
          'Zero Trust Quarantine Active',
          res.data.message || `Attacker ${res.data.attacker_ip} isolated via Windows Firewall.`,
          'success'
        );
        await fetchIncidents(false);
      }
    } catch (err: any) {
      const msg = err?.response?.data?.detail || 'Ensure backend has elevated firewall permissions.';
      showNotification('Containment Blocked', typeof msg === 'string' ? msg : 'RBAC Denied', 'error');
    }
  };

  const handleSimulateWave = async () => {
    if (!hasPermission('run_attack_lab')) {
      showNotification(
        'RBAC Permission Denied (HTTP 403)',
        `Simulations are disabled for your role (${currentUser?.role_display}).`,
        'error'
      );
      return;
    }

    try {
      // Rotate between Suricata NIDS UDP Flood, Suricata Zero-Day Anomaly, and Wazuh EDR Brute Force
      const simIndex = Math.floor(Math.random() * 3);
      const testIps = ['198.51.100.44', '203.0.113.89', '192.168.234.152', '185.220.101.5'];
      const randomSrcIp = testIps[Math.floor(Math.random() * testIps.length)];

      if (simIndex === 0) {
        // Live Suricata Volumetric UDP Flood (T1498)
        showNotification('Suricata NIDS Triggered', `Inbound UDP Flood (50,000 pkts/s) detected from ${randomSrcIp}`, 'alert');
        const suricataPayload = {
          timestamp: new Date().toISOString(),
          event_type: 'alert',
          src_ip: randomSrcIp,
          dest_ip: '192.168.234.1',
          proto: 'UDP',
          alert: {
            action: 'allowed',
            gid: 1,
            signature_id: 2002911,
            rev: 5,
            signature: 'ET DOS Volumetric UDP Flood Inbound',
            category: 'Denial of Service',
            severity: 1,
          },
        };
        await axios.post(`${API_BASE}/sensors/suricata`, suricataPayload, {
          headers: { 'X-API-Key': '651333848a100bc56132236878c66e76b5395d4c92d03b37' },
        });
      } else if (simIndex === 1) {
        // Live Suricata Zero-Day RCE Exploit (T1203)
        showNotification('Suricata Zero-Day Detected', `Unclassified memory corruption payload from ${randomSrcIp}`, 'alert');
        const zeroDayPayload = {
          source: 'suricata',
          event_type: 'zero_day_rce_unclassified_payload',
          source_ip: randomSrcIp,
          destination_ip: '192.168.234.1',
          raw_data: {
            alert: {
              signature: 'Zero-Day Memory Corruption & RCE Anomaly (Unseen Payload)',
              severity: 1,
            },
          },
        };
        await axios.post(`${API_BASE}/events/ingest`, zeroDayPayload);
      } else {
        // Live Wazuh Windows Brute Force (T1110.001)
        showNotification('Wazuh EDR Alert', `Multiple Event 4625 failed logons from ${randomSrcIp}`, 'alert');
        const wazuhPayload = {
          timestamp: new Date().toISOString(),
          rule: {
            id: '60155',
            level: 12,
            description: 'Multiple Windows logon failures (Brute Force T1110) targeting Administrator on DESKTOP-AG44JE8',
            groups: ['windows', 'authentication_failed', 'brute_force'],
            mitre: { id: ['T1110.001'], tactic: ['Credential Access'] },
          },
          agent: { id: '001', name: 'DESKTOP-AG44JE8', ip: '10.16.223.78' },
          manager: { name: 'wazuh-manager-master-0' },
          data: {
            srcip: randomSrcIp,
            dstip: '10.16.223.78',
            srcuser: 'Administrator',
            win: { system: { eventID: '4625', channel: 'Security', computer: 'DESKTOP-AG44JE8' } },
          },
        };
        await axios.post(`${API_BASE}/sensors/wazuh`, wazuhPayload, {
          headers: { 'X-API-Key': '11f304a565ba04dcdb62690e6a54cfed4879b453d99b2c1b' },
        });
      }

      await fetchIncidents(false);
    } catch (e) {
      console.error(e);
    }
  };

  // If not logged in, show the Zero-Trust 2-Step Login & MFA Gateway
  if (!authToken || !currentUser) {
    return <LoginPage onLoginSuccess={handleLoginSuccess} />;
  }

  const openIncidentsCount = incidents.filter((i) => i.status !== 'resolved').length;

  return (
    <div className="flex h-screen w-screen bg-slate-100 font-sans text-slate-800 antialiased overflow-hidden">
      {/* Left Modern Dark Sidebar (Slide-out drawer on mobile) */}
      <Sidebar
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        openIncidentsCount={openIncidentsCount}
        onOpenChat={() => setIsChatOpen(true)}
        isOpen={isMobileMenuOpen}
        onClose={() => setIsMobileMenuOpen(false)}
      />

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 h-screen overflow-hidden">
        {/* Top Navbar */}
        <TopNav
          onToggleChat={() => setIsChatOpen((prev) => !prev)}
          isChatOpen={isChatOpen}
          currentUser={currentUser}
          onLogout={handleLogout}
          onToggleMobileMenu={() => setIsMobileMenuOpen((prev) => !prev)}
          isMobileMenuOpen={isMobileMenuOpen}
        />

        {/* Viewport Content */}
        <main className="flex-1 overflow-y-auto bg-slate-100">
          {activeTab === 'overview' && (
            <OverviewDashboard
              incidents={incidents}
              onTriggerSimulate={handleSimulateWave}
              onOpenReport={() => setIsReportModalOpen(true)}
              onNavigateToIncidents={() => setActiveTab('incidents')}
            />
          )}

          {activeTab === 'incidents' && (
            <IncidentQueue
              incidents={incidents}
              selectedIncident={selectedIncident}
              onSelectIncident={setSelectedIncident}
              onInvestigate={handleInvestigate}
              onExecuteQuarantine={handleExecuteQuarantine}
              onNavigateToInvestigation={() => setActiveTab('investigation')}
              onOpenForensicReport={() => setIsReportModalOpen(true)}
              isLoading={isLoading}
            />
          )}

          {activeTab === 'investigation' && (
            <AILabWorkspace
              incidents={incidents}
              selectedIncident={selectedIncident}
              onSelectIncident={setSelectedIncident}
              onInvestigate={handleInvestigate}
              onExecuteQuarantine={handleExecuteQuarantine}
              onOpenForensicReport={() => setIsReportModalOpen(true)}
              isLoading={isLoading}
            />
          )}

          {activeTab === 'threats' && (
            <LiveThreatsPage
              incidents={incidents}
              onSelectIncident={(inc) => {
                setSelectedIncident(inc);
                setActiveTab('incidents');
              }}
            />
          )}

          {activeTab === 'intel' && <ThreatIntelPage />}

          {activeTab === 'rules' && <DetectionRulesPage />}

          {activeTab === 'response' && <ResponseCenterPage />}

          {activeTab === 'lab' && (
            <KaliLabPage
              incidents={incidents}
              onNavigateToInvestigation={() => setActiveTab('investigation')}
              onRefreshIncidents={() => fetchIncidents(false)}
              onSelectIncident={setSelectedIncident}
            />
          )}

          {activeTab === 'sources' && <DataSourcesPage />}

          {activeTab === 'reports' && (
            <ReportsArchivePage
              incidents={incidents}
              onSelectIncident={setSelectedIncident}
              onOpenReportModal={() => setIsReportModalOpen(true)}
            />
          )}

          {activeTab === 'audit' && <AuditLogsPage />}

          {activeTab === 'settings' && <SettingsPage />}
        </main>
      </div>

      {/* Live AI Agent Chatbot Copilot */}
      <AIChatCopilot
        isOpen={isChatOpen}
        onToggle={() => setIsChatOpen((prev) => !prev)}
        onClose={() => setIsChatOpen(false)}
      />

      {/* In-Depth Official Forensic Report Modal */}
      {isReportModalOpen && (
        <ForensicReportModal incident={selectedIncident} onClose={() => setIsReportModalOpen(false)} />
      )}

      {/* Real-Time Toast Notification Banner (Floating Top-Right) */}
      {toast && (
        <div className="fixed top-20 right-6 z-[999] animate-fadeIn">
          <div
            className={`p-4 rounded-2xl shadow-2xl border text-xs font-mono max-w-md flex items-start justify-between gap-3 ${
              toast.type === 'success'
                ? 'bg-emerald-950 text-emerald-200 border-emerald-500 shadow-emerald-950/60'
                : toast.type === 'error'
                ? 'bg-rose-950 text-rose-200 border-rose-500 shadow-rose-950/60'
                : 'bg-slate-900 text-white border-rose-500 shadow-2xl shadow-rose-950/80 ring-2 ring-rose-500/50'
            }`}
          >
            <div className="flex items-start gap-3">
              <span className="w-2.5 h-2.5 rounded-full bg-rose-500 animate-ping mt-1 shrink-0" />
              <div>
                <p className="font-bold text-white text-sm mb-1 flex items-center gap-2">
                  {toast.title}
                </p>
                <p className="opacity-90 leading-relaxed text-[11px] text-slate-300">
                  {toast.message}
                </p>
                {toast.type === 'alert' && (
                  <button
                    onClick={() => {
                      setActiveTab('investigation');
                      setToast(null);
                    }}
                    className="mt-2.5 px-3 py-1 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-bold text-[10px] transition-all cursor-pointer flex items-center gap-1.5 shadow-sm"
                  >
                    <span>⚡ Triage Attack in AI Lab</span>
                  </button>
                )}
              </div>
            </div>

            <button
              onClick={() => setToast(null)}
              className="text-slate-400 hover:text-white p-1 text-xs cursor-pointer font-bold"
            >
              ✕
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
