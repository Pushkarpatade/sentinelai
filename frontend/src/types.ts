export type ActiveTab = 
  | 'overview' 
  | 'incidents' 
  | 'investigation' 
  | 'threats' 
  | 'intel' 
  | 'rules' 
  | 'response' 
  | 'lab' 
  | 'sources' 
  | 'reports' 
  | 'audit' 
  | 'settings'
  | 'chat';

export type UserRole = 'SOC_ADMIN' | 'SENIOR_ANALYST' | 'JUNIOR_VIEWER';

export interface AuthUser {
  username: string;
  full_name: string;
  email: string;
  role: UserRole;
  role_display: string;
  department: string;
  permissions: string[];
  allowed_zone: string;
  allowed_city: string;
  login_zone: string;
  login_city: string;
  encryption_algo: string;
}

export interface AuditLogEntry {
  id: number;
  timestamp: string;
  actor_username: string;
  actor_role: string;
  action: string;
  target: string;
  client_ip: string;
  location_zone: string;
  status: string;
  details: string;
}

export interface MultiAgentDossier {
  detection_findings?: {
    agent_name: string;
    intelligent_risk_score: number;
    risk_classification: string;
    risk_breakdown: {
      base_cvss_weight: number;
      asset_criticality_multiplier: number;
      attack_velocity_boost: number;
      multi_sensor_correlation: boolean;
    };
    target_entity: { host: string; user: string; ip: string };
    timeline: Array<{
      step: number;
      phase: string;
      time_offset: string;
      action: string;
      sensor: string;
      status: string;
    }>;
  };
  threat_intel_findings?: {
    agent_name: string;
    target_ip: string;
    is_global: boolean;
    virustotal: string;
    abuseipdb: string;
    actor_profile: string;
    threat_level: string;
  };
  mitre_findings?: {
    agent_name: string;
    tactics: Array<{ id: string; name: string }>;
    techniques: Array<{
      id: string;
      name: string;
      tactic: string;
      confidence: number;
      evidence: string;
    }>;
    primary_ttp: string;
    subtechnique_proof: string;
  };
  xai_findings?: {
    agent_name: string;
    evidence_grounding_score: number;
    grounding_percentage: string;
    hallucination_detected: boolean;
    hallucination_verdict: string;
    evidence_citations: Array<{
      claim: string;
      evidence_source: string;
      verified: boolean;
      confidence: number;
    }>;
    mathematical_proof: string;
  };
  soar_findings?: {
    agent_name: string;
    containment_proposals: Array<{
      id: string;
      action: string;
      title: string;
      tool: string;
      command: string;
      rollback_command: string;
      requires_approval: boolean;
      status: string;
    }>;
    primary_rule_name: string;
    hitl_approval_required: boolean;
    rollback_ready: boolean;
  };
  consensus_dossier?: {
    consensus_verdict: string;
    overall_confidence: number;
    intelligent_risk_score: number;
    xai_grounding_score: number;
    hallucination_detected: boolean;
    executive_summary: string;
    consensus_recommendations: string;
    mitre_primary_ttp: string;
    agents_participated: string[];
    collaboration_notes: string[];
  };
}

export interface SecurityIncident {
  id: number;
  title: string;
  description: string;
  status: 'open' | 'investigating' | 'resolved' | string;
  severity: 'critical' | 'high' | 'medium' | 'low' | string;
  overall_risk_score: number;
  summary?: string | null;
  recommendation?: string | null;
  created_at: string;
  updated_at?: string | null;
  alerts?: SecurityAlert[];
  multi_agent_dossier?: MultiAgentDossier | null;
  intelligent_risk_score?: number;
  mitre_techniques?: any[];
  xai_grounding_score?: number;
  hallucination_detected?: boolean;
  soar_status?: string;
}

export interface SecurityAlert {
  id: number;
  title: string;
  description: string;
  severity: string;
  risk_score: number;
  mitre_technique?: string | null;
  event_id?: number | null;
  incident_id?: number | null;
}

export interface QuarantinedHost {
  ip: string;
  blocked_at: string;
  reason: string;
  firewall_rule: string;
}

export interface TelemetryPoint {
  time: string;
  suricata: number;
  wazuh: number;
  cutoff: number;
}
