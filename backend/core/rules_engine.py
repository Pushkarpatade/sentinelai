from typing import Dict, Any, List, Optional
from models.event import SecurityEvent
from models.alert import Alert

class RulesEngine:
    """
    Evaluates SecurityEvents against deterministic Python rules
    and generates Alerts if thresholds or patterns are matched.
    """
    def __init__(self):
        # Register detection rules
        self.rules = [
            self.detect_failed_login,
            self.detect_port_scan,
            self.detect_dos_floods,
            self.detect_web_exploit,
            self.detect_suricata_generic
        ]

    def evaluate(self, event: SecurityEvent) -> Optional[Alert]:
        for rule in self.rules:
            alert_data = rule(event)
            if alert_data:
                return Alert(
                    title=alert_data["title"],
                    description=alert_data["description"],
                    severity=alert_data["severity"],
                    mitre_technique=alert_data["mitre_technique"],
                    risk_score=alert_data["risk_score"],
                    event_id=event.id
                )
        return None

    def detect_failed_login(self, event: SecurityEvent) -> Optional[Dict[str, Any]]:
        raw = event.raw_data or {}
        if event.event_type == "failed_login" or "failed" in str(raw.get("status", "")).lower():
            attempts = int(raw.get("attempts", 1))
            if attempts >= 5:
                return {
                    "title": f"Multiple Failed Logins from {event.source_ip}",
                    "description": f"Detected {attempts} failed login attempts.",
                    "severity": "medium",
                    "mitre_technique": "T1110 - Brute Force",
                    "risk_score": 60.0
                }
        return None

    def detect_port_scan(self, event: SecurityEvent) -> Optional[Dict[str, Any]]:
        etype = str(event.event_type)
        if any(keyword in etype for keyword in ["Nmap", "ET SCAN", "Port Scan", "Xmas", "Null Scan", "Fin Scan"]):
            return {
                "title": f"Network Port Scan / Reconnaissance Detected from {event.source_ip}",
                "description": f"Suricata/IDS detected active scanning probe: {etype}.",
                "severity": "high",
                "mitre_technique": "T1046 - Network Service Discovery",
                "risk_score": 80.0
            }
            
        if event.event_type == "network_traffic":
            raw = event.raw_data or {}
            if raw.get("unique_ports_accessed", 0) > 20:
                return {
                    "title": f"Suspicious Network Discovery by {event.source_ip}",
                    "description": "Host is accessing an unusually high number of unique ports.",
                    "severity": "high",
                    "mitre_technique": "T1046 - Network Service Discovery",
                    "risk_score": 75.0
                }
        return None

    def detect_dos_floods(self, event: SecurityEvent) -> Optional[Dict[str, Any]]:
        etype = str(event.event_type)
        if any(keyword in etype for keyword in ["UDP Flood", "ICMP Flood", "SYN Flood", "ET DOS"]):
            return {
                "title": f"DDoS Volumetric Flood Detected from {event.source_ip}",
                "description": f"High-volume denial of service flood pattern detected: {etype}.",
                "severity": "critical",
                "mitre_technique": "T1498 - Network Denial of Service",
                "risk_score": 95.0
            }
        return None

    def detect_web_exploit(self, event: SecurityEvent) -> Optional[Dict[str, Any]]:
        raw = event.raw_data or {}
        payload = str(raw.get("http_payload", "")).lower()
        etype = str(event.event_type)
        if "../" in payload or "union select" in payload or "ET EXPLOIT" in etype or "web-application-attack" in str(raw):
            return {
                "title": f"Web Exploit Attempt from {event.source_ip}",
                "description": f"Detected web application attack or exploit signature: {etype}.",
                "severity": "critical",
                "mitre_technique": "T1190 - Exploit Public-Facing Application",
                "risk_score": 90.0
            }
        return None

    def detect_suricata_generic(self, event: SecurityEvent) -> Optional[Dict[str, Any]]:
        """Fallback rule for any valid Suricata EVE alert that hasn't matched specific signatures above"""
        if event.source == "suricata":
            raw = event.raw_data or {}
            alert_info = raw.get("alert", {})
            sig = alert_info.get("signature", event.event_type)
            cat = alert_info.get("category", "Network Threat")
            sev_num = alert_info.get("severity", 2)
            
            # Map Suricata severity (1 = High/Critical, 2 = High, 3 = Medium, 4 = Low)
            sev_map = {1: "critical", 2: "high", 3: "medium", 4: "low"}
            severity = sev_map.get(sev_num, "high")
            risk_map = {1: 90.0, 2: 75.0, 3: 50.0, 4: 25.0}
            risk_score = risk_map.get(sev_num, 70.0)

            # Map MITRE technique based on category
            mitre = "T1046 - Network Discovery"
            if "dos" in cat.lower() or "denial" in cat.lower():
                mitre = "T1498 - Network Denial of Service"
            elif "exploit" in cat.lower() or "web" in cat.lower():
                mitre = "T1190 - Exploit Public-Facing Application"
            elif "malware" in cat.lower() or "trojan" in cat.lower():
                mitre = "T1204 - User Execution"

            return {
                "title": f"[Suricata] {sig} from {event.source_ip}",
                "description": f"Suricata EVE IDS alert: {sig} (Category: {cat}).",
                "severity": severity,
                "mitre_technique": mitre,
                "risk_score": risk_score
            }
        return None

rules_engine = RulesEngine()
