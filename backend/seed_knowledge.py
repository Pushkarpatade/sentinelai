"""
Seeds SentinelAI's Qdrant vector database with enterprise SOC playbooks and NIST runbooks.
"""
import sys
import os
from pathlib import Path

# Add backend directory to sys.path
backend_dir = Path(__file__).resolve().parent
sys.path.insert(0, str(backend_dir))

from core.vector_store import upsert_documents, search_knowledge

PLAYBOOKS = [
    {
        "source": "SOC-Playbook-T1498-UDP-Flood",
        "kind": "incident_response_playbook",
        "text": """
        MITRE ATT&CK T1498: Network Denial of Service (UDP Volumetric Flood).
        Detection: High frequency UDP packets exceeding standard bandwidth thresholds on specific target ports.
        Immediate Containment Steps:
        1. Rate-limit or drop incoming UDP traffic on edge routers for the identified source IP.
        2. Execute host-level firewall quarantine: add an inbound block rule in Windows Defender Firewall or iptables.
        3. Verify with ISP or upstream cloud scrubbing provider (e.g., Cloudflare, AWS Shield) if volumetric flood exceeds link capacity.
        4. Preserve network capture (PCAP) for post-incident traffic pattern analysis.
        """
    },
    {
        "source": "SOC-Playbook-T1046-Port-Scan",
        "kind": "incident_response_playbook",
        "text": """
        MITRE ATT&CK T1046: Network Service Discovery (Nmap Reconnaissance).
        Detection: Rapid sequential or syn-stealth probes targeting multiple ports from an internal or external source IP.
        Immediate Containment Steps:
        1. Identify the scanning host IP and cross-reference with authorized asset inventory.
        2. If unauthorized, isolate the scanning endpoint from the VLAN to halt lateral reconnaissance.
        3. Audit exposed service banners and patch any outdated network daemons.
        4. Add source IP to firewall blocklist if originating from an external perimeter interface.
        """
    },
    {
        "source": "SOC-Playbook-T1110-Brute-Force",
        "kind": "incident_response_playbook",
        "text": """
        MITRE ATT&CK T1110: Brute Force & Credential Access (SSH/RDP/Web).
        Detection: Multiple consecutive authentication failures followed by anomalous login from single IP.
        Immediate Containment Steps:
        1. Temporarily lock the targeted user accounts or force password resets.
        2. Enforce Multi-Factor Authentication (MFA) across all remote access gateways.
        3. Block the offending IP address at the firewall or configure fail2ban/Wazuh Active Response.
        4. Review authentication audit logs for evidence of successful unauthorized credential access.
        """
    },
    {
        "source": "SOC-Playbook-T1190-Web-Exploit",
        "kind": "incident_response_playbook",
        "text": """
        MITRE ATT&CK T1190: Exploit Public-Facing Application (SQLi, Directory Traversal, RCE).
        Detection: HTTP requests containing payload signatures such as '../', 'union select', or webshell commands.
        Immediate Containment Steps:
        1. Immediately block the attacking IP on the Web Application Firewall (WAF).
        2. Inspect web server access logs to check HTTP response status codes (200 vs 403/404) to determine exploit success.
        3. Quarantine any newly created or modified web files in webroot directories.
        4. Roll back web application to known secure snapshot or apply emergency patch.
        """
    },
    {
        "source": "NIST-SP800-61r2-Quarantine-Protocol",
        "kind": "containment_protocol",
        "text": """
        NIST SP 800-61 Rev 2: Incident Containment, Eradication, and Recovery.
        Standard Host Quarantine Protocol:
        1. Network Quarantine: Sever network communication from compromised host to prevent command-and-control (C2) or data exfiltration.
        2. Evidence Preservation: Capture volatile memory (RAM dump) prior to rebooting or powering down the machine.
        3. Root-Cause Analysis: Identify ingress vector, modified persistence keys, and malicious process trees.
        4. Remediation: Re-image endpoint from trusted golden master image before restoring to production network.
        """
    }
]

def main():
    print("=" * 60)
    print("  SENTINELAI: SEEDING QDRANT VECTOR KNOWLEDGE BASE")
    print("=" * 60)
    print(f"[*] Embedding and indexing {len(PLAYBOOKS)} enterprise SOC runbooks...")

    count = upsert_documents(PLAYBOOKS)
    print(f"[✓] Successfully indexed {count} playbooks into Qdrant!")

    print("\n[*] Testing Semantic Vector Search for 'How to handle UDP flood':")
    matches = search_knowledge("How to handle UDP flood", limit=2)
    for i, m in enumerate(matches, 1):
        print(f"   [{i}] Match: {m['source']} (Score: {m['score']:.4f})")
        print(f"       Preview: {m['text'][:120]}...\n")

    print("[✓] Qdrant Vector Database is fully initialized and operational!")

if __name__ == "__main__":
    main()
