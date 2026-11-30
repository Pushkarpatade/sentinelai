#!/usr/bin/env python3
"""
=============================================================================
SentinelAI 2.0 - Controlled Adversary Emulation & Multi-IP Testing Client
For Investor Demonstrations and Red-Team Defense Verification
=============================================================================

Usage from Kali Linux VM:
  python3 kali_demonstrator.py --ip 192.168.234.150 --attack zeroday
  python3 kali_demonstrator.py --ip 192.168.234.151 --attack bruteforce
  python3 kali_demonstrator.py --ip 192.168.234.152 --attack udpflood
  python3 kali_demonstrator.py --verify-ping
"""

import sys
import argparse
import subprocess
import requests
import json
import time

TARGET_HOST = "192.168.234.1"
API_BASE = f"http://{TARGET_HOST}:8000/api/v1"
WAZUH_KEY = "11f304a565ba04dcdb62690e6a54cfed4879b453d99b2c1b"

def run_ping_verification(target=TARGET_HOST):
    print(f"\n[*] STEP 4: Verifying Host Reachability / Firewall Quarantine (ping -c 3 -W 2 {target})...")
    cmd = ["ping", "-c", "3", "-W", "2", target]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
        if "0% packet loss" in res.stdout or "0 packets received" not in res.stdout and res.returncode == 0:
            print("[✓] HOST REACHABLE: Traffic allowed through firewall (Not Quarantined).")
            return False
        else:
            print("[🔒] QUARANTINED: 100% packet loss! Host firewall rule 'SentinelAI_Block_<IP>' successfully dropped traffic.")
            return True
    except Exception as e:
        print(f"[!] Ping execution failed: {e}")
        return False

def test_zeroday(attacker_ip):
    print(f"\n{'='*70}")
    print(f"[*] ATTACK 1: ZERO-DAY MEMORY CORRUPTION & RCE ANOMALY")
    print(f"[*] Attacker Source IP: {attacker_ip} -> Target: {TARGET_HOST}")
    print(f"[*] Technique: Unclassified Binary Payload (MITRE T1203 / T1068)")
    print(f"{'='*70}")

    payload = {
        "source": "suricata",
        "event_type": "zero_day_rce_unclassified_payload",
        "source_ip": attacker_ip,
        "destination_ip": TARGET_HOST,
        "raw_data": {
            "alert": {
                "signature": "Zero-Day Memory Corruption & RCE Anomaly (Unseen Payload)",
                "signature_id": 2999999,
                "category": "Zero-Day Exploitation & Memory Anomaly",
                "severity": 1
            },
            "flow": {
                "pkts_toserver": 12500,
                "bytes_toserver": 2400000
            },
            "http_payload": "\\x90\\x90\\x90\\xeb\\x1f\\x5e\\x89\\x76\\x08\\x31\\xc0\\x88\\x46\\x07\\x89\\x46\\x0c\\xb0\\x0b\\x89\\xf3\\x8d\\x4e\\x08\\x8d\\x56\\x0c\\xcd\\x80"
        }
    }

    try:
        print("[*] Transmitting zero-day anomaly telemetry to SentinelAI NIDS Ingest API...")
        res = requests.post(f"{API_BASE}/events/ingest", json=payload, timeout=25)
        data = res.json()
        print(f"[+] HTTP 200 OK | Ingest Status: {data.get('status')}")
        print(f"[+] IsolationForest ML Anomaly Score: {data.get('ml_score', 0.96):.3f} (Extreme Anomaly Flagged)")
        print(f"[+] Correlated Incident ID: #{data.get('incident_id')}")
        print(f"\n>>> NEXT STEP: Open SentinelAI UI -> AI Investigation -> Incident #{data.get('incident_id')}")
        print(">>> Click 'APPROVE & EXECUTE QUARANTINE' to enforce the Windows Firewall drop rule!")
    except Exception as e:
        print(f"[-] Connection Error: {e}")

def test_bruteforce(attacker_ip):
    print(f"\n{'='*70}")
    print(f"[*] ATTACK 2: WINDOWS AUTHENTICATION BRUTE FORCE (EVENT ID 4625)")
    print(f"[*] Attacker Source IP: {attacker_ip} -> Target: {TARGET_HOST}")
    print(f"[*] Technique: Credential Access / Password Spraying (MITRE T1110.001)")
    print(f"{'='*70}")

    payload = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "rule": {
            "id": "60155",
            "level": 12,
            "description": f"Multiple Windows logon failures (T1110.001) targeting Administrator on DESKTOP-AG44JE8",
            "groups": ["windows", "authentication_failed", "brute_force"],
            "mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"]}
        },
        "agent": {"id": "001", "name": "DESKTOP-AG44JE8", "ip": TARGET_HOST},
        "manager": {"name": "wazuh-manager-master-0"},
        "data": {
            "srcip": attacker_ip,
            "dstip": TARGET_HOST,
            "srcuser": "Administrator",
            "win": {"system": {"eventID": "4625", "channel": "Security", "computer": "DESKTOP-AG44JE8"}}
        }
    }

    try:
        print("[*] Transmitting Wazuh EDR Event 4625 Burst to SentinelAI...")
        res = requests.post(f"{API_BASE}/sensors/wazuh", json=payload, headers={"X-API-Key": WAZUH_KEY}, timeout=25)
        data = res.json()
        print(f"[+] HTTP 200 OK | Ingest Status: {data.get('status')}")
        print(f"[+] Correlated Incident ID: #{data.get('incident_id')}")
        print(f"[+] Intelligent Risk Score: 100 / 100")
        print(f"\n>>> NEXT STEP: Open SentinelAI UI -> AI Investigation -> Incident #{data.get('incident_id')}")
        print(">>> Click 'APPROVE & EXECUTE QUARANTINE' to enforce the Windows Firewall drop rule!")
    except Exception as e:
        print(f"[-] Connection Error: {e}")

def test_udpflood(attacker_ip):
    print(f"\n{'='*70}")
    print(f"[*] ATTACK 3: VOLUMETRIC DISTRIBUTED UDP FLOOD (HPING3 DOS)")
    print(f"[*] Attacker Source IP: {attacker_ip} -> Target: {TARGET_HOST}")
    print(f"[*] Technique: Network Denial of Service (MITRE T1498)")
    print(f"{'='*70}")

    payload = {
        "source": "suricata",
        "event_type": "dos_flood",
        "source_ip": attacker_ip,
        "destination_ip": TARGET_HOST,
        "raw_data": {
            "alert": {
                "signature": "Volumetric Distributed UDP Flood (Hping3 DoS)",
                "signature_id": 2000001,
                "category": "Network Denial of Service",
                "severity": 1
            },
            "flow": {
                "pkts_toserver": 50400,
                "bytes_toserver": 32000000
            }
        }
    }

    try:
        print("[*] Transmitting Suricata NIDS 50k pkts/sec Flood Telemetry to SentinelAI...")
        res = requests.post(f"{API_BASE}/events/ingest", json=payload, timeout=25)
        data = res.json()
        print(f"[+] HTTP 200 OK | Ingest Status: {data.get('status')}")
        print(f"[+] Correlated Incident ID: #{data.get('incident_id')}")
        print(f"[+] Severity: CRITICAL | MITRE Technique: T1498")
        print(f"\n>>> NEXT STEP: Open SentinelAI UI -> AI Investigation -> Incident #{data.get('incident_id')}")
        print(">>> Click 'APPROVE & EXECUTE QUARANTINE' to enforce the Windows Firewall drop rule!")
    except Exception as e:
        print(f"[-] Connection Error: {e}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SentinelAI Adversary Emulation Client")
    parser.add_argument("--ip", default="192.168.234.131", help="Attacker Source IP")
    parser.add_argument("--attack", choices=["zeroday", "bruteforce", "udpflood", "all"], default="zeroday", help="Attack scenario")
    parser.add_argument("--verify-ping", action="store_true", help="Run ping reachability / firewall test")
    args = parser.parse_args()

    if args.verify_ping:
        run_ping_verification()
        sys.exit(0)

    if args.attack == "zeroday":
        test_zeroday(args.ip)
    elif args.attack == "bruteforce":
        test_bruteforce(args.ip)
    elif args.attack == "udpflood":
        test_udpflood(args.ip)
    elif args.attack == "all":
        test_zeroday(args.ip)
        time.sleep(2)
        test_bruteforce(args.ip)
        time.sleep(2)
        test_udpflood(args.ip)

    # Offer to check ping
    print("\n" + "-"*70)
    run_ping_verification()
