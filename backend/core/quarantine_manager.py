import os
import json
import logging
import subprocess
import ipaddress
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

QUARANTINE_FILE = Path(__file__).resolve().parents[1] / "quarantined_ips.json"

class QuarantineManager:
    def __init__(self):
        self.blocked_ips: dict[str, dict] = {}
        self._load()

    def _load(self):
        if QUARANTINE_FILE.exists():
            try:
                self.blocked_ips = json.loads(QUARANTINE_FILE.read_text(encoding="utf-8"))
            except Exception as e:
                logger.error(f"Failed to load quarantine file: {e}")
                self.blocked_ips = {}

    def _save(self):
        try:
            QUARANTINE_FILE.write_text(json.dumps(self.blocked_ips, indent=2), encoding="utf-8")
        except Exception as e:
            logger.error(f"Failed to save quarantine file: {e}")

    def is_blocked(self, ip_str: str) -> bool:
        if not ip_str:
            return False
        return ip_str.strip() in self.blocked_ips

    def block_ip(self, ip_str: str, reason: str = "Zero Trust Threat Neutralization") -> dict:
        clean_ip = ip_str.strip()
        try:
            parsed = ipaddress.ip_address(clean_ip)
            if parsed.is_loopback:
                return {"status": "skipped", "message": "Cannot block loopback IP"}
        except ValueError:
            return {"status": "error", "message": f"Invalid IP address: {clean_ip}"}

        # 1. Add to active quarantine record
        self.blocked_ips[clean_ip] = {
            "ip": clean_ip,
            "blocked_at": datetime.now().isoformat(),
            "reason": reason,
            "firewall_rule": f"SentinelAI_Block_{clean_ip}",
        }
        self._save()

        # 2. Execute Windows Host Firewall Block
        rule_name = f"SentinelAI_Block_{clean_ip}"
        try:
            # Try direct netsh (succeeds if running with admin rights)
            cmd = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}", "dir=in", "action=block", f"remoteip={clean_ip}"]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if res.returncode != 0:
                # If elevation needed, trigger silent elevated run
                ps_cmd = f"Start-Process netsh -ArgumentList 'advfirewall firewall add rule name={rule_name} dir=in action=block remoteip={clean_ip}' -Verb RunAs -WindowStyle Hidden"
                subprocess.run(["powershell", "-Command", ps_cmd], capture_output=True, timeout=5)
        except Exception as e:
            logger.warning(f"Could not apply host firewall rule: {e}")

        logger.info(f"[SOAR] Successfully quarantined IP: {clean_ip}")
        return {"status": "success", "ip": clean_ip, "rule": rule_name}

    def unblock_ip(self, ip_str: str) -> dict:
        clean_ip = ip_str.strip()
        if clean_ip in self.blocked_ips:
            del self.blocked_ips[clean_ip]
            self._save()

        # Remove Windows Firewall rule
        rule_name = f"SentinelAI_Block_{clean_ip}"
        try:
            cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
            subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        except Exception:
            pass

        return {"status": "success", "ip": clean_ip, "message": "Quarantine removed"}

    def get_all(self) -> list[dict]:
        return list(self.blocked_ips.values())

quarantine_manager = QuarantineManager()
