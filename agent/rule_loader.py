"""
Rule Loader - loads detection rules from config files and server policy
"""

import json
import logging
import os
from typing import Dict, List, Any

logger = logging.getLogger("rule-loader")

DEFAULT_RULES = {
    "process_rules": [
        {"name": "Encoded PowerShell", "match": "powershell", "cmdline_contains": ["-enc", "-encodedcommand"], "severity": "high"},
        {"name": "LSASS Access", "match": "lsass.exe", "spawned_from": ["cmd.exe", "powershell.exe"], "severity": "critical"},
        {"name": "Suspicious Scripting", "match_any": ["wscript.exe", "cscript.exe", "mshta.exe"], "severity": "high"},
        {"name": "Certutil Download", "match": "certutil.exe", "cmdline_contains": ["-urlcache", "-decode"], "severity": "high"},
        {"name": "Scheduled Task Creation", "match": "schtasks.exe", "cmdline_contains": ["/create"], "severity": "medium"},
        {"name": "Registry Persistence", "match": "reg.exe", "cmdline_contains": ["run", "runonce"], "severity": "medium"},
        {"name": "Net User Commands", "match": "net.exe", "cmdline_contains": ["user", "localgroup"], "severity": "medium"},
        {"name": "WMI Execution", "match": "wmic.exe", "cmdline_contains": ["process", "call"], "severity": "high"},
        {"name": "Shadow Copy Deletion", "match": "vssadmin.exe", "cmdline_contains": ["delete"], "severity": "emergency"},
        {"name": "Disabling Windows Defender", "match": "sc.exe", "cmdline_contains": ["windefend", "stop"], "severity": "critical"},
    ],
    "network_rules": [
        {"name": "Tor Exit Nodes", "ip_list": ["185.220.101.0/24", "185.220.100.0/24"], "severity": "high"},
        {"name": "Suspicious Ports", "ports": [4444, 1234, 5555, 6666, 31337, 9999], "severity": "high"},
        {"name": "High Outbound Volume", "bytes_out_threshold": 10485760, "window_seconds": 60, "severity": "medium"},
    ],
    "file_rules": [
        {"name": "Executable in Temp", "path_contains": ["\\temp\\", "\\tmp\\"], "extensions": [".exe", ".dll", ".bat"], "severity": "high"},
        {"name": "Ransomware Extensions", "extensions": [".encrypted", ".enc", ".locked", ".wcry", ".wncry", ".ryuk"], "severity": "emergency"},
        {"name": "Script in Downloads", "path_contains": ["\\downloads\\"], "extensions": [".ps1", ".vbs", ".js", ".hta"], "severity": "medium"},
    ],
    "login_rules": [
        {"name": "Brute Force", "failed_attempts": 5, "window_seconds": 300, "severity": "critical"},
        {"name": "Multiple Failed Logins", "failed_attempts": 3, "window_seconds": 300, "severity": "medium"},
        {"name": "After Hours Login", "hours_start": 22, "hours_end": 6, "severity": "medium"},
    ],
    "whitelist": {
        "processes": [
            "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
            "services.exe", "lsass.exe", "svchost.exe", "explorer.exe",
            "taskhost.exe", "taskhostw.exe", "dwm.exe", "conhost.exe",
            "spoolsv.exe", "searchindexer.exe", "msiexec.exe", "dllhost.exe",
            "sihost.exe", "runtimebroker.exe", "applicationframehost.exe",
            "chrome.exe", "msedge.exe", "firefox.exe",
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "teams.exe",
            "onedrive.exe", "code.exe", "python.exe", "python3.exe",
        ],
        "paths": [
            "C:\\Windows\\System32",
            "C:\\Windows\\SysWOW64",
            "C:\\Program Files",
            "C:\\Program Files (x86)",
        ],
        "network": ["127.0.0.1", "::1"],
    }
}

RULES_FILE = os.path.join(os.path.dirname(__file__), "..", "config", "rules.json")


class RuleLoader:
    def __init__(self):
        self.rules: Dict[str, Any] = {}
        self.load()

    def load(self) -> Dict:
        """Load rules from file, fall back to defaults"""
        if os.path.exists(RULES_FILE):
            try:
                with open(RULES_FILE, "r") as f:
                    self.rules = json.load(f)
                logger.info(f"Rules loaded from {RULES_FILE}")
                return self.rules
            except Exception as e:
                logger.warning(f"Failed to load rules file: {e}, using defaults")

        self.rules = DEFAULT_RULES.copy()
        logger.info("Using default detection rules")
        return self.rules

    def save(self, rules: Dict = None):
        """Save current rules to file"""
        os.makedirs(os.path.dirname(RULES_FILE), exist_ok=True)
        with open(RULES_FILE, "w") as f:
            json.dump(rules or self.rules, f, indent=2)
        logger.info("Rules saved")

    def get_process_rules(self) -> List[Dict]:
        return self.rules.get("process_rules", [])

    def get_network_rules(self) -> List[Dict]:
        return self.rules.get("network_rules", [])

    def get_file_rules(self) -> List[Dict]:
        return self.rules.get("file_rules", [])

    def get_login_rules(self) -> List[Dict]:
        return self.rules.get("login_rules", [])

    def get_whitelist(self) -> Dict:
        return self.rules.get("whitelist", {})

    def is_whitelisted_process(self, process_name: str) -> bool:
        wl = self.get_whitelist()
        return process_name.lower() in [p.lower() for p in wl.get("processes", [])]

    def is_whitelisted_path(self, path: str) -> bool:
        wl = self.get_whitelist()
        path_lower = path.lower()
        return any(wp.lower() in path_lower for wp in wl.get("paths", []))

    def merge_server_policy(self, policy: Dict):
        """Merge rules received from SOC server policy"""
        if not policy:
            return
        if "whitelist_processes" in policy:
            existing = self.rules.get("whitelist", {}).get("processes", [])
            merged = list(set(existing + policy["whitelist_processes"]))
            self.rules.setdefault("whitelist", {})["processes"] = merged
        if "alert_thresholds" in policy:
            self.rules["thresholds"] = policy["alert_thresholds"]
        logger.info("Server policy merged into rules")
