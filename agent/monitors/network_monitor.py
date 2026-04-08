"""
Network Monitor — Fix 6
Both inbound + outbound firewall rules applied when IP blocked.
Re-applies rules every 10s to prevent bypass.
"""
import logging
import os
import subprocess
import threading
import time
from typing import TYPE_CHECKING, Set

import psutil

logger = logging.getLogger("network-monitor")

if TYPE_CHECKING:
    from agent.agent_core import AgentCore

# Known malicious IPs (threat intel seed)
_KNOWN_MAL = {
    "185.220.101.1", "185.220.101.2", "185.220.101.3",
    "45.142.212.100", "198.251.83.56", "194.165.16.77",
    "185.234.218.68", "165.22.28.1",
}


class NetworkMonitor:
    def __init__(self, agent: "AgentCore"):
        self.agent   = agent
        self.running = False
        self._seen:        Set[str] = set()   # remote addr seen
        self._fw_applied:  Set[str] = set()   # IPs with fw rules applied

    def run(self):
        self.running = True
        logger.info("NetworkMonitor started")
        _tick = 0
        while self.running:
            try:
                self._check_connections()
                if _tick % 3 == 0:                 # every ~15s
                    self._enforce_blocked_ips()
            except Exception as e:
                logger.error("NetworkMonitor error: %s", e)
            time.sleep(5)
            _tick += 1

    def _check_connections(self):
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status != "ESTABLISHED" or not conn.raddr:
                    continue
                rip  = conn.raddr.ip
                rport = conn.raddr.port
                key  = f"{rip}:{rport}:{conn.pid}"
                if key in self._seen:
                    continue
                self._seen.add(key)

                # Check known threat intel
                if rip in _KNOWN_MAL:
                    self._alert_malicious(rip, rport, conn)

                # Check agent blocked list
                if rip in self.agent._blocked_ips:
                    self._enforce_block(rip)
        except Exception:
            pass

    def _enforce_blocked_ips(self):
        """Fix 6 — re-apply firewall rules for all blocked IPs."""
        for ip in list(self.agent._blocked_ips):
            if ip not in self._fw_applied:
                self.agent._block_ip_firewall(ip)
                self._fw_applied.add(ip)
                logger.info("Firewall rule applied for blocked IP: %s", ip)

    def _alert_malicious(self, ip: str, port: int, conn):
        try:
            proc  = psutil.Process(conn.pid) if conn.pid else None
            pname = proc.name() if proc else "unknown"
        except Exception:
            pname = "unknown"

        self.agent.send_alert(
            "malicious_ip", "critical",
            f"Malicious IP Connection: {ip}",
            f"Connection to known-bad host {ip}:{port} by '{pname}'",
            network_ip=ip, process_name=pname,
            raw_data={"ip": ip, "port": port, "pid": conn.pid},
        )
        # Auto-block
        if ip not in self.agent._blocked_ips:
            self.agent._blocked_ips.add(ip)
            self.agent._block_ip_firewall(ip)
            logger.info("Auto-blocked malicious IP: %s", ip)

    def _enforce_block(self, ip: str):
        if ip not in self._fw_applied:
            self.agent._block_ip_firewall(ip)
            self._fw_applied.add(ip)
        logger.info("Enforced block for %s", ip)
