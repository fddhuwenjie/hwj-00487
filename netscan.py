#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import ipaddress
import threading
import queue
import hashlib
import random
import statistics
import yaml
from datetime import datetime
from collections import defaultdict

from os_fingerprint import OSFingerprinter, get_os_color, get_os_icon, OSFingerprintResult
from vendor_lookup import lookup_vendor, lookup_all, infer_subnets, infer_vlans, VendorResult


TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080]

PORT_SERVICE_MAP = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
    67: 'DHCP', 68: 'DHCP', 69: 'TFTP', 80: 'HTTP', 110: 'POP3',
    111: 'RPC', 119: 'NNTP', 123: 'NTP', 135: 'RPC', 137: 'NetBIOS',
    138: 'NetBIOS', 139: 'NetBIOS', 143: 'IMAP', 161: 'SNMP', 162: 'SNMP',
    179: 'BGP', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS',
    514: 'Syslog', 515: 'LPD', 587: 'SMTP', 631: 'IPP', 636: 'LDAPS',
    873: 'RSync', 993: 'IMAPS', 995: 'POP3S', 1080: 'SOCKS',
    1194: 'OpenVPN', 1433: 'MSSQL', 1521: 'Oracle', 1723: 'PPTP',
    1883: 'MQTT', 2049: 'NFS', 2082: 'cPanel', 2083: 'cPanel',
    2181: 'ZooKeeper', 3306: 'MySQL', 3389: 'RDP', 3690: 'SVN',
    4369: 'Erlang', 5000: 'Flask', 5060: 'SIP', 5222: 'XMPP',
    5223: 'XMPP', 5432: 'PostgreSQL', 5500: 'VNC', 5601: 'Kibana',
    5672: 'AMQP', 5900: 'VNC', 5901: 'VNC', 5984: 'CouchDB',
    6379: 'Redis', 7000: 'Cassandra', 7001: 'WebLogic', 7474: 'Neo4j',
    8000: 'HTTP-Alt', 8008: 'HTTP-Alt', 8080: 'HTTP-Proxy',
    8081: 'HTTP-Alt', 8443: 'HTTPS-Alt', 8888: 'HTTP-Alt',
    9000: 'SonarQube', 9042: 'Cassandra', 9090: 'Prometheus',
    9200: 'Elasticsearch', 9300: 'Elasticsearch', 11211: 'Memcached',
    27017: 'MongoDB', 27018: 'MongoDB', 28017: 'MongoDB-HTTP',
    50000: 'SAP', 50070: 'Hadoop',
}

HIGH_RISK_PORTS = {21, 22, 23, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 6379, 27017}

MOCK_DATA = {
    "subnet": "192.168.1.0/24",
    "timestamp": "2026-06-16T10:00:00",
    "gateway": {
        "ip": "192.168.1.1",
        "mac": "00:11:22:33:44:01",
        "hostname": "gateway.local",
        "open_ports": [
            {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 8.9p1 Ubuntu"},
            {"port": 80, "service": "HTTP", "status": "open", "server": "nginx/1.18.0", "title": "Cisco Router Admin"},
            {"port": 443, "service": "HTTPS", "status": "open", "server": "nginx/1.18.0", "title": "Cisco Router Admin"}
        ]
    },
    "hosts": [
        {
            "ip": "192.168.1.10",
            "mac": "00:0C:29:DD:EE:10",
            "hostname": "server01.local",
            "open_ports": [
                {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 9.0p1 Debian Linux 5.10.0"},
                {"port": 80, "service": "HTTP", "status": "open", "server": "Apache/2.4.54", "title": "Welcome to Server01"},
                {"port": 443, "service": "HTTPS", "status": "open", "server": "Apache/2.4.54", "title": "Welcome to Server01"},
                {"port": 3306, "service": "MySQL", "status": "open", "banner": "8.0.31"},
                {"port": 8080, "service": "HTTP-Proxy", "status": "open", "server": "Tomcat/9.0.65", "title": "Tomcat Web App"}
            ]
        },
        {
            "ip": "192.168.1.11",
            "mac": "00:25:9C:DD:EE:11",
            "hostname": "server02.local",
            "open_ports": [
                {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 8.4p1 RHEL Linux 4.18.0"},
                {"port": 5432, "service": "PostgreSQL", "status": "open", "banner": "14.5"},
                {"port": 6379, "service": "Redis", "status": "open", "banner": "Redis 7.0.5"}
            ]
        },
        {
            "ip": "192.168.1.20",
            "mac": "00:25:00:DD:EE:20",
            "hostname": "desktop-01.local",
            "open_ports": [
                {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 9.1p1 Ubuntu Linux 5.15.0"},
                {"port": 3389, "service": "RDP", "status": "open"},
                {"port": 5900, "service": "VNC", "status": "open"}
            ]
        },
        {
            "ip": "192.168.1.21",
            "mac": "00:1C:C0:DD:EE:21",
            "hostname": "desktop-02.local",
            "open_ports": [
                {"port": 135, "service": "RPC", "status": "open"},
                {"port": 139, "service": "NetBIOS", "status": "open"},
                {"port": 445, "service": "SMB", "status": "open"},
                {"port": 3389, "service": "RDP", "status": "open"}
            ]
        },
        {
            "ip": "192.168.1.30",
            "mac": "00:11:92:DD:EE:30",
            "hostname": "nas.local",
            "open_ports": [
                {"port": 139, "service": "NetBIOS", "status": "open"},
                {"port": 445, "service": "SMB", "status": "open"},
                {"port": 5000, "service": "Flask", "status": "open", "server": "lighttpd/1.4.67", "title": "Synology DSM"},
                {"port": 8080, "service": "HTTP-Proxy", "status": "open", "server": "lighttpd/1.4.67", "title": "Synology NAS Dashboard"}
            ]
        },
        {
            "ip": "192.168.1.40",
            "mac": "00:40:8B:DD:EE:40",
            "hostname": "printer.local",
            "open_ports": [
                {"port": 80, "service": "HTTP", "status": "open", "server": "HP HTTP Server", "title": "HP LaserJet Configuration"},
                {"port": 443, "service": "HTTPS", "status": "open", "server": "HP HTTP Server"},
                {"port": 515, "service": "LPD", "status": "open"},
                {"port": 631, "service": "IPP", "status": "open"},
                {"port": 9100, "service": "JetDirect", "status": "open"}
            ]
        },
        {
            "ip": "192.168.1.50",
            "mac": "00:26:57:DD:EE:50",
            "hostname": "iot-gateway.local",
            "open_ports": [
                {"port": 22, "service": "SSH", "status": "open", "banner": "Dropbear 2022.83"},
                {"port": 1883, "service": "MQTT", "status": "open"},
                {"port": 8080, "service": "HTTP-Proxy", "status": "open", "server": "Mosquitto HTTP"}
            ]
        },
        {
            "ip": "192.168.1.60",
            "mac": "00:1E:8F:DD:EE:60",
            "hostname": "dev-server.local",
            "open_ports": [
                {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 9.2p1 Arch Linux 6.1.0"},
                {"port": 80, "service": "HTTP", "status": "open", "server": "nginx/1.24.0", "title": "Dev Server"},
                {"port": 3000, "service": "Node.js", "status": "open", "server": "Express", "title": "Dev Dashboard"},
                {"port": 5000, "service": "Flask", "status": "open", "server": "Werkzeug/2.3.6", "title": "Flask API"},
                {"port": 5432, "service": "PostgreSQL", "status": "open", "banner": "15.3"},
                {"port": 27017, "service": "MongoDB", "status": "open", "banner": "MongoDB 6.0.6"}
            ]
        },
        {
            "ip": "192.168.1.70",
            "mac": "00:18:8B:DD:EE:70",
            "hostname": "monitor.local",
            "open_ports": [
                {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 9.1p1 Ubuntu Linux 5.15.0"},
                {"port": 3000, "service": "Grafana", "status": "open", "server": "Grafana", "title": "Grafana"},
                {"port": 5601, "service": "Kibana", "status": "open", "server": "Kibana", "title": "Kibana"},
                {"port": 9090, "service": "Prometheus", "status": "open", "server": "Prometheus", "title": "Prometheus"},
                {"port": 9200, "service": "Elasticsearch", "status": "open", "server": "Elasticsearch 8.8.2"}
            ]
        }
    ]
}


LINK_QUALITY_MAP = {
    "excellent": {"name": "优秀", "color": "#00C853", "width": 5, "style": "solid", "max_ms": 5},
    "good": {"name": "良好", "color": "#FFD600", "width": 3, "style": "solid", "max_ms": 20},
    "fair": {"name": "一般", "color": "#FF9100", "width": 2, "style": "solid", "max_ms": 100},
    "poor": {"name": "差", "color": "#D50000", "width": 1, "style": "dashed", "max_ms": float("inf")},
}


def get_link_quality(latency_ms: float) -> str:
    if latency_ms < 5:
        return "excellent"
    elif latency_ms < 20:
        return "good"
    elif latency_ms < 100:
        return "fair"
    else:
        return "poor"


class BandwidthEstimator:
    def __init__(self, timeout=2, mock=False):
        self.timeout = timeout
        self.mock = mock

    def measure_latency(self, ip: str, port: int = 80, count: int = 10) -> Dict:
        latencies = []
        errors = 0
        for i in range(count):
            try:
                if self.mock:
                    delay = random.uniform(1, 80)
                    latencies.append(delay)
                else:
                    start = time.time()
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(self.timeout)
                    result = sock.connect_ex((ip, port))
                    elapsed = (time.time() - start) * 1000
                    sock.close()
                    if result == 0:
                        latencies.append(elapsed)
                    else:
                        errors += 1
            except Exception as e:
                errors += 1
            time.sleep(0.1)
        if latencies:
            avg = sum(latencies) / len(latencies)
            return {
                "ip": ip,
                "port": port,
                "count": count,
                "min": min(latencies),
                "avg": avg,
                "max": max(latencies),
                "jitter": statistics.stdev(latencies) if len(latencies) > 1 else 0,
                "loss_rate": errors / count,
                "latencies": latencies,
                "quality": get_link_quality(avg)
            }
        return {
            "ip": ip,
            "port": port,
            "count": count,
            "min": None,
            "avg": None,
            "max": None,
            "jitter": None,
            "loss_rate": 1.0,
            "latencies": [],
            "quality": "poor"
        }

    def measure_host(self, ip: str, ports: List[int] = None, count: int = 10) -> Dict:
        if ports is None:
            ports = [80, 443, 22]
        results = []
        for port in ports:
            r = self.measure_latency(ip, port, count)
            results.append(r)
        valid = [r for r in results if r.get("avg") is not None]
        if valid:
            avg_latency = sum(r["avg"] for r in valid) / len(valid)
            quality = get_link_quality(avg_latency)
            return {
                "ip": ip,
                "avg_latency": avg_latency,
                "quality": quality,
                "quality_name": LINK_QUALITY_MAP[quality]["name"],
                "per_port": results
            }
        return {"ip": ip, "avg_latency": None, "quality": "poor", "quality_name": "无法测量"}

    def measure_all(self, hosts: List[Dict]) -> Dict[str, Dict]:
        results = {}
        for host in hosts:
            ip = host["ip"]
            ports = [p["port"] for p in host.get("open_ports", [])[:3]]
            if not ports:
                ports = [80]
            results[ip] = self.measure_host(ip, ports)
        return results


class AlertRuleEngine:
    def __init__(self, rules_file="rules.yaml", alerts_file="alerts.jsonl"):
        self.rules_file = rules_file
        self.alerts_file = alerts_file
        self.rules = self._load_rules()
        self.known_hosts = set()
        self.known_ports = defaultdict(set)

    def _load_rules(self) -> List[Dict]:
        if os.path.exists(self.rules_file):
            with open(self.rules_file, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or []
        return self._default_rules()

    def _default_rules(self) -> List[Dict]:
        default = [
            {"id": "R001", "type": "new_host", "enabled": True, "severity": "INFO", "description": "发现新主机时告警"},
            {"id": "R002", "type": "high_risk", "enabled": True, "severity": "CRITICAL", "description": "发现高风险端口暴露时告警", "params": {"ports": [21, 23, 135, 139, 445]}},
            {"id": "R003", "type": "port_closed", "enabled": True, "severity": "WARNING", "description": "关键服务端口关闭时告警", "params": {"ports": [22, 80, 443]}},
            {"id": "R004", "type": "vendor_unknown", "enabled": True, "severity": "WARNING", "description": "出现未知厂商MAC时告警"},
            {"id": "R005", "type": "latency_spike", "enabled": True, "severity": "WARNING", "description": "延迟突然升高超过阈值时告警", "params": {"threshold": 100}},
        ]
        self._save_rules(default)
        return default

    def _save_rules(self, rules: List[Dict]):
        with open(self.rules_file, "w", encoding="utf-8") as f:
            yaml.dump(rules, f, allow_unicode=True, default_flow_style=False)

    def list_rules(self) -> List[Dict]:
        return self.rules

    def add_rule(self, rule: Dict):
        self.rules.append(rule)
        self._save_rules(self.rules)

    def remove_rule(self, rule_id: str):
        self.rules = [r for r in self.rules if r.get("id") != rule_id]
        self._save_rules(self.rules)

    def test_rule(self, rule_id: str, scan_data: Dict) -> List[Dict]:
        alerts = []
        rule = next((r for r in self.rules if r.get("id") == rule_id), None)
        if rule:
            alerts = self._check_rule(rule, scan_data, {})
        return alerts

    def _log_alert(self, alert: Dict):
        alert["timestamp"] = datetime.now().isoformat()
        with open(self.alerts_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(alert, ensure_ascii=False) + "\n")

    def _print_alert(self, alert: Dict):
        severity = alert.get("severity", "INFO")
        colors = {"CRITICAL": "\033[91m", "WARNING": "\033[93m", "INFO": "\033[94m"}
        reset = "\033[0m"
        color = colors.get(severity, "")
        print(f"{color}[{severity}] {alert.get('rule_id')} {alert.get('description')}{reset}")
        print(f"    {alert.get('message', '')}")

    def _check_rule(self, rule: Dict, scan_data: Dict, prev_data: Dict) -> List[Dict]:
        if not rule.get("enabled", True):
            return []
        alerts = []
        rule_type = rule["type"]
        params = rule.get("params", {})

        if rule_type == "new_host":
            current_ips = {h["ip"] for h in scan_data.get("hosts", [])}
            prev_ips = {h["ip"] for h in prev_data.get("hosts", [])} if prev_data else set()
            new_ips = current_ips - self.known_hosts - prev_ips
            for ip in new_ips:
                host = next((h for h in scan_data["hosts"] if h["ip"] == ip), None)
                if host:
                    alerts.append({
                        "rule_id": rule["id"],
                        "type": rule_type,
                        "severity": rule.get("severity", "INFO"),
                        "description": rule["description"],
                        "message": f"新主机上线: {ip} ({host.get('mac', '')})",
                        "host": host
                    })

        elif rule_type == "port_opened":
            watch_ports = set(params.get("ports", []))
            prev_ports = defaultdict(set)
            if prev_data:
                for h in prev_data.get("hosts", []):
                    prev_ports[h["ip"]] = {p["port"] for p in h.get("open_ports", [])}
            for h in scan_data.get("hosts", []):
                ip = h["ip"]
                current = {p["port"] for p in h.get("open_ports", [])}
                opened = current & watch_ports - prev_ports.get(ip, set()) - self.known_ports.get(ip, set())
                for port in opened:
                    alerts.append({
                        "rule_id": rule["id"],
                        "type": rule_type,
                        "severity": rule.get("severity", "WARNING"),
                        "description": rule["description"],
                        "message": f"端口开放: {ip}:{port}",
                        "host": h,
                        "port": port
                    })

        elif rule_type == "port_closed":
            watch_ports = set(params.get("ports", []))
            prev_ports = defaultdict(set)
            if prev_data:
                for h in prev_data.get("hosts", []):
                    prev_ports[h["ip"]] = {p["port"] for p in h.get("open_ports", [])}
            for h in scan_data.get("hosts", []):
                ip = h["ip"]
                current = {p["port"] for p in h.get("open_ports", [])}
                closed = watch_ports & prev_ports.get(ip, set()) - current
                for port in closed:
                    alerts.append({
                        "rule_id": rule["id"],
                        "type": rule_type,
                        "severity": rule.get("severity", "WARNING"),
                        "description": rule["description"],
                        "message": f"端口关闭: {ip}:{port}",
                        "host": h,
                        "port": port
                    })

        elif rule_type == "high_risk":
            risk_ports = set(params.get("ports", HIGH_RISK_PORTS))
            for h in scan_data.get("hosts", []):
                for p in h.get("open_ports", []):
                    if p["port"] in risk_ports and p["port"] not in self.known_ports.get(h["ip"], set()):
                        alerts.append({
                            "rule_id": rule["id"],
                            "type": rule_type,
                            "severity": rule.get("severity", "CRITICAL"),
                            "description": rule["description"],
                            "message": f"高风险端口暴露: {h['ip']}:{p['port']} ({p['service']})",
                            "host": h,
                            "port": p["port"]
                        })

        elif rule_type == "vendor_unknown":
            for h in scan_data.get("hosts", []):
                vr = lookup_vendor(h.get("mac", ""))
                if vr.vendor == "Unknown" and h["ip"] not in self.known_hosts:
                    alerts.append({
                        "rule_id": rule["id"],
                        "type": rule_type,
                        "severity": rule.get("severity", "WARNING"),
                        "description": rule["description"],
                        "message": f"未知厂商设备: {h['ip']} ({h.get('mac', '')})",
                        "host": h,
                        "vendor_result": vr
                    })

        elif rule_type == "latency_spike":
            threshold = params.get("threshold", 100)
            if scan_data.get("latency"):
                for ip, lat in scan_data["latency"].items():
                    avg = lat.get("avg_latency")
                    if avg and avg > threshold:
                        alerts.append({
                            "rule_id": rule["id"],
                            "type": rule_type,
                            "severity": rule.get("severity", "WARNING"),
                            "description": rule["description"],
                            "message": f"延迟过高: {ip} 平均延迟 {avg:.1f}ms 超过阈值 {threshold}ms",
                            "host": {"ip": ip},
                            "latency": lat
                        })

        return alerts

    def process_scan(self, scan_data: Dict, prev_data: Dict = None) -> List[Dict]:
        all_alerts = []
        for rule in self.rules:
            alerts = self._check_rule(rule, scan_data, prev_data)
            all_alerts.extend(alerts)

        for alert in all_alerts:
            self._log_alert(alert)
            self._print_alert(alert)

        for h in scan_data.get("hosts", []):
            self.known_hosts.add(h["ip"])
            self.known_ports[h["ip"]] = {p["port"] for p in h.get("open_ports", [])}

        return all_alerts

    def get_history(self, limit: int = 100) -> List[Dict]:
        alerts = []
        if os.path.exists(self.alerts_file):
            with open(self.alerts_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            alerts.append(json.loads(line))
                        except:
                            pass
        return alerts[-limit:]


def parse_ports(ports_str):
    ports = set()
    for part in ports_str.split(','):
        part = part.strip()
        if '-' in part:
            start, end = part.split('-', 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def progress_bar(current, total, prefix='', length=40):
    percent = current / total if total > 0 else 0
    filled = int(length * percent)
    bar = '█' * filled + '░' * (length - filled)
    return f'\r{prefix} [{bar}] {current}/{total} ({percent*100:.1f}%)'


def detect_gateway(subnet):
    net = ipaddress.ip_network(subnet, strict=False)
    return str(net.network_address + 1)


class HostDiscovery:
    def __init__(self, subnet, interface=None, timeout=2):
        self.subnet = subnet
        self.interface = interface
        self.timeout = timeout
        self.hosts = []

    def arp_scan(self):
        try:
            from scapy.all import ARP, Ether, srp, conf
            if self.interface:
                conf.iface = self.interface
        except ImportError:
            return self._arp_scan_system()

        net = ipaddress.ip_network(self.subnet, strict=False)
        total = net.num_addresses - 2
        discovered = []

        print(f"[*] ARP扫描网段: {self.subnet}")
        print(f"[*] 使用scapy发送ARP请求...")

        arp = ARP(pdst=str(net))
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp

        try:
            result = srp(packet, timeout=self.timeout, verbose=0)[0]
            for sent, received in result:
                mac = received.hwsrc
                ip = received.psrc
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except socket.herror:
                    hostname = None
                discovered.append({
                    "ip": ip,
                    "mac": mac,
                    "hostname": hostname
                })
            discovered.sort(key=lambda x: ipaddress.ip_address(x["ip"]))
        except Exception as e:
            print(f"[!] scapy扫描失败: {e}，使用系统工具...")
            return self._arp_scan_system()

        return discovered

    def _arp_scan_system(self):
        net = ipaddress.ip_network(self.subnet, strict=False)
        total = net.num_addresses - 2
        discovered = []
        gateway = detect_gateway(self.subnet)

        print(f"[*] ARP扫描网段: {self.subnet} (通过系统工具)")
        print(f"[*] 正在Ping所有地址填充ARP缓存...")

        ips = list(net.hosts())
        threads = []
        results = {}
        lock = threading.Lock()

        def ping_ip(ip):
            ip_str = str(ip)
            try:
                if sys.platform == "win32":
                    cmd = f"ping -n 1 -w {self.timeout * 1000} {ip_str}"
                else:
                    cmd = f"ping -c 1 -W {self.timeout} {ip_str} > /dev/null 2>&1"
                result = os.system(cmd) == 0
                if result:
                    try:
                        hostname = socket.gethostbyaddr(ip_str)[0]
                    except socket.herror:
                        hostname = None
                    with lock:
                        results[ip_str] = {"ip": ip_str, "alive": True, "hostname": hostname}
            except:
                pass

        for i, ip in enumerate(ips):
            t = threading.Thread(target=ping_ip, args=(ip,))
            threads.append(t)
            t.start()
            if len(threads) >= 50:
                for t in threads:
                    t.join()
                threads = []
            if (i + 1) % 10 == 0 or i == len(ips) - 1:
                alive = sum(1 for r in results.values() if r.get("alive"))
                sys.stdout.write(progress_bar(i + 1, len(ips), f"[*] Ping扫描"))
                sys.stdout.flush()

        for t in threads:
            t.join()
        sys.stdout.write("\n")

        print(f"[*] 读取ARP表获取MAC地址...")
        arp_output = ""
        try:
            if sys.platform == "darwin":
                cmd = ["arp", "-a"]
                if self.interface:
                    cmd = ["arp", "-a", "-i", self.interface]
                arp_output = subprocess.check_output(cmd).decode("utf-8", errors="ignore")
            elif sys.platform == "linux":
                cmd = ["arp", "-n"]
                if self.interface:
                    cmd = ["arp", "-n", "-i", self.interface]
                arp_output = subprocess.check_output(cmd).decode("utf-8", errors="ignore")
            elif sys.platform == "win32":
                arp_output = subprocess.check_output(["arp", "-a"]).decode("gbk", errors="ignore")
        except Exception as e:
            print(f"[!] 无法读取ARP表: {e}")

        mac_map = {}
        for line in arp_output.splitlines():
            line = line.strip()
            if sys.platform == "darwin":
                m = re.search(r'\(([\d.]+)\)\s+at\s+([0-9a-f:]+)', line, re.I)
                if m:
                    mac_map[m.group(1)] = m.group(2)
            elif sys.platform == "linux":
                parts = line.split()
                if len(parts) >= 3 and '.' in parts[0]:
                    mac_map[parts[0]] = parts[2]
            elif sys.platform == "win32":
                parts = line.split()
                if len(parts) >= 3 and '-' in parts[1]:
                    mac_map[parts[0]] = parts[1].replace('-', ':')

        for ip_str, info in results.items():
            if info.get("alive"):
                discovered.append({
                    "ip": ip_str,
                    "mac": mac_map.get(ip_str, "00:00:00:00:00:00"),
                    "hostname": info.get("hostname")
                })

        discovered.sort(key=lambda x: ipaddress.ip_address(x["ip"]))
        return discovered

    def run(self):
        self.hosts = self.arp_scan()
        print(f"\n[+] 发现 {len(self.hosts)} 台在线主机")
        for h in self.hosts:
            tag = " [GATEWAY]" if detect_gateway(self.subnet) == h["ip"] else ""
            hostname = f" ({h['hostname']})" if h.get("hostname") else ""
            print(f"    {h['ip']:20s} {h['mac']:20s}{hostname}{tag}")
        return self.hosts


class PortScanner:
    def __init__(self, hosts, ports=None, timeout=2, max_threads=100):
        self.hosts = hosts
        self.ports = ports if ports else TOP_PORTS
        self.timeout = timeout
        self.max_threads = max_threads
        self.results = []

    def scan_single_port(self, ip, port, result_queue):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((ip, port))
            if result == 0:
                result_queue.put((ip, port, "open"))
            elif result == 11:
                result_queue.put((ip, port, "filtered"))
            else:
                result_queue.put((ip, port, "closed"))
            sock.close()
        except socket.timeout:
            result_queue.put((ip, port, "filtered"))
        except:
            result_queue.put((ip, port, "closed"))

    def run(self):
        print(f"\n[*] 开始端口扫描，共 {len(self.hosts)} 台主机，{len(self.ports)} 个端口")
        total = len(self.hosts) * len(self.ports)
        current = 0

        for host in self.hosts:
            ip = host["ip"]
            print(f"\n[*] 扫描主机: {ip}")
            result_queue = queue.Queue()
            threads = []
            host_open_ports = []

            for port in self.ports:
                t = threading.Thread(target=self.scan_single_port, args=(ip, port, result_queue))
                threads.append(t)
                t.start()
                if len(threads) >= self.max_threads:
                    for t in threads:
                        t.join()
                    threads = []

            for t in threads:
                t.join()

            port_results = {}
            while not result_queue.empty():
                pip, pport, pstatus = result_queue.get()
                port_results[pport] = pstatus

            for port in self.ports:
                status = port_results.get(port, "closed")
                if status == "open":
                    service = PORT_SERVICE_MAP.get(port, f"Unknown-{port}")
                    entry = {"port": port, "service": service, "status": status}
                    host_open_ports.append(entry)
                    print(f"    [+] {port:>6d}/TCP {service:15s} {status}")

            host["open_ports"] = host_open_ports

        return self.hosts


class ServiceIdentifier:
    def __init__(self, hosts, timeout=3):
        self.hosts = hosts
        self.timeout = timeout

    def grab_http_info(self, ip, port, use_https=False):
        import urllib.request
        import ssl

        protocol = "https" if use_https else "http"
        url = f"{protocol}://{ip}:{port}/"
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        server_header = None
        title = None

        try:
            req = urllib.request.Request(url, headers={"User-Agent": "NetScan/1.0"})
            resp = urllib.request.urlopen(req, timeout=self.timeout, context=ctx if use_https else None)
            server_header = resp.headers.get("Server")
            content = resp.read(4096).decode("utf-8", errors="ignore")
            m = re.search(r'<title[^>]*>([^<]+)</title>', content, re.I | re.S)
            if m:
                title = m.group(1).strip()
        except Exception as e:
            pass

        return server_header, title

    def grab_ssh_banner(self, ip, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            banner = sock.recv(256).decode("utf-8", errors="ignore").strip()
            sock.close()
            return banner or None
        except:
            return None

    def grab_banner_generic(self, ip, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((ip, port))
            try:
                sock.send(b"\r\n\r\n")
            except:
                pass
            data = sock.recv(256).decode("utf-8", errors="ignore").strip()
            sock.close()
            return data[:128] if data else None
        except:
            return None

    def run(self):
        print(f"\n[*] 开始服务识别，共 {len(self.hosts)} 台主机")
        for host in self.hosts:
            ip = host["ip"]
            ports = host.get("open_ports", [])
            for port_info in ports:
                port = port_info["port"]
                service = port_info["service"]

                if service in ("HTTP", "HTTP-Alt", "Flask", "Grafana", "Kibana", "Prometheus", "SonarQube",
                               "Tomcat/9.0.65", "HTTP-Proxy", "Node.js", "Express", "Werkzeug/2.3.6",
                               "Elasticsearch", "lighttpd/1.4.67", "HP HTTP Server", "nginx/1.24.0",
                               "nginx/1.18.0", "Apache/2.4.54", "MongoDB-HTTP", "Mosquitto HTTP"):
                    server, title = self.grab_http_info(ip, port, use_https=False)
                    if server:
                        port_info["server"] = server
                    if title:
                        port_info["title"] = title

                if service in ("HTTPS", "HTTPS-Alt"):
                    server, title = self.grab_http_info(ip, port, use_https=True)
                    if server:
                        port_info["server"] = server
                    if title:
                        port_info["title"] = title

                if service == "SSH":
                    banner = self.grab_ssh_banner(ip, port)
                    if banner:
                        port_info["banner"] = banner

                if service in ("MySQL", "PostgreSQL", "MongoDB", "Redis", "FTP", "SMTP", "POP3", "IMAP"):
                    if "banner" not in port_info:
                        banner = self.grab_banner_generic(ip, port)
                        if banner:
                            port_info["banner"] = banner[:80]

        return self.hosts


class TopologyVisualizer:
    def __init__(self, scan_data, group_by="none"):
        self.scan_data = scan_data
        self.gateway = scan_data.get("gateway")
        self.hosts = scan_data.get("hosts", [])
        self.latency = scan_data.get("latency", {})
        self.group_by = group_by
        self.os_fingerprinter = OSFingerprinter()
        self.os_results = {}
        self.vendor_results = {}
        for host in self.hosts:
            self.os_results[host["ip"]] = self.os_fingerprinter.fingerprint(host)
            self.vendor_results[host["ip"]] = lookup_vendor(host.get("mac", ""))
        if self.gateway:
            self.os_results[self.gateway["ip"]] = self.os_fingerprinter.fingerprint(self.gateway)
            self.vendor_results[self.gateway["ip"]] = lookup_vendor(self.gateway.get("mac", ""))

    def generate_ascii(self):
        lines = []
        gw = self.gateway
        hosts = self.hosts

        lines.append("")
        lines.append("=" * 60)
        lines.append("                   局域网拓扑图 (ASCII)")
        lines.append("=" * 60)
        lines.append("")

        gw_label = ""
        if gw:
            ports_str = ",".join(str(p["port"]) for p in gw.get("open_ports", []))
            gw_label = f"{gw['ip']} | {gw['mac']} | 端口:[{ports_str}]"
        else:
            gw_ip = detect_gateway(self.scan_data.get("subnet", "192.168.1.0/24"))
            gw_label = f"{gw_ip} | GATEWAY"

        lines.append(f"                        {'─' * (len(gw_label) + 6)}")
        lines.append(f"                      ╱                        ╲")
        lines.append(f"          ┌────────╱                            ╲────────┐")
        lines.append(f"          │       ╲   {gw_label}   ╱       │")
        lines.append(f"          │        {'─' * (len(gw_label) + 6)}        │")
        lines.append(f"          │          ╲              ╱          │")

        n = len(hosts)
        if n == 0:
            lines.append("          │                                      │")
            lines.append("          │            (无发现主机)               │")
        else:
            for i in range(0, n, 3):
                batch = hosts[i:i+3]
                lines.append("          │                                      │")
                connectors = []
                for h in batch:
                    connectors.append("│")
                lines.append("          │   " + "      ".join("╱    ╲" for _ in batch) + "   │")
                host_lines = []
                for h in batch:
                    ports = h.get("open_ports", [])
                    ports_str = ",".join(str(p["port"]) for p in ports[:6])
                    if len(ports) > 6:
                        ports_str += "+"
                    label = f"{h['ip']}:{ports_str}" if ports_str else h['ip']
                    box = f"[{label:^20s}]"
                    host_lines.append(box)
                lines.append("          │  " + "  ".join(host_lines) + "  │")

        lines.append("          └──────────────────────────────────────┘")
        lines.append("")
        lines.append("图例: ── 连接    ╱╲ 分支    [IP:端口] 主机节点")
        lines.append("")

        return "\n".join(lines)

    def generate_dot(self, filepath):
        lines = []
        lines.append("digraph NetworkTopology {")
        lines.append("    rankdir=LR;")
        lines.append("    node [shape=box, style=filled, fillcolor=lightblue, fontname=Arial];")
        lines.append("    edge [color=gray];")
        lines.append("")

        gw = self.gateway
        subnet = self.scan_data.get("subnet", "Unknown")

        if gw:
            gw_id = "gateway"
            ports_str = "\\n".join(f"{p['port']}/{p['service']}" for p in gw.get("open_ports", []))
            gw_label = f"GATEWAY\\n{gw['ip']}\\n{gw['mac']}"
            if ports_str:
                gw_label += f"\\n---开放端口---\\n{ports_str}"
            lines.append(f'    {gw_id} [label="{gw_label}", fillcolor=gold, shape=box3d];')
            lines.append("")

        for i, host in enumerate(self.hosts):
            host_id = f"host_{i}"
            ports = host.get("open_ports", [])
            ports_str = "\\n".join(f"{p['port']}/{p['service']}" for p in ports)
            label = f"主机 {i+1}\\n{host['ip']}\\n{host['mac']}"
            if host.get("hostname"):
                label += f"\\n{host['hostname']}"
            if ports_str:
                label += f"\\n---开放端口---\\n{ports_str}"
            color = "lightgreen" if any(p["port"] in HIGH_RISK_PORTS for p in ports) else "lightblue"
            shape = "ellipse" if not ports else "box"
            lines.append(f'    {host_id} [label="{label}", fillcolor={color}, shape={shape}];')

        lines.append("")
        lines.append("    // 拓扑连接")
        gw_id = "gateway"
        for i in range(len(self.hosts)):
            lines.append(f"    {gw_id} -> host_{i};")

        lines.append("")
        lines.append(f"    label = \"局域网拓扑图 - {subnet}\";")
        lines.append("    labelloc = \"t\";")
        lines.append("    fontsize = 18;")
        lines.append("}")

        with open(filepath, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        return filepath

    def generate_html(self, filepath):
        gw = self.gateway
        hosts = self.hosts
        subnet = self.scan_data.get("subnet", "Unknown")
        timestamp = self.scan_data.get("timestamp", datetime.now().isoformat())

        gw_ip = gw["ip"] if gw else detect_gateway(subnet)
        gw_mac = gw["mac"] if gw else "Unknown"
        gw_ports = gw.get("open_ports", []) if gw else []
        gw_os = self.os_results.get(gw_ip)

        width = 1400
        height = 900
        gw_x, gw_y = width // 2, height // 2
        gw_r = 75

        host_r = 55
        radius = 300
        n = max(len(hosts), 1)

        node_positions = {}
        node_defs = []
        edge_defs = []
        group_defs = []
        host_info_json = []

        groups = {}
        if self.group_by == "subnet":
            groups = infer_subnets(hosts)
        elif self.group_by == "vlan":
            groups = infer_vlans(hosts)
        else:
            groups = {"All Hosts": hosts}

        group_colors = ["#E3F2FD", "#E8F5E9", "#FFF3E0", "#FCE4EC", "#F3E5F5", "#FFFDE7", "#E0F7FA", "#FBE9E7"]
        group_idx = 0

        host_idx_map = {}
        current_host_idx = 0

        for group_name, group_hosts in groups.items():
            host_indices = []
            for host in group_hosts:
                host_idx_map[host["ip"]] = current_host_idx
                host_indices.append(current_host_idx)
                current_host_idx += 1

            min_x, max_x = width, 0
            min_y, max_y = height, 0

            for idx_in_group, host in enumerate(group_hosts):
                global_idx = host_idx_map[host["ip"]]
                if len(groups) == 1:
                    angle = (2 * 3.1415926 * global_idx) / n - 3.1415926 / 2
                    hx = int(gw_x + radius * 0.85 * (global_idx - (n - 1) / 2) * 0.8)
                    hy = int(gw_y + 180 * (global_idx % 2 - 0.5) * 1.5)
                    if n > 6:
                        hx = int(gw_x + radius * 3.1415926 / (n / 2 + 1) * 1.2 * (global_idx - n / 2))
                        hy = int(gw_y + 200 * (global_idx % 2 - 0.5) + (global_idx // 3 - n // 6) * 100)
                else:
                    row = global_idx // 3
                    col = global_idx % 3
                    group_offset_x = (group_idx % 2 - 0.5) * 400
                    group_offset_y = (group_idx // 2 - len(groups) // 4) * 300
                    hx = int(gw_x + group_offset_x + (col - 1) * 150)
                    hy = int(gw_y + group_offset_y + row * 120 - 50)

                node_positions[host["ip"]] = (hx, hy)
                min_x = min(min_x, hx - host_r - 20)
                max_x = max(max_x, hx + host_r + 20)
                min_y = min(min_y, hy - host_r - 20)
                max_y = max(max_y, hy + host_r + 20)

                ports = host.get("open_ports", [])
                os_result = self.os_results.get(host["ip"])
                vendor_result = self.vendor_results.get(host["ip"])
                os_color = os_result.color if os_result else "#9E9E9E"
                os_icon = os_result.icon if os_result else "❓"
                os_name = os_result.os_name if os_result else "Unknown"

                lat = self.latency.get(host["ip"], {})
                lat_ms = lat.get("avg_latency")
                if lat_ms is not None:
                    quality = get_link_quality(lat_ms)
                    link_info = LINK_QUALITY_MAP[quality]
                    edge_color = link_info["color"]
                    edge_width = link_info["width"]
                    edge_style = link_info["style"]
                    stroke_dasharray = "10,5" if edge_style == "dashed" else "none"
                else:
                    edge_color = "#666"
                    edge_width = 2
                    stroke_dasharray = "none"

                edge_defs.append(
                    f'    <line x1="{gw_x}" y1="{gw_y}" x2="{hx}" y2="{hy}" stroke="{edge_color}" stroke-width="{edge_width}" stroke-dasharray="{stroke_dasharray}"/>'
                )

                node_defs.append(f'''
    <g class="node" data-host-idx="{host_idx_map[host['ip']]}" onclick="showHostDetail({host_idx_map[host['ip']]})" style="cursor:pointer;">
      <circle cx="{hx}" cy="{hy}" r="{host_r}" fill="{os_color}" stroke="#333" stroke-width="2" opacity="0.9"/>
      <text x="{hx}" y="{hy - 15}" text-anchor="middle" font-size="20">{os_icon}</text>
      <text x="{hx}" y="{hy + 5}" text-anchor="middle" font-size="11" font-weight="bold" fill="#fff">{host['ip']}</text>
      <text x="{hx}" y="{hy + 20}" text-anchor="middle" font-size="9" fill="#fff" opacity="0.9">{os_name[:12]}</text>
      <text x="{hx}" y="{hy + 32}" text-anchor="middle" font-size="8" fill="#fff" opacity="0.8">{len(ports)}个端口</text>
    </g>''')

                host_info_json.append({
                    "ip": host["ip"],
                    "mac": host["mac"],
                    "hostname": host.get("hostname"),
                    "open_ports": ports,
                    "os": os_name,
                    "os_confidence": os_result.confidence if os_result else 0,
                    "vendor": vendor_result.vendor if vendor_result else "Unknown",
                    "vendor_category": vendor_result.category if vendor_result else "Unknown",
                    "latency": lat_ms,
                    "latency_quality": lat.get("quality_name")
                })

            if len(groups) > 1:
                fill_color = group_colors[group_idx % len(group_colors)]
                group_defs.append(f'''
    <rect x="{min_x}" y="{min_y}" width="{max_x - min_x}" height="{max_y - min_y}"
          fill="{fill_color}" stroke="#999" stroke-width="2" stroke-dasharray="5,5" rx="10" opacity="0.3"/>
    <text x="{(min_x + max_x) / 2}" y="{min_y + 15}" text-anchor="middle" font-size="12" font-weight="bold" fill="#333">{group_name}</text>''')
            group_idx += 1

        os_legend_items = []
        unique_os = set()
        for os_result in self.os_results.values():
            if os_result.os_name not in unique_os:
                unique_os.add(os_result.os_name)
                os_legend_items.append(f'<div class="legend-item"><div class="legend-box" style="background: {os_result.color}; border-color: #333;"></div> {os_result.icon} {os_result.os_name}</div>')

        latency_legend = ""
        if self.latency:
            latency_legend = f'''
    <div class="legend-item"><div style="width:30px;height:5px;background:#00C853;"></div> 优秀(＜5ms)</div>
    <div class="legend-item"><div style="width:20px;height:4px;background:#FFD600;"></div> 良好(5-20ms)</div>
    <div class="legend-item"><div style="width:15px;height:3px;background:#FF9100;"></div> 一般(20-100ms)</div>
    <div class="legend-item"><div style="width:10px;height:2px;background:#D50000;border:1px dashed #D50000;"></div> 差(＞100ms)</div>'''

        html = f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>局域网拓扑图 - {subnet}</title>
<style>
  body {{ margin: 0; padding: 20px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f5f5f5; }}
  .container {{ max-width: 1600px; margin: 0 auto; }}
  h1 {{ color: #333; text-align: center; }}
  .info-bar {{ background: #fff; padding: 12px 20px; border-radius: 8px; margin-bottom: 15px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); display: flex; gap: 30px; flex-wrap: wrap; }}
  .info-item {{ font-size: 14px; }}
  .info-item strong {{ color: #555; }}
  svg {{ background: #fff; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); display: block; margin: 0 auto; }}
  .node:hover circle {{ stroke-width: 4; filter: brightness(1.2); }}
  .detail-panel {{ position: fixed; right: 20px; top: 100px; width: 400px; max-height: 550px; overflow-y: auto; background: #fff; border-radius: 8px; box-shadow: 0 4px 16px rgba(0,0,0,0.2); padding: 20px; display: none; z-index: 100; }}
  .detail-panel h3 {{ margin-top: 0; color: #333; border-bottom: 2px solid #eee; padding-bottom: 8px; }}
  .detail-panel .close-btn {{ float: right; cursor: pointer; background: #eee; border: none; padding: 4px 10px; border-radius: 4px; font-size: 14px; }}
  .detail-panel table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  .detail-panel th, .detail-panel td {{ border: 1px solid #eee; padding: 6px 10px; text-align: left; }}
  .detail-panel th {{ background: #f9f9f9; }}
  .risk-tag {{ background: #ffe0e0; color: #c00; padding: 2px 6px; border-radius: 3px; font-size: 11px; }}
  .os-tag {{ background: #e3f2fd; color: #1565c0; padding: 2px 6px; border-radius: 3px; font-size: 11px; }}
  .legend {{ margin-top: 15px; background: #fff; padding: 12px 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); display: flex; gap: 20px; font-size: 12px; align-items: center; justify-content: center; flex-wrap: wrap; }}
  .legend-item {{ display: flex; align-items: center; gap: 6px; }}
  .legend-box {{ width: 18px; height: 18px; border-radius: 4px; border: 2px solid; }}
</style>
</head>
<body>
<div class="container">
  <h1>🖧 局域网拓扑图</h1>
  <div class="info-bar">
    <div class="info-item"><strong>网段:</strong> {subnet}</div>
    <div class="info-item"><strong>主机数:</strong> {len(hosts)}</div>
    <div class="info-item"><strong>开放端口:</strong> {sum(len(h.get('open_ports', [])) for h in hosts)}</div>
    <div class="info-item"><strong>扫描时间:</strong> {timestamp}</div>
    <div class="info-item"><strong>网关:</strong> {gw_ip}</div>
    <div class="info-item"><strong>分组:</strong> {'按' + self.group_by if self.group_by != 'none' else '无'}</div>
  </div>

  <svg width="{width}" height="{height}" viewBox="0 0 {width} {height}">
    <defs>
      <radialGradient id="gwGrad" cx="50%" cy="50%" r="50%">
        <stop offset="0%" stop-color="#FFD700"/>
        <stop offset="100%" stop-color="#FFA500"/>
      </radialGradient>
      <filter id="shadow" x="-20%" y="-20%" width="140%" height="140%">
        <feDropShadow dx="2" dy="2" stdDeviation="3" flood-opacity="0.3"/>
      </filter>
    </defs>

    <!-- 分组框 -->
{''.join(group_defs)}

    <!-- 连接线路 -->
{''.join(edge_defs)}

    <!-- 中心网关 -->
    <g class="node" onclick="showHostDetail(-1)" style="cursor:pointer;" filter="url(#shadow)">
      <circle cx="{gw_x}" cy="{gw_y}" r="{gw_r}" fill="url(#gwGrad)" stroke="#8B4513" stroke-width="3"/>
      <text x="{gw_x}" y="{gw_y - 15}" text-anchor="middle" font-size="20">🌐</text>
      <text x="{gw_x}" y="{gw_y + 8}" text-anchor="middle" font-size="12" font-weight="bold" fill="#000">{gw_ip}</text>
      <text x="{gw_x}" y="{gw_y + 24}" text-anchor="middle" font-size="10" fill="#333">{gw_os.os_name[:12] if gw_os else 'Router'}</text>
      <text x="{gw_x}" y="{gw_y + 40}" text-anchor="middle" font-size="9" fill="#555">{len(gw_ports)}个端口</text>
    </g>

    <!-- 主机节点 -->
{''.join(node_defs)}
  </svg>

  <div class="legend">
    <div class="legend-item"><div class="legend-box" style="background: linear-gradient(#FFD700, #FFA500); border-color: #8B4513;"></div> 网关</div>
    {''.join(os_legend_items)}
    {latency_legend}
    <div class="legend-item"><strong>提示:</strong> 点击节点查看详细信息</div>
  </div>
</div>

<div class="detail-panel" id="detailPanel">
  <button class="close-btn" onclick="document.getElementById('detailPanel').style.display='none'">关闭 ✕</button>
  <h3 id="detailTitle">主机详情</h3>
  <div id="detailContent"></div>
</div>

<script>
const hosts = {json.dumps(host_info_json, ensure_ascii=False, indent=2)};
const gateway = {json.dumps(gw, ensure_ascii=False) if gw else '{"ip": "'+gw_ip+'", "mac": "'+gw_mac+'", "open_ports": '+json.dumps(gw_ports)+', "os": "'+(gw_os.os_name if gw_os else 'Router')+'"}'};

function showHostDetail(idx) {{
  let data = idx === -1 ? gateway : hosts[idx];
  let title = idx === -1 ? "🌐 网关信息" : "💻 主机 #"+(idx+1);
  document.getElementById("detailTitle").textContent = title;

  let html = `<p><strong>IP地址:</strong> ${{data.ip}}</p>`;
  html += `<p><strong>MAC地址:</strong> <code>${{data.mac}}</code></p>`;
  if (data.hostname) html += `<p><strong>主机名:</strong> ${{data.hostname}}</p>`;
  if (data.os) html += `<p><strong>操作系统:</strong> <span class="os-tag">${{data.os}}</span> ${{data.os_confidence ? '(置信度: ' + data.os_confidence + ')' : ''}}</p>`;
  if (data.vendor) html += `<p><strong>厂商:</strong> ${{data.vendor}} (${{data.vendor_category || 'Unknown'}})</p>`;
  if (data.latency != null) html += `<p><strong>平均延迟:</strong> ${{data.latency.toFixed(1)}}ms (${{data.latency_quality || '未知'}})</p>`;

  let ports = data.open_ports || [];
  if (ports.length > 0) {{
    html += `<h4 style="margin-top:16px;">开放端口 (${{ports.length}})</h4>`;
    html += '<table><tr><th>端口</th><th>服务</th><th>状态</th><th>详情</th><th>风险</th></tr>';
    ports.forEach(p => {{
      let risk = [21,22,23,135,139,445,1433,1521,3306,3389,5432,6379,27017].includes(p.port)
        ? '<span class="risk-tag">高风险</span>' : '';
      let detail = p.banner || (p.server ? p.server + (p.title ? ' | ' + p.title : '') : '') || '-';
      html += `<tr><td>${{p.port}}</td><td>${{p.service}}</td><td>${{p.status}}</td><td style="font-size:11px;">${{detail}}</td><td>${{risk}}</td></tr>`;
    }});
    html += '</table>';
  }} else {{
    html += '<p style="color:#666;">无开放端口</p>';
  }}

  document.getElementById("detailContent").innerHTML = html;
  document.getElementById("detailPanel").style.display = "block";
}}
</script>
</body>
</html>'''

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html)
        return filepath


class ChangeDetector:
    def __init__(self):
        pass

    def save_snapshot(self, scan_data, filepath):
        scan_data["snapshot_id"] = hashlib.md5(json.dumps(scan_data, sort_keys=True).encode()).hexdigest()[:12]
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(scan_data, f, ensure_ascii=False, indent=2)
        return filepath

    def load_snapshot(self, filepath):
        with open(filepath, "r", encoding="utf-8") as f:
            return json.load(f)

    def compare(self, snap1, snap2):
        result = {
            "new_hosts": [],
            "down_hosts": [],
            "changed_hosts": [],
            "summary": {}
        }

        snap1_hosts = {h["ip"]: h for h in snap1.get("hosts", [])}
        snap2_hosts = {h["ip"]: h for h in snap2.get("hosts", [])}

        snap1_ports = {}
        for h in snap1.get("hosts", []):
            snap1_ports[h["ip"]] = {p["port"] for p in h.get("open_ports", [])}
        snap2_ports = {}
        for h in snap2.get("hosts", []):
            snap2_ports[h["ip"]] = {p["port"] for p in h.get("open_ports", [])}

        all_ips = set(snap1_hosts.keys()) | set(snap2_hosts.keys())
        for ip in sorted(all_ips, key=lambda x: ipaddress.ip_address(x)):
            in1 = ip in snap1_hosts
            in2 = ip in snap2_hosts
            if in2 and not in1:
                result["new_hosts"].append(snap2_hosts[ip])
            elif in1 and not in2:
                result["down_hosts"].append(snap1_hosts[ip])
            else:
                ports1 = snap1_ports.get(ip, set())
                ports2 = snap2_ports.get(ip, set())
                opened = ports2 - ports1
                closed = ports1 - ports2
                if opened or closed:
                    result["changed_hosts"].append({
                        "ip": ip,
                        "mac": snap2_hosts[ip].get("mac"),
                        "opened_ports": sorted(opened),
                        "closed_ports": sorted(closed),
                        "snapshot1": snap1_hosts[ip],
                        "snapshot2": snap2_hosts[ip]
                    })

        result["summary"] = {
            "total_hosts_s1": len(snap1_hosts),
            "total_hosts_s2": len(snap2_hosts),
            "new_hosts_count": len(result["new_hosts"]),
            "down_hosts_count": len(result["down_hosts"]),
            "changed_hosts_count": len(result["changed_hosts"]),
            "total_ports_s1": sum(len(v) for v in snap1_ports.values()),
            "total_ports_s2": sum(len(v) for v in snap2_ports.values())
        }

        return result

    def print_comparison(self, result):
        s = result["summary"]
        print("\n" + "=" * 60)
        print("                    拓扑对比结果")
        print("=" * 60)
        print(f"\n📊 总览:")
        print(f"   快照1: {s['total_hosts_s1']} 台主机, {s['total_ports_s1']} 个开放端口")
        print(f"   快照2: {s['total_hosts_s2']} 台主机, {s['total_ports_s2']} 个开放端口")
        print()

        if result["new_hosts"]:
            print(f"🆕 新上线主机: {s['new_hosts_count']} 台")
            for h in result["new_hosts"]:
                ports = [p["port"] for p in h.get("open_ports", [])]
                print(f"   [+] {h['ip']:20s} {h['mac']:20s} 端口: {ports}")
            print()

        if result["down_hosts"]:
            print(f"⚠️  下线主机: {s['down_hosts_count']} 台")
            for h in result["down_hosts"]:
                ports = [p["port"] for p in h.get("open_ports", [])]
                print(f"   [-] {h['ip']:20s} {h['mac']:20s} 端口: {ports}")
            print()

        if result["changed_hosts"]:
            print(f"🔄 端口变化主机: {s['changed_hosts_count']} 台")
            for h in result["changed_hosts"]:
                print(f"   [~] {h['ip']:20s} {h['mac']:20s}")
                if h["opened_ports"]:
                    print(f"       + 新开端口: {h['opened_ports']}")
                if h["closed_ports"]:
                    print(f"       - 关闭端口: {h['closed_ports']}")
            print()

        if not result["new_hosts"] and not result["down_hosts"] and not result["changed_hosts"]:
            print("✅ 两次扫描结果无变化")
            print()

        return result


class ReportGenerator:
    def __init__(self, scan_data):
        self.scan_data = scan_data
        self.gateway = scan_data.get("gateway")
        self.hosts = scan_data.get("hosts", [])
        self.subnet = scan_data.get("subnet", "Unknown")

    def _collect_stats(self):
        stats = {
            "total_hosts": len(self.hosts),
            "total_open_ports": 0,
            "service_distribution": defaultdict(int),
            "risk_ports": [],
            "subnet_groups": defaultdict(list),
            "gateway": self.gateway
        }

        for host in self.hosts:
            ip = host["ip"]
            try:
                ipaddr = ipaddress.ip_address(ip)
                network = ipaddress.ip_network(f"{ip}/24", strict=False)
                stats["subnet_groups"][str(network)].append(host)
            except:
                stats["subnet_groups"]["unknown"].append(host)

            for p in host.get("open_ports", []):
                stats["total_open_ports"] += 1
                stats["service_distribution"][p["service"]] += 1
                if p["port"] in HIGH_RISK_PORTS:
                    stats["risk_ports"].append({
                        "ip": ip,
                        "mac": host.get("mac"),
                        "port": p["port"],
                        "service": p["service"]
                    })

        return stats

    def generate_text(self):
        stats = self._collect_stats()
        lines = []
        t = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        lines.append("")
        lines.append("=" * 70)
        lines.append("                       局域网扫描报告")
        lines.append("=" * 70)
        lines.append(f"📅 生成时间: {t}")
        lines.append(f"🌐 目标网段: {self.subnet}")
        lines.append(f"🔍 扫描来源: netscan.py")
        lines.append("")

        lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        lines.append("                       统计概览")
        lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        lines.append(f"  主机总数:            {stats['total_hosts']} 台")
        lines.append(f"  开放端口总数:        {stats['total_open_ports']} 个")
        lines.append(f"  平均端口/主机:       {stats['total_open_ports'] / max(stats['total_hosts'], 1):.1f} 个")
        lines.append(f"  有风险暴露端口:      {len(stats['risk_ports'])} 个")
        lines.append("")

        lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        lines.append("                       服务分布")
        lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        svc_sorted = sorted(stats["service_distribution"].items(), key=lambda x: -x[1])
        for svc, cnt in svc_sorted:
            bar_len = int(cnt / max(svc_sorted[0][1], 1) * 30)
            bar = "█" * bar_len
            lines.append(f"  {svc:20s} {cnt:>4d}  {bar}")
        lines.append("")

        lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        lines.append("                       按网段分组")
        lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        for subnet, hosts in sorted(stats["subnet_groups"].items()):
            lines.append(f"\n  📡 子网: {subnet}")
            lines.append(f"     主机数: {len(hosts)} 台")
            for host in sorted(hosts, key=lambda x: ipaddress.ip_address(x["ip"])):
                ports = [p["port"] for p in host.get("open_ports", [])]
                hostname = f" ({host['hostname']})" if host.get("hostname") else ""
                lines.append(f"     • {host['ip']:18s} {host['mac']:20s}{hostname}  端口: {ports if ports else '无'}")
        lines.append("")

        if stats["risk_ports"]:
            lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            lines.append("                  ⚠️  安全风险标注")
            lines.append("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
            lines.append(f"  共发现 {len(stats['risk_ports'])} 个高风险端口暴露在局域网中")
            lines.append("")
            for r in stats["risk_ports"]:
                risk_desc = {
                    21: "FTP: 明文传输, 建议使用SFTP",
                    22: "SSH: 暴露管理端口, 建议限制IP白名单",
                    23: "Telnet: 明文传输, 强烈建议禁用",
                    135: "RPC: Windows RPC, 常见攻击面",
                    139: "NetBIOS: Windows文件共享, 存在永恒之蓝风险",
                    445: "SMB: Windows文件共享, 存在勒索软件风险",
                    1433: "MSSQL: 数据库端口暴露, 建议防火墙限制",
                    1521: "Oracle: 数据库端口暴露, 建议防火墙限制",
                    3306: "MySQL: 数据库端口暴露, 建议仅绑定127.0.0.1",
                    3389: "RDP: 远程桌面, 建议开启NLA并限制IP",
                    5432: "PostgreSQL: 数据库端口暴露, 建议仅绑定127.0.0.1",
                    6379: "Redis: 未授权访问风险极高, 必须设置密码",
                    27017: "MongoDB: 数据库端口暴露, 建议开启认证",
                }.get(r["port"], "高风险端口暴露")
                lines.append(f"  ⚠️  {r['ip']:18s} :{r['port']:<6d} {r['service']:15s} - {risk_desc}")
            lines.append("")

        return "\n".join(lines)

    def generate_markdown(self, filepath):
        stats = self._collect_stats()
        t = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines = []

        lines.append("# 局域网扫描报告")
        lines.append("")
        lines.append(f"- **生成时间**: {t}")
        lines.append(f"- **目标网段**: `{self.subnet}`")
        lines.append(f"- **扫描工具**: netscan.py")
        lines.append("")

        lines.append("## 📊 统计概览")
        lines.append("")
        lines.append("| 指标 | 数值 |")
        lines.append("|------|------|")
        lines.append(f"| 主机总数 | {stats['total_hosts']} 台 |")
        lines.append(f"| 开放端口总数 | {stats['total_open_ports']} 个 |")
        lines.append(f"| 平均端口/主机 | {stats['total_open_ports'] / max(stats['total_hosts'], 1):.1f} 个 |")
        lines.append(f"| 有风险暴露端口 | {len(stats['risk_ports'])} 个 |")
        lines.append("")

        lines.append("## 🛠 服务分布")
        lines.append("")
        svc_sorted = sorted(stats["service_distribution"].items(), key=lambda x: -x[1])
        if svc_sorted:
            lines.append("| 服务 | 数量 | 占比 |")
            lines.append("|------|------|------|")
            total_svc = sum(c for _, c in svc_sorted)
            for svc, cnt in svc_sorted:
                pct = cnt / max(total_svc, 1) * 100
                lines.append(f"| {svc} | {cnt} | {pct:.1f}% |")
        lines.append("")

        lines.append("## 📡 主机列表")
        lines.append("")
        for subnet, hosts in sorted(stats["subnet_groups"].items()):
            lines.append(f"### 子网: `{subnet}`")
            lines.append("")
            lines.append(f"共 {len(hosts)} 台主机")
            lines.append("")
            lines.append("| IP地址 | MAC地址 | 主机名 | 开放端口数 | 开放端口列表 |")
            lines.append("|--------|---------|--------|-----------|-------------|")
            for host in sorted(hosts, key=lambda x: ipaddress.ip_address(x["ip"])):
                ports = host.get("open_ports", [])
                ports_str = ", ".join(f"{p['port']}/{p['service']}" for p in ports) or "-"
                lines.append(f"| {host['ip']} | `{host['mac']}` | {host.get('hostname') or '-'} | {len(ports)} | {ports_str} |")
            lines.append("")

        if stats["risk_ports"]:
            lines.append("## ⚠️ 安全风险标注")
            lines.append("")
            lines.append(f"> **警告**: 共发现 {len(stats['risk_ports'])} 个高风险端口暴露在局域网中。")
            lines.append("")
            lines.append("| IP地址 | 端口 | 服务 | 风险描述 |")
            lines.append("|--------|------|------|---------|")
            for r in stats["risk_ports"]:
                risk_desc = {
                    21: "FTP 明文传输, 建议使用SFTP",
                    22: "SSH 暴露管理端口, 建议限制IP白名单",
                    23: "Telnet 明文传输, 强烈建议禁用",
                    135: "Windows RPC, 常见攻击面",
                    139: "NetBIOS, 存在永恒之蓝风险",
                    445: "SMB, 存在勒索软件风险",
                    1433: "MSSQL 数据库暴露, 建议防火墙限制",
                    1521: "Oracle 数据库暴露, 建议防火墙限制",
                    3306: "MySQL 数据库暴露, 建议仅绑定127.0.0.1",
                    3389: "RDP 远程桌面, 建议开启NLA并限制IP",
                    5432: "PostgreSQL 数据库暴露, 建议仅绑定127.0.0.1",
                    6379: "Redis 未授权访问风险极高, 必须设置密码",
                    27017: "MongoDB 数据库暴露, 建议开启认证",
                }.get(r["port"], "高风险端口暴露")
                lines.append(f"| {r['ip']} | {r['port']} | {r['service']} | {risk_desc} |")
            lines.append("")

        lines.append("## 📝 主机详情")
        lines.append("")
        for host in sorted(self.hosts, key=lambda x: ipaddress.ip_address(x["ip"])):
            lines.append(f"### {host['ip']}")
            lines.append("")
            lines.append(f"- **MAC**: `{host['mac']}`")
            lines.append(f"- **主机名**: {host.get('hostname') or '未知'}")
            ports = host.get("open_ports", [])
            if ports:
                lines.append(f"- **开放端口**:")
                lines.append("")
                lines.append("| 端口 | 服务 | 状态 | Banner/Server/Title |")
                lines.append("|------|------|------|---------------------|")
                for p in sorted(ports, key=lambda x: x["port"]):
                    detail_parts = []
                    if p.get("banner"):
                        detail_parts.append(f"📋 `{p['banner']}`")
                    if p.get("server"):
                        detail_parts.append(f"🖥 `{p['server']}`")
                    if p.get("title"):
                        detail_parts.append(f"📄 {p['title']}")
                    detail = "<br>".join(detail_parts) or "-"
                    lines.append(f"| {p['port']} | {p['service']} | {p['status']} | {detail} |")
            lines.append("")

        with open(filepath, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        return filepath

    def generate_json(self, filepath):
        stats = self._collect_stats()
        report = {
            "generated_at": datetime.now().isoformat(),
            "subnet": self.subnet,
            "statistics": {
                "total_hosts": stats["total_hosts"],
                "total_open_ports": stats["total_open_ports"],
                "avg_ports_per_host": stats["total_open_ports"] / max(stats["total_hosts"], 1),
                "risk_ports_count": len(stats["risk_ports"])
            },
            "service_distribution": dict(stats["service_distribution"]),
            "risk_ports": stats["risk_ports"],
            "subnet_groups": {k: [h["ip"] for h in v] for k, v in stats["subnet_groups"].items()},
            "scan_data": self.scan_data
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        return filepath


def do_discover(args):
    subnet = args.subnet
    ports = parse_ports(args.ports) if args.ports else TOP_PORTS
    timeout = args.timeout
    interface = args.interface

    if args.mock:
        print("[*] 使用模拟模式，加载预置扫描数据...")
        scan_data = json.loads(json.dumps(MOCK_DATA))
    else:
        print("=" * 60)
        print("                局域网拓扑发现 & 端口扫描")
        print("=" * 60)
        print()

        discovery = HostDiscovery(subnet, interface=interface, timeout=timeout)
        hosts = discovery.run()

        if not hosts:
            print("[!] 未发现任何在线主机")
            return

        scanner = PortScanner(hosts, ports=ports, timeout=timeout)
        scanner.run()

        identifier = ServiceIdentifier(hosts, timeout=timeout)
        identifier.run()

        gateway_ip = detect_gateway(subnet)
        gateway = None
        hosts_no_gw = []
        for h in hosts:
            if h["ip"] == gateway_ip:
                gateway = h
            else:
                hosts_no_gw.append(h)

        scan_data = {
            "subnet": subnet,
            "timestamp": datetime.now().isoformat(),
            "gateway": gateway,
            "hosts": hosts_no_gw
        }

    fingerprinter = OSFingerprinter()
    all_hosts = []
    if scan_data.get("gateway"):
        all_hosts.append(scan_data["gateway"])
    all_hosts.extend(scan_data.get("hosts", []))
    os_results = {}
    vendor_results = {}
    for h in all_hosts:
        os_results[h["ip"]] = fingerprinter.fingerprint(h)
        vendor_results[h["ip"]] = lookup_vendor(h.get("mac", ""))
        h["os"] = os_results[h["ip"]].os_name
        h["vendor"] = vendor_results[h["ip"]].vendor

    if getattr(args, 'with_bandwidth', False) or getattr(args, 'with_latency', False):
        print("\n[*] 正在测量链路质量...")
        estimator = BandwidthEstimator(timeout=timeout, mock=args.mock)
        latency_data = estimator.measure_all(scan_data.get("hosts", []))
        scan_data["latency"] = latency_data
        for ip, lat in latency_data.items():
            if lat.get("avg_latency") is not None:
                print(f"    {ip:18s} {lat['avg_latency']:7.1f}ms  {lat['quality_name']}")

    print()
    print(f"[+] 扫描完成: {len(scan_data.get('hosts', []))} 台主机, 网关: {scan_data.get('gateway', {}).get('ip', '未知')}")

    print("\n" + "=" * 120)
    print(f"{'IP地址':20s} {'MAC地址':22s} {'厂商':15s} {'操作系统':20s} {'置信度':8s} {'端口列表'}")
    print("-" * 120)
    gw = scan_data.get("gateway")
    if gw:
        gw_os = os_results.get(gw["ip"])
        gw_vendor = vendor_results.get(gw["ip"])
        ports_str = ",".join(str(p["port"]) for p in gw.get("open_ports", [])[:8])
        if len(gw.get("open_ports", [])) > 8:
            ports_str += "+"
        print(f"{gw['ip']:20s} {gw['mac']:22s} {gw_vendor.vendor if gw_vendor else 'Unknown':15s} {gw_os.os_name if gw_os else 'Unknown':20s} {gw_os.confidence if gw_os else 0:>6.0%}   [{ports_str}]  [GATEWAY]")
    for host in scan_data.get("hosts", []):
        os_r = os_results.get(host["ip"])
        vendor_r = vendor_results.get(host["ip"])
        ports_str = ",".join(str(p["port"]) for p in host.get("open_ports", [])[:8])
        if len(host.get("open_ports", [])) > 8:
            ports_str += "+"
        hostname = f" ({host.get('hostname', '')})" if host.get("hostname") else ""
        print(f"{host['ip']:20s} {host['mac']:22s} {vendor_r.vendor if vendor_r else 'Unknown':15s} {os_r.os_name if os_r else 'Unknown':20s} {os_r.confidence if os_r else 0:>6.0%}   [{ports_str}]{hostname}")
    print("=" * 120)

    if args.save:
        detector = ChangeDetector()
        detector.save_snapshot(scan_data, args.save)
        print(f"[+] 快照已保存到: {args.save}")

    if args.report_markdown:
        report = ReportGenerator(scan_data)
        report.generate_markdown(args.report_markdown)
        print(f"[+] Markdown报告已保存到: {args.report_markdown}")

    if args.report_json:
        report = ReportGenerator(scan_data)
        report.generate_json(args.report_json)
        print(f"[+] JSON报告已保存到: {args.report_json}")

    report = ReportGenerator(scan_data)
    print(report.generate_text())
    return scan_data


def do_topology(args):
    if args.mock:
        print("[*] 使用模拟模式，加载预置扫描数据...")
        scan_data = json.loads(json.dumps(MOCK_DATA))
    elif args.input:
        with open(args.input, "r", encoding="utf-8") as f:
            scan_data = json.load(f)
    else:
        print("[!] 请使用 --input 指定扫描结果JSON文件，或使用 --mock 模式")
        return

    group_by = getattr(args, 'group_by', 'none')
    viz = TopologyVisualizer(scan_data, group_by=group_by)

    if args.ascii or (not args.dot and not args.html):
        print(viz.generate_ascii())

    if args.dot:
        viz.generate_dot(args.dot)
        print(f"[+] Graphviz DOT文件已导出: {args.dot}")
        print(f"    使用: dot -Tpng {args.dot} -o topology.png")

    if args.html:
        viz.generate_html(args.html)
        print(f"[+] HTML拓扑图已导出: {args.html}")


def do_bandwidth(args):
    estimator = BandwidthEstimator(timeout=args.timeout, mock=args.mock)
    target_ip = args.target

    if args.mock:
        print(f"[*] 模拟模式: 测量 {target_ip} 的带宽质量...")
    else:
        print(f"[*] 正在测量 {target_ip} 的链路质量...")

    ports = parse_ports(args.ports) if args.ports else [80, 443, 22]
    result = estimator.measure_host(target_ip, ports, count=args.count)

    print("\n" + "=" * 60)
    print(f"📊 链路质量测量结果: {target_ip}")
    print("=" * 60)
    if result.get("avg_latency") is not None:
        quality = LINK_QUALITY_MAP[result["quality"]]
        print(f"\n  综合评分: {quality['name']} (平均延迟: {result['avg_latency']:.1f}ms)")
        print(f"  连线颜色: {quality['color']}  连线粗细: {quality['width']}px  样式: {quality['style']}")
        print("\n  逐端口测量:")
        for pr in result.get("per_port", []):
            if pr.get("avg") is not None:
                port_quality = LINK_QUALITY_MAP[pr["quality"]]
                print(f"    端口 {pr['port']:>5d}:  min={pr['min']:6.1f}ms  avg={pr['avg']:6.1f}ms  max={pr['max']:6.1f}ms  "
                      f"jitter={pr['jitter']:6.1f}ms  loss={pr['loss_rate']*100:5.1f}%  [{port_quality['name']}]")
            else:
                print(f"    端口 {pr['port']:>5d}:  连接失败，丢包率 100%")
    else:
        print("  ❌ 无法测量，所有端口连接失败")
    print("=" * 60)

    if args.save:
        with open(args.save, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        print(f"[+] 结果已保存到: {args.save}")


def do_latency(args):
    estimator = BandwidthEstimator(timeout=args.timeout, mock=args.mock)
    target_ip = args.target

    if args.mock:
        print(f"[*] 模拟模式: 持续ping {target_ip} 共 {args.count} 次...")
    else:
        print(f"[*] 正在ping {target_ip} 共 {args.count} 次，Ctrl+C停止...")

    port = args.port
    results = []
    try:
        for i in range(args.count):
            r = estimator.measure_latency(target_ip, port, count=1)
            results.append(r)
            if r.get("avg") is not None:
                print(f"  [{i+1:3d}/{args.count}] {target_ip}:{port}  time={r['avg']:.1f}ms  loss={r['loss_rate']*100:.0f}%")
            else:
                print(f"  [{i+1:3d}/{args.count}] {target_ip}:{port}  请求超时")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[*] 用户中断")

    valid_results = [r["avg"] for r in results if r.get("avg") is not None]
    all_latencies = []
    for r in results:
        all_latencies.extend(r.get("latencies", []))

    print("\n" + "=" * 60)
    print(f"📊 ping 统计: {target_ip}:{port}")
    print("=" * 60)
    if valid_results:
        latencies = [r for r in valid_results if r is not None]
        if latencies:
            loss_rate = (len(results) - len(valid_results)) / len(results) * 100
            jitter_values = []
            for i in range(1, len(latencies)):
                jitter_values.append(abs(latencies[i] - latencies[i-1]))
            jitter = statistics.mean(jitter_values) if jitter_values else 0
            print(f"  发送包数: {len(results)}")
            print(f"  接收包数: {len(valid_results)}")
            print(f"  丢包率: {loss_rate:.1f}%")
            print(f"  最小延迟: {min(latencies):.1f}ms")
            print(f"  平均延迟: {statistics.mean(latencies):.1f}ms")
            print(f"  最大延迟: {max(latencies):.1f}ms")
            print(f"  抖动(Jitter): {jitter:.1f}ms")
    else:
        print("  ❌ 所有请求超时，丢包率 100%")
    print("=" * 60)

    if args.save:
        latency_data = {
            "ip": target_ip,
            "port": port,
            "count": args.count,
            "min": min(latencies) if latencies else None,
            "avg": statistics.mean(latencies) if latencies else None,
            "max": max(latencies) if latencies else None,
            "jitter": jitter if latencies else None,
            "loss_rate": loss_rate if latencies else 1.0,
            "results": results
        }
        with open(args.save, "w", encoding="utf-8") as f:
            json.dump(latency_data, f, ensure_ascii=False, indent=2)
        print(f"[+] 结果已保存到: {args.save}")


def do_subnet(args):
    if args.mock:
        print("[*] 使用模拟模式，加载预置扫描数据...")
        scan_data = json.loads(json.dumps(MOCK_DATA))
    elif args.input:
        with open(args.input, "r", encoding="utf-8") as f:
            scan_data = json.load(f)
    else:
        print("[!] 请使用 --input 指定扫描结果JSON文件，或使用 --mock 模式")
        return

    hosts = scan_data.get("hosts", [])
    if scan_data.get("gateway"):
        hosts = hosts + [scan_data["gateway"]]

    subnets = infer_subnets(hosts)

    print("\n" + "=" * 80)
    print("                    子网划分分析结果")
    print("=" * 80)
    print(f"\n📊 共发现 {len(subnets)} 个子网，{len(hosts)} 台主机")
    print()

    for subnet, subnet_hosts in sorted(subnets.items()):
        print(f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        print(f"📡 子网: {subnet}  ({len(subnet_hosts)} 台主机)")
        print(f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        print(f"  {'IP地址':20s} {'MAC地址':22s} {'厂商':15s} {'操作系统':18s} {'端口数'}")
        print(f"  {'-'*20} {'-'*22} {'-'*15} {'-'*18} {'-'*6}")
        fingerprinter = OSFingerprinter()
        for h in sorted(subnet_hosts, key=lambda x: ipaddress.ip_address(x["ip"])):
            os_r = fingerprinter.fingerprint(h)
            vendor_r = lookup_vendor(h.get("mac", ""))
            ports_count = len(h.get("open_ports", []))
            tag = " [GATEWAY]" if scan_data.get("gateway") and h["ip"] == scan_data["gateway"]["ip"] else ""
            print(f"  {h['ip']:20s} {h['mac']:22s} {vendor_r.vendor:15s} {os_r.os_name:18s} {ports_count:>5d}{tag}")
        print()

    if args.save:
        with open(args.save, "w", encoding="utf-8") as f:
            json.dump({k: [h["ip"] for h in v] for k, v in subnets.items()}, f, ensure_ascii=False, indent=2)
        print(f"[+] 结果已保存到: {args.save}")


def do_vlan(args):
    if args.mock:
        print("[*] 使用模拟模式，加载预置扫描数据...")
        scan_data = json.loads(json.dumps(MOCK_DATA))
    elif args.input:
        with open(args.input, "r", encoding="utf-8") as f:
            scan_data = json.load(f)
    else:
        print("[!] 请使用 --input 指定扫描结果JSON文件，或使用 --mock 模式")
        return

    hosts = scan_data.get("hosts", [])
    if scan_data.get("gateway"):
        hosts = hosts + [scan_data["gateway"]]

    vlans = infer_vlans(hosts)

    print("\n" + "=" * 80)
    print("                    VLAN推断分析结果")
    print("=" * 80)
    print(f"\n📊 共推断 {len(vlans)} 个VLAN，{len(hosts)} 台主机")
    print()

    fingerprinter = OSFingerprinter()
    for vlan_name, vlan_hosts in sorted(vlans.items()):
        print(f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        print(f"🔀 {vlan_name}  ({len(vlan_hosts)} 台主机)")
        print(f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        print(f"  {'IP地址':20s} {'MAC地址':22s} {'厂商':15s} {'特征端口':20s}")
        print(f"  {'-'*20} {'-'*22} {'-'*15} {'-'*20}")
        for h in sorted(vlan_hosts, key=lambda x: ipaddress.ip_address(x["ip"])):
            vendor_r = lookup_vendor(h.get("mac", ""))
            ports = sorted([p["port"] for p in h.get("open_ports", []) if p["port"] in [22, 23, 80, 443, 161, 3389, 21, 445, 139]])
            ports_str = ",".join(str(p) for p in ports[:8]) or "无"
            tag = " [GATEWAY]" if scan_data.get("gateway") and h["ip"] == scan_data["gateway"]["ip"] else ""
            print(f"  {h['ip']:20s} {h['mac']:22s} {vendor_r.vendor:15s} {ports_str:20s}{tag}")
        print()

    if args.save:
        with open(args.save, "w", encoding="utf-8") as f:
            json.dump({k: [h["ip"] for h in v] for k, v in vlans.items()}, f, ensure_ascii=False, indent=2)
        print(f"[+] 结果已保存到: {args.save}")


def do_rules(args):
    engine = AlertRuleEngine()
    subcommand = getattr(args, 'rules_command', None)

    if subcommand == "list" or subcommand is None:
        rules = engine.list_rules()
        print("\n" + "=" * 80)
        print("                    告警规则列表")
        print("=" * 80)
        print(f"{'ID':8s} {'类型':18s} {'状态':8s} {'等级':10s} {'描述'}")
        print("-" * 80)
        for r in rules:
            status = "✓ 启用" if r.get("enabled", True) else "✗ 禁用"
            params = ""
            if r.get("params"):
                params = " " + json.dumps(r["params"], ensure_ascii=False)
            print(f"{r['id']:8s} {r['type']:18s} {status:8s} {r.get('severity','INFO'):10s} {r['description']}{params}")
        print("=" * 80)
        print(f"\n共 {len(rules)} 条规则")

    elif subcommand == "add":
        rule_type = args.rule_type
        severity = args.severity
        existing_ids = [r["id"] for r in engine.list_rules()]
        max_id = max([int(r[1:]) for r in existing_ids if r.startswith("R") and r[1:].isdigit()], default=0)
        rule_id = f"R{max_id + 1:03d}"
        
        descriptions = {
            "new_host": "发现新主机时告警",
            "port_opened": "指定端口从关闭变为开放时告警",
            "port_closed": "关键服务端口关闭时告警",
            "high_risk": "发现高风险端口暴露时告警",
            "vendor_unknown": "出现未知厂商MAC时告警",
            "latency_spike": "延迟突然升高超过阈值时告警"
        }
        description = descriptions.get(rule_type, "自定义规则")
        
        params = {}
        if hasattr(args, 'port') and args.port is not None:
            params["ports"] = [args.port]
        if hasattr(args, 'threshold') and args.threshold is not None:
            params["threshold"] = args.threshold
            
        new_rule = {
            "id": rule_id,
            "type": rule_type,
            "enabled": True,
            "severity": severity,
            "description": description,
            "params": params
        }
        engine.add_rule(new_rule)
        print(f"[+] 规则已添加: {rule_id} ({rule_type}, {severity})")

    elif subcommand == "remove":
        rule_type = args.rule_type
        port = getattr(args, 'port', None)
        rules = engine.list_rules()
        removed = False
        for r in rules:
            if r["type"] == rule_type:
                if port is None or (r.get("params", {}).get("ports") and port in r["params"]["ports"]):
                    engine.remove_rule(r["id"])
                    print(f"[+] 规则已删除: {r['id']} ({rule_type})")
                    removed = True
        if not removed:
            print(f"[!] 未找到匹配的规则: {rule_type}" + (f" port={port}" if port else ""))

    elif subcommand == "test":
        snapshot1 = getattr(args, 'snapshot1', None)
        snapshot2 = getattr(args, 'snapshot2', None)
        if not snapshot1 or not snapshot2:
            print("[!] 请使用 --snapshot1 和 --snapshot2 指定两个快照文件进行对比测试")
            return
        
        with open(snapshot1, "r", encoding="utf-8") as f:
            prev_data = json.load(f)
        with open(snapshot2, "r", encoding="utf-8") as f:
            scan_data = json.load(f)
            
        alerts = engine.process_scan(scan_data, prev_data)
        if alerts:
            print(f"\n[*] 共触发 {len(alerts)} 条告警:")
            for a in alerts:
                print(f"  [{a['severity']}] {a['rule_id']} {a['type']}: {a['message']}")
        else:
            print(f"\n[*] 未触发任何告警")


def do_alert_history(args):
    engine = AlertRuleEngine()
    alerts = engine.get_history(limit=args.limit)

    print("\n" + "=" * 100)
    print("                    告警历史记录")
    print("=" * 100)
    print(f"{'时间':25s} {'ID':8s} {'等级':10s} {'类型':18s} {'消息'}")
    print("-" * 100)
    for a in reversed(alerts):
        print(f"{a.get('timestamp','')[:25]:25s} {a.get('rule_id',''):8s} {a.get('severity',''):10s} {a.get('type',''):18s} {a.get('message','')[:40]}")
    print("=" * 100)
    print(f"\n共 {len(alerts)} 条告警记录")

    if args.save:
        with open(args.save, "w", encoding="utf-8") as f:
            json.dump(alerts, f, ensure_ascii=False, indent=2)
        print(f"[+] 记录已保存到: {args.save}")


def do_timeline(args):
    snapshot_files = args.snapshots
    if not snapshot_files:
        print("[!] 请提供至少一个快照文件")
        return

    snapshots = []
    for f in snapshot_files:
        with open(f, "r", encoding="utf-8") as fp:
            snapshots.append(json.load(fp))

    print("\n" + "=" * 80)
    print("                    快照时间线分析")
    print("=" * 80)

    print(f"\n📊 共 {len(snapshots)} 个快照文件")
    print()

    detector = ChangeDetector()
    prev_snap = None
    for i, snap in enumerate(snapshots):
        timestamp = snap.get("timestamp", "未知")
        host_count = len(snap.get("hosts", []))
        port_count = sum(len(h.get("open_ports", [])) for h in snap.get("hosts", []))

        if prev_snap is None:
            print(f"  [{i+1:2d}] 📅 {timestamp[:19]}")
            print(f"         初始快照: {host_count} 台主机, {port_count} 个开放端口")
        else:
            diff = detector.compare(prev_snap, snap)
            s = diff["summary"]
            new_h = s["new_hosts_count"]
            down_h = s["down_hosts_count"]
            changed_h = s["changed_hosts_count"]

            bar_new = "█" * min(new_h * 2, 20)
            bar_down = "█" * min(down_h * 2, 20)
            bar_changed = "█" * min(changed_h * 2, 20)

            print(f"\n  [{i+1:2d}] 📅 {timestamp[:19]}")
            print(f"         主机: {host_count:3d}  端口: {port_count:4d}")
            if new_h > 0:
                print(f"         🆕 新增 {new_h:2d} 台主机 {bar_new}")
            if down_h > 0:
                print(f"         ⚠️  下线 {down_h:2d} 台主机 {bar_down}")
            if changed_h > 0:
                print(f"         🔄 变动 {changed_h:2d} 台主机端口 {bar_changed}")
            if new_h == 0 and down_h == 0 and changed_h == 0:
                print(f"         ✅ 无变化")

        prev_snap = snap

    print("\n" + "=" * 80)
    print("\nASCII 时间线:")
    print("-" * 80)
    time_axis = ""
    event_axis = ""
    for i, snap in enumerate(snapshots):
        ts = snap.get("timestamp", "")[11:16]
        diff = detector.compare(snapshots[i-1], snap) if i > 0 else None
        if i == 0:
            marker = "●"
        elif diff and (diff["new_hosts"] or diff["down_hosts"] or diff["changed_hosts"]):
            marker = "◆"
        else:
            marker = "○"
        time_axis += f"{ts}   "
        event_axis += f" {marker}    "
    print(f"  时间: {time_axis}")
    print(f"  事件: {event_axis}")
    print(f"  图例: ● 起点  ◆ 有变化  ○ 无变化")
    print("=" * 80)


def do_replay(args):
    snapshot_files = args.snapshots
    if not snapshot_files:
        print("[!] 请提供至少一个快照文件")
        return

    snapshots = []
    for f in snapshot_files:
        with open(f, "r", encoding="utf-8") as fp:
            snapshots.append(json.load(fp))

    detector = ChangeDetector()
    timestamps = [s.get("timestamp", f"T{i+1}") for i, s in enumerate(snapshots)]
    diffs = []
    for i in range(1, len(snapshots)):
        diffs.append(detector.compare(snapshots[i-1], snapshots[i]))

    html_content = generate_replay_html(snapshots, timestamps, diffs)

    output_file = args.output or "replay.html"
    with open(output_file, "w", encoding="utf-8") as f:
        f.write(html_content)

    print(f"[+] 动画回放页面已生成: {output_file}")
    print(f"    包含 {len(snapshots)} 个时间点的拓扑变化动画")
    print(f"    在浏览器中打开该文件即可播放动画")


def generate_replay_html(snapshots, timestamps, diffs):
    width, height = 1200, 700
    gw_x, gw_y = width // 2, height // 2

    snapshots_json = json.dumps(snapshots, ensure_ascii=False)
    timestamps_json = json.dumps(timestamps, ensure_ascii=False)
    diffs_json = json.dumps(diffs, ensure_ascii=False, default=str)

    fingerprinter = OSFingerprinter()

    all_ips = set()
    for s in snapshots:
        for h in s.get("hosts", []):
            all_ips.add(h["ip"])
        if s.get("gateway"):
            all_ips.add(s["gateway"]["ip"])

    ip_positions = {}
    ip_list = sorted(all_ips, key=lambda x: ipaddress.ip_address(x))
    for i, ip in enumerate(ip_list):
        n = len(ip_list)
        angle = (2 * 3.1415926 * i) / max(n, 1) - 3.1415926 / 2
        radius = 250
        hx = int(gw_x + radius * 0.85 * (i - (n - 1) / 2) * 0.8)
        hy = int(gw_y + 150 * (i % 2 - 0.5) * 1.5)
        if n > 6:
            hx = int(gw_x + radius * 3.1415926 / (n / 2 + 1) * 1.2 * (i - n / 2))
            hy = int(gw_y + 180 * (i % 2 - 0.5) + (i // 3 - n // 6) * 80)
        ip_positions[ip] = (hx, hy)

    positions_json = json.dumps(ip_positions, ensure_ascii=False)

    return f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>网络拓扑动画回放</title>
<style>
  body {{ margin: 0; padding: 20px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #1a1a2e; color: #fff; }}
  .container {{ max-width: 1400px; margin: 0 auto; }}
  h1 {{ color: #fff; text-align: center; }}
  .controls {{ background: #16213e; padding: 15px; border-radius: 8px; margin-bottom: 15px; display: flex; gap: 15px; align-items: center; justify-content: center; flex-wrap: wrap; }}
  button {{ padding: 10px 20px; font-size: 14px; border: none; border-radius: 5px; cursor: pointer; background: #0f3460; color: #fff; transition: all 0.2s; }}
  button:hover {{ background: #1a4a8a; }}
  button.active {{ background: #e94560; }}
  input[type="range"] {{ width: 400px; }}
  .time-label {{ min-width: 200px; text-align: center; font-size: 14px; }}
  .info-bar {{ background: #16213e; padding: 12px 20px; border-radius: 8px; margin-bottom: 15px; display: flex; gap: 30px; justify-content: center; font-size: 14px; }}
  svg {{ background: #0f0f23; border-radius: 8px; display: block; margin: 0 auto; }}
  .timeline-container {{ background: #16213e; padding: 20px; border-radius: 8px; margin-top: 15px; }}
  .timeline-slider {{ width: 100%; margin: 10px 0; }}
  .timeline-marks {{ display: flex; justify-content: space-between; position: relative; }}
  .timeline-mark {{ cursor: pointer; padding: 5px 10px; font-size: 12px; border-radius: 5px; transition: all 0.2s; }}
  .timeline-mark:hover {{ background: #0f3460; }}
  .timeline-mark.active {{ background: #e94560; }}
  .event-badges {{ display: flex; gap: 15px; justify-content: center; margin-top: 10px; }}
  .badge {{ padding: 5px 15px; border-radius: 20px; font-size: 12px; font-weight: bold; }}
  .badge-new {{ background: #00c853; }}
  .badge-down {{ background: #d50000; }}
  .badge-change {{ background: #ff9100; }}
  @keyframes fadeIn {{
    from {{ opacity: 0; transform: scale(0.5); }}
    to {{ opacity: 1; transform: scale(1); }}
  }}
  @keyframes fadeOut {{
    from {{ opacity: 1; transform: scale(1); }}
    to {{ opacity: 0; transform: scale(0.5); }}
  }}
  @keyframes pulse {{
    0%, 100% {{ transform: scale(1); }}
    50% {{ transform: scale(1.2); }}
  }}
  .node-new {{ animation: fadeIn 1s ease-out; }}
  .node-down {{ animation: fadeOut 1s ease-out forwards; }}
  .node-changed {{ animation: pulse 0.5s ease-in-out 3; }}
</style>
</head>
<body>
<div class="container">
  <h1>🎬 网络拓扑动画回放</h1>

  <div class="controls">
    <button id="playBtn" onclick="togglePlay()">▶️ 播放</button>
    <button onclick="prevFrame()">⏮️ 上一帧</button>
    <button onclick="nextFrame()">⏭️ 下一帧</button>
    <button onclick="resetPlay()">⏹️ 重置</button>
    <label>速度: </label>
    <select id="speedSel" onchange="setSpeed()">
      <option value="3000">0.5x</option>
      <option value="2000" selected>1x</option>
      <option value="1000">2x</option>
      <option value="500">4x</option>
    </select>
    <span class="time-label" id="timeLabel">T1 / {len(snapshots)}</span>
  </div>

  <div class="info-bar">
    <div>📅 <span id="timestamp">-</span></div>
    <div>💻 主机: <span id="hostCount">-</span></div>
    <div>🔌 端口: <span id="portCount">-</span></div>
  </div>

  <svg id="topoSvg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
    <defs>
      <radialGradient id="gwGrad" cx="50%" cy="50%" r="50%">
        <stop offset="0%" stop-color="#FFD700"/>
        <stop offset="100%" stop-color="#FFA500"/>
      </radialGradient>
    </defs>
    <g id="edges"></g>
    <g id="nodes"></g>
  </svg>

  <div class="event-badges" id="eventBadges"></div>

  <div class="timeline-container">
    <h3 style="margin-top:0;">🕐 时间轴</h3>
    <input type="range" class="timeline-slider" id="timelineSlider" min="0" max="{len(snapshots)-1}" value="0" oninput="goToFrame(this.value)">
    <div class="timeline-marks" id="timelineMarks"></div>
  </div>
</div>

<script>
const snapshots = {snapshots_json};
const timestamps = {timestamps_json};
const diffs = {diffs_json};
const positions = {positions_json};
const gwX = {gw_x}, gwY = {gw_y};

let currentFrame = 0;
let isPlaying = false;
let playInterval = null;
let playSpeed = 2000;

const fingerprinter = {{
    colors: {{
        "Windows 10/11": "#0078D7", "Linux Server": "#FCC624", "Ubuntu": "#E95420",
        "Debian": "#A81D33", "CentOS/RHEL": "#262577", "macOS": "#000000",
        "Router": "#00A651", "Cisco Router": "#005073", "Synology NAS": "#B5A670",
        "HP Printer": "#0096D6", "IoT Device": "#9C27B0", "Unknown": "#9E9E9E"
    }},
    icons: {{
        "Windows 10/11": "🪟", "Linux Server": "🐧", "Ubuntu": "🐧", "Debian": "🐧",
        "CentOS/RHEL": "🐧", "macOS": "🍎", "Router": "📡", "Cisco Router": "📡",
        "Synology NAS": "💾", "HP Printer": "🖨️", "IoT Device": "🔌", "Unknown": "❓"
    }},
    detect: function(host) {{
        const ports = host.open_ports || [];
        const portSet = new Set(ports.map(p => p.port));
        const banners = ports.map(p => p.banner || p.title || p.server || "").join(" ");

        if (portSet.has(135) && portSet.has(139) && portSet.has(445) && portSet.has(3389))
            return {{"name": "Windows 10/11", "confidence": 0.95}};
        if (banners.includes("OpenSSH") && banners.includes("Debian"))
            return {{"name": "Debian", "confidence": 0.92}};
        if (banners.includes("OpenSSH") && banners.includes("Ubuntu"))
            return {{"name": "Ubuntu", "confidence": 0.92}};
        if (banners.includes("OpenSSH") && banners.includes("RHEL"))
            return {{"name": "CentOS/RHEL", "confidence": 0.92}};
        if (banners.includes("OpenSSH") && banners.includes("Linux"))
            return {{"name": "Linux Server", "confidence": 0.9}};
        if (banners.includes("Synology") || banners.includes("DSM"))
            return {{"name": "Synology NAS", "confidence": 0.95}};
        if (banners.includes("HP") && portSet.has(9100))
            return {{"name": "HP Printer", "confidence": 0.92}};
        if (banners.includes("Dropbear") || portSet.has(1883))
            return {{"name": "IoT Device", "confidence": 0.75}};
        if (banners.includes("Cisco"))
            return {{"name": "Cisco Router", "confidence": 0.95}};
        return {{"name": "Unknown", "confidence": 0.5}};
    }}
}};

function getOSInfo(host) {{
    if (host.os) return {{"name": host.os, "confidence": 0.9}};
    return fingerprinter.detect(host);
}}

function renderFrame(frameIdx) {{
    const snap = snapshots[frameIdx];
    const hosts = snap.hosts || [];
    const gw = snap.gateway;
    const timestamp = timestamps[frameIdx];

    document.getElementById("timestamp").textContent = timestamp;
    document.getElementById("hostCount").textContent = hosts.length;
    const portCount = hosts.reduce((sum, h) => sum + (h.open_ports || []).length, 0);
    document.getElementById("portCount").textContent = portCount;
    document.getElementById("timeLabel").textContent = `T${{frameIdx+1}} / ${{snapshots.length}}`;
    document.getElementById("timelineSlider").value = frameIdx;

    document.querySelectorAll(".timeline-mark").forEach((m, i) => {{
        m.classList.toggle("active", i === frameIdx);
    }});

    const prevIPs = frameIdx > 0 ? new Set(snapshots[frameIdx-1].hosts.map(h => h.ip)) : new Set();
    const currIPs = new Set(hosts.map(h => h.ip));
    const newIPs = new Set([...currIPs].filter(ip => !prevIPs.has(ip)));
    const downIPs = new Set([...prevIPs].filter(ip => !currIPs.has(ip)));

    const prevPorts = {{}};
    if (frameIdx > 0) {{
        snapshots[frameIdx-1].hosts.forEach(h => {{
            prevPorts[h.ip] = new Set((h.open_ports || []).map(p => p.port));
        }});
    }}
    const changedIPs = new Set();
    hosts.forEach(h => {{
        const curr = new Set((h.open_ports || []).map(p => p.port));
        const prev = prevPorts[h.ip] || new Set();
        if (prev.size > 0 && (curr.size !== prev.size || [...curr].some(p => !prev.has(p)))) {{
            changedIPs.add(h.ip);
        }}
    }});

    const badges = document.getElementById("eventBadges");
    badges.innerHTML = "";
    if (newIPs.size > 0) badges.innerHTML += `<span class="badge badge-new">🆕 新增 ${{newIPs.size}} 台</span>`;
    if (downIPs.size > 0) badges.innerHTML += `<span class="badge badge-down">⚠️  下线 ${{downIPs.size}} 台</span>`;
    if (changedIPs.size > 0) badges.innerHTML += `<span class="badge badge-change">🔄 端口变化 ${{changedIPs.size}} 台</span>`;

    const edgesG = document.getElementById("edges");
    const nodesG = document.getElementById("nodes");
    edgesG.innerHTML = "";
    nodesG.innerHTML = "";

    if (gw) {{
        const gwIP = gw.ip;
        hosts.forEach(h => {{
            const pos = positions[h.ip] || [gwX, gwY];
            const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
            line.setAttribute("x1", gwX);
            line.setAttribute("y1", gwY);
            line.setAttribute("x2", pos[0]);
            line.setAttribute("y2", pos[1]);
            line.setAttribute("stroke", "#666");
            line.setAttribute("stroke-width", "2");
            edgesG.appendChild(line);
        }});

        const gwG = document.createElementNS("http://www.w3.org/2000/svg", "g");
        gwG.innerHTML = `
            <circle cx="${{gwX}}" cy="${{gwY}}" r="60" fill="url(#gwGrad)" stroke="#8B4513" stroke-width="3"/>
            <text x="${{gwX}}" y="${{gwY-10}}" text-anchor="middle" font-size="18">🌐</text>
            <text x="${{gwX}}" y="${{gwY+10}}" text-anchor="middle" font-size="11" font-weight="bold" fill="#000">${{gwIP}}</text>
            <text x="${{gwX}}" y="${{gwY+25}}" text-anchor="middle" font-size="9" fill="#333">网关</text>
        `;
        nodesG.appendChild(gwG);
    }}

    hosts.forEach(h => {{
        const pos = positions[h.ip] || [gwX, gwY];
        const osInfo = getOSInfo(h);
        const color = fingerprinter.colors[osInfo.name] || "#9E9E9E";
        const icon = fingerprinter.icons[osInfo.name] || "❓";
        const ports = h.open_ports || [];

        let nodeClass = "";
        if (newIPs.has(h.ip)) nodeClass = "node-new";
        else if (changedIPs.has(h.ip)) nodeClass = "node-changed";

        const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
        g.setAttribute("class", nodeClass);
        g.innerHTML = `
            <circle cx="${{pos[0]}}" cy="${{pos[1]}}" r="45" fill="${{color}}" stroke="#333" stroke-width="2" opacity="0.9"/>
            <text x="${{pos[0]}}" y="${{pos[1]-12}}" text-anchor="middle" font-size="16">${{icon}}</text>
            <text x="${{pos[0]}}" y="${{pos[1]+5}}" text-anchor="middle" font-size="10" font-weight="bold" fill="#fff">${{h.ip}}</text>
            <text x="${{pos[0]}}" y="${{pos[1]+18}}" text-anchor="middle" font-size="8" fill="#fff" opacity="0.9">${{osInfo.name[:10]}}</text>
            <text x="${{pos[0]}}" y="${{pos[1]+30}}" text-anchor="middle" font-size="7" fill="#fff" opacity="0.8">${{ports.length}}个端口</text>
        `;
        nodesG.appendChild(g);
    }});

    [...downIPs].forEach(ip => {{
        const pos = positions[ip] || [gwX, gwY];
        const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
        g.setAttribute("class", "node-down");
        g.innerHTML = `
            <circle cx="${{pos[0]}}" cy="${{pos[1]}}" r="45" fill="#666" stroke="#333" stroke-width="2" opacity="0.5"/>
            <text x="${{pos[0]}}" y="${{pos[1]}}" text-anchor="middle" font-size="20">❌</text>
            <text x="${{pos[0]}}" y="${{pos[1]+20}}" text-anchor="middle" font-size="9" fill="#fff">${{ip}}</text>
        `;
        nodesG.appendChild(g);
    }});
}}

function togglePlay() {{
    isPlaying = !isPlaying;
    const btn = document.getElementById("playBtn");
    btn.textContent = isPlaying ? "⏸️ 暂停" : "▶️ 播放";
    btn.classList.toggle("active", isPlaying);
    if (isPlaying) {{
        playInterval = setInterval(() => {{
            if (currentFrame < snapshots.length - 1) {{
                currentFrame++;
                renderFrame(currentFrame);
            }} else {{
                togglePlay();
            }}
        }}, playSpeed);
    }} else {{
        clearInterval(playInterval);
    }}
}}

function prevFrame() {{
    if (currentFrame > 0) {{
        currentFrame--;
        renderFrame(currentFrame);
    }}
}}

function nextFrame() {{
    if (currentFrame < snapshots.length - 1) {{
        currentFrame++;
        renderFrame(currentFrame);
    }}
}}

function resetPlay() {{
    isPlaying = false;
    clearInterval(playInterval);
    document.getElementById("playBtn").textContent = "▶️ 播放";
    document.getElementById("playBtn").classList.remove("active");
    currentFrame = 0;
    renderFrame(currentFrame);
}}

function setSpeed() {{
    playSpeed = parseInt(document.getElementById("speedSel").value);
    if (isPlaying) {{
        clearInterval(playInterval);
        playInterval = setInterval(() => {{
            if (currentFrame < snapshots.length - 1) {{
                currentFrame++;
                renderFrame(currentFrame);
            }} else {{
                togglePlay();
            }}
        }}, playSpeed);
    }}
}}

function goToFrame(idx) {{
    currentFrame = parseInt(idx);
    renderFrame(currentFrame);
}}

function initTimelineMarks() {{
    const marks = document.getElementById("timelineMarks");
    timestamps.forEach((ts, i) => {{
        const div = document.createElement("div");
        div.className = "timeline-mark" + (i === 0 ? " active" : "");
        div.textContent = `T${{i+1}}`;
        div.title = ts;
        div.onclick = () => goToFrame(i);
        marks.appendChild(div);
    }});
}}

initTimelineMarks();
renderFrame(0);
</script>
</body>
</html>'''


def do_generate_timeline(args):
    base = json.loads(json.dumps(MOCK_DATA))
    base["timestamp"] = datetime.now().isoformat()

    snapshots = [base]
    import copy

    for i in range(1, args.count):
        prev = snapshots[-1]
        new_snap = copy.deepcopy(prev)
        new_snap["timestamp"] = datetime.fromtimestamp(time.time() + i * 3600).isoformat()

        hosts = new_snap["hosts"]
        if len(hosts) > 3 and random.random() < 0.7:
            n_remove = random.randint(1, 2)
            for _ in range(n_remove):
                if len(hosts) > 2:
                    idx = random.randint(0, len(hosts) - 1)
                    removed = hosts.pop(idx)
                    print(f"  T{i+1}: 移除主机 {removed['ip']}")

        if random.random() < 0.6:
            available_ips = [f"192.168.1.{random.randint(80, 99)}" for _ in range(5)]
            existing_ips = {h["ip"] for h in hosts}
            for ip in available_ips:
                if ip not in existing_ips and random.random() < 0.5:
                    os_choice = random.choice(["linux", "windows", "macos"])
                    if os_choice == "linux":
                        new_host = {
                            "ip": ip,
                            "mac": f"00:1C:C0:{random.randint(10,99):02d}:{random.randint(10,99):02d}:{random.randint(10,99):02d}",
                            "hostname": f"new-server-{i}.local",
                            "open_ports": [
                                {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 8.9p1 Ubuntu Linux 5.15.0"},
                                {"port": 80, "service": "HTTP", "status": "open", "server": "nginx/1.24.0", "title": "New Server"}
                            ]
                        }
                    elif os_choice == "windows":
                        new_host = {
                            "ip": ip,
                            "mac": f"00:25:00:{random.randint(10,99):02d}:{random.randint(10,99):02d}:{random.randint(10,99):02d}",
                            "hostname": f"new-pc-{i}.local",
                            "open_ports": [
                                {"port": 135, "service": "RPC", "status": "open"},
                                {"port": 139, "service": "NetBIOS", "status": "open"},
                                {"port": 445, "service": "SMB", "status": "open"},
                                {"port": 3389, "service": "RDP", "status": "open"}
                            ]
                        }
                    else:
                        new_host = {
                            "ip": ip,
                            "mac": f"00:03:93:{random.randint(10,99):02d}:{random.randint(10,99):02d}:{random.randint(10,99):02d}",
                            "hostname": f"new-mac-{i}.local",
                            "open_ports": [
                                {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH_9.0p1 macOS, LibreSSL 3.3.6"}
                            ]
                        }
                    hosts.append(new_host)
                    print(f"  T{i+1}: 新增主机 {ip} ({os_choice})")
                    break

        for host in hosts:
            if random.random() < 0.3:
                ports = host["open_ports"]
                if random.random() < 0.5 and len(ports) > 1:
                    idx = random.randint(0, len(ports) - 1)
                    removed = ports.pop(idx)
                    print(f"  T{i+1}: {host['ip']} 关闭端口 {removed['port']}")
                else:
                    new_port = random.choice([8080, 9090, 3306, 6379, 5432, 3000])
                    if not any(p["port"] == new_port for p in ports):
                        ports.append({"port": new_port, "service": PORT_SERVICE_MAP.get(new_port, f"Unknown-{new_port}"), "status": "open"})
                        print(f"  T{i+1}: {host['ip']} 开放端口 {new_port}")

        snapshots.append(new_snap)

    output_dir = args.output_dir or "."
    os.makedirs(output_dir, exist_ok=True)

    detector = ChangeDetector()
    for i, snap in enumerate(snapshots):
        filepath = os.path.join(output_dir, f"snap_t{i+1}.json")
        detector.save_snapshot(snap, filepath)
        print(f"\n[+] 快照 T{i+1} 已保存: {filepath}")
        print(f"    时间: {snap['timestamp']}")
        print(f"    主机数: {len(snap['hosts'])}  端口数: {sum(len(h['open_ports']) for h in snap['hosts'])}")

    print(f"\n[+] 共生成 {len(snapshots)} 个时序快照文件")
    print(f"    使用: python netscan.py timeline {os.path.join(output_dir, 'snap_t*.json')}")
    print(f"    使用: python netscan.py replay {os.path.join(output_dir, 'snap_t*.json')}")


def do_compare(args):
    detector = ChangeDetector()
    snap1 = detector.load_snapshot(args.snapshot1)
    snap2 = detector.load_snapshot(args.snapshot2)
    result = detector.compare(snap1, snap2)
    detector.print_comparison(result)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2, default=str)
        print(f"[+] 对比结果已保存到: {args.output}")


def do_save(args):
    detector = ChangeDetector()
    if args.mock:
        print("[*] 使用模拟模式，加载预置扫描数据...")
        scan_data = json.loads(json.dumps(MOCK_DATA))
    elif args.input:
        with open(args.input, "r", encoding="utf-8") as f:
            scan_data = json.load(f)
    else:
        print("[!] 请使用 discover 命令扫描后保存，或使用 --input 指定已有JSON")
        return
    detector.save_snapshot(scan_data, args.output)
    print(f"[+] 快照已保存到: {args.output} (ID: {scan_data.get('snapshot_id')})")


def do_watch(args):
    detector = ChangeDetector()
    subnet = args.subnet
    ports = parse_ports(args.ports) if args.ports else TOP_PORTS
    interval = args.interval
    timeout = args.timeout
    interface = args.interface

    rule_engine = None
    if getattr(args, 'with_rules', False):
        rule_engine = AlertRuleEngine(rules_file=getattr(args, 'rules_config', 'rules.yaml'))
        print(f"[*] 告警规则引擎已启用，配置文件: {args.rules_config}")
        print(f"[+] 已加载 {len(rule_engine.list_rules())} 条告警规则")

    fingerprinter = OSFingerprinter()

    def _enrich_scan_data(data):
        all_hosts = []
        if data.get("gateway"):
            all_hosts.append(data["gateway"])
        all_hosts.extend(data.get("hosts", []))
        for h in all_hosts:
            os_result = fingerprinter.fingerprint(h)
            vr = lookup_vendor(h.get("mac", ""))
            h["os"] = os_result.os_name
            h["vendor"] = vr.vendor
        return data

    if args.mock:
        print("[*] 使用模拟模式进行watch演示...")
        import copy
        base = json.loads(json.dumps(MOCK_DATA))
        variants = []
        for i in range(3):
            v = copy.deepcopy(base)
            if i == 1:
                v["hosts"] = v["hosts"][:-2]
            if i == 2:
                new_host = {
                    "ip": "192.168.1.99",
                    "mac": "AA:BB:CC:DD:EE:99",
                    "hostname": "new-host.local",
                    "open_ports": [{"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 8.0"}]
                }
                v["hosts"].append(new_host)
            variants.append(_enrich_scan_data(v))

        prev = variants[0]
        print(f"[+] 初始快照: {len(prev['hosts'])} 台主机")
        if rule_engine:
            rule_engine.process_scan(prev, None)
        counter = 0
        try:
            while True:
                counter += 1
                time.sleep(interval)
                print(f"\n[⏰] 第 {counter} 次扫描 (间隔 {interval}s)")
                current = variants[counter % len(variants)]
                diff = detector.compare(prev, current)
                has_changes = diff["new_hosts"] or diff["down_hosts"] or diff["changed_hosts"]
                if has_changes:
                    print("\n" + "!" * 60)
                    print("!!! 🚨 检测到拓扑变化告警 !!!")
                    print("!" * 60)
                    detector.print_comparison(diff)
                else:
                    print("    ✅ 无变化")
                if rule_engine:
                    rule_engine.process_scan(current, prev)
                prev = current
        except KeyboardInterrupt:
            print("\n[*] 用户中断，退出watch模式")
        return

    print(f"[*] 进入watch模式，网段: {subnet}，间隔: {interval}s，Ctrl+C退出")
    prev = None
    counter = 0
    try:
        while True:
            counter += 1
            print(f"\n[⏰] 第 {counter} 次扫描 ({datetime.now().strftime('%H:%M:%S')})")
            discovery = HostDiscovery(subnet, interface=interface, timeout=timeout)
            hosts = discovery.run()
            if hosts:
                scanner = PortScanner(hosts, ports=ports, timeout=timeout)
                scanner.run()
                identifier = ServiceIdentifier(hosts, timeout=timeout)
                identifier.run()
            gateway_ip = detect_gateway(subnet)
            gateway = None
            hosts_no_gw = []
            for h in hosts:
                if h["ip"] == gateway_ip:
                    gateway = h
                else:
                    hosts_no_gw.append(h)
            current = {
                "subnet": subnet,
                "timestamp": datetime.now().isoformat(),
                "gateway": gateway,
                "hosts": hosts_no_gw
            }
            current = _enrich_scan_data(current)
            if prev is not None:
                diff = detector.compare(prev, current)
                has_changes = diff["new_hosts"] or diff["down_hosts"] or diff["changed_hosts"]
                if has_changes:
                    print("\n" + "!" * 60)
                    print("!!! 🚨 检测到拓扑变化告警 !!!")
                    print("!" * 60)
                    detector.print_comparison(diff)
                    if args.alert_file:
                        with open(args.alert_file, "a", encoding="utf-8") as f:
                            f.write(f"\n[{datetime.now().isoformat()}] 拓扑变化\n")
                            json.dump(diff, f, ensure_ascii=False, default=str)
                            f.write("\n")
                else:
                    print("    ✅ 无变化")
            if rule_engine:
                rule_engine.process_scan(current, prev)
            prev = current
            if args.snapshot_dir:
                os.makedirs(args.snapshot_dir, exist_ok=True)
                fp = os.path.join(args.snapshot_dir, f"snap_{counter}_{int(time.time())}.json")
                detector.save_snapshot(current, fp)
            print(f"    等待 {interval}s 后进行下一次扫描...")
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[*] 用户中断，退出watch模式")


def do_report(args):
    if args.mock:
        scan_data = json.loads(json.dumps(MOCK_DATA))
    elif args.input:
        with open(args.input, "r", encoding="utf-8") as f:
            scan_data = json.load(f)
    else:
        print("[!] 请使用 --input 指定扫描结果JSON文件，或使用 --mock")
        return

    report = ReportGenerator(scan_data)
    print(report.generate_text())

    if args.markdown:
        report.generate_markdown(args.markdown)
        print(f"[+] Markdown报告已保存到: {args.markdown}")

    if args.json_out:
        report.generate_json(args.json_out)
        print(f"[+] JSON报告已保存到: {args.json_out}")


def main():
    parser = argparse.ArgumentParser(
        description="局域网拓扑发现和可视化工具 - NetScan",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用示例:
  python netscan.py discover 192.168.1.0/24 --ports 1-1024 --timeout 2
  python netscan.py discover 192.168.1.0/24 --mock --with-bandwidth
  python netscan.py topology --input scan.json --dot out.dot --html topo.html --group-by subnet
  python netscan.py compare snap1.json snap2.json
  python netscan.py save --input scan.json --output snap.json
  python netscan.py watch 192.168.1.0/24 --interval 60 --mock
  python netscan.py report --input scan.json --markdown report.md
  python netscan.py bandwidth 192.168.1.100 --mock
  python netscan.py latency 192.168.1.100 --count 10 --mock
  python netscan.py subnet --input scan.json
  python netscan.py vlan --input scan.json
  python netscan.py rules list
  python netscan.py rules add new_host --severity INFO
  python netscan.py rules remove new_host
  python netscan.py alert-history --limit 20
  python netscan.py timeline snap_t1.json snap_t2.json snap_t3.json
  python netscan.py replay snap_t1.json snap_t2.json snap_t3.json --output replay.html
  python netscan.py generate-timeline --count 5 --output-dir ./timeline_data
        """
    )
    parser.add_argument("--mock", action="store_true", help="使用模拟模式，从预置数据返回结果")
    sub = parser.add_subparsers(dest="command", help="子命令")

    p_discover = sub.add_parser("discover", help="主机发现+端口扫描+服务识别")
    p_discover.add_argument("subnet", help="目标网段 (如 192.168.1.0/24)")
    p_discover.add_argument("--ports", help="端口范围, 如 1-1024,80,443 (默认TOP20)")
    p_discover.add_argument("--timeout", type=float, default=2.0, help="超时时间(秒)")
    p_discover.add_argument("--interface", help="指定网卡接口")
    p_discover.add_argument("--save", help="保存快照到指定JSON文件")
    p_discover.add_argument("--report-markdown", help="导出Markdown报告")
    p_discover.add_argument("--report-json", help="导出JSON报告")
    p_discover.add_argument("--with-bandwidth", action="store_true", help="同时测量链路带宽质量")
    p_discover.add_argument("--with-latency", action="store_true", help="同时测量延迟统计")
    p_discover.set_defaults(func=do_discover)

    p_topo = sub.add_parser("topology", help="生成拓扑可视化")
    p_topo.add_argument("--input", help="扫描结果JSON文件")
    p_topo.add_argument("--ascii", action="store_true", help="输出ASCII拓扑图")
    p_topo.add_argument("--dot", help="导出为Graphviz DOT文件")
    p_topo.add_argument("--html", help="导出为HTML(SVG)拓扑图")
    p_topo.add_argument("--group-by", choices=["none", "subnet", "vlan"], default="none", help="按子网或VLAN分组显示")
    p_topo.set_defaults(func=do_topology)

    p_bw = sub.add_parser("bandwidth", help="测量指定主机的链路带宽质量")
    p_bw.add_argument("target", help="目标主机IP地址")
    p_bw.add_argument("--ports", help="测试端口列表, 如 80,443,22 (默认: 80,443,22)")
    p_bw.add_argument("--count", type=int, default=10, help="每个端口测量次数 (默认: 10)")
    p_bw.add_argument("--timeout", type=float, default=2.0, help="超时时间(秒)")
    p_bw.add_argument("--save", help="保存测量结果到JSON文件")
    p_bw.set_defaults(func=do_bandwidth)

    p_lat = sub.add_parser("latency", help="持续ping指定主机并输出延迟统计")
    p_lat.add_argument("target", help="目标主机IP地址")
    p_lat.add_argument("--port", type=int, default=80, help="测试端口 (默认: 80)")
    p_lat.add_argument("--count", type=int, default=10, help="ping次数 (默认: 10)")
    p_lat.add_argument("--interval", type=float, default=1.0, help="每次ping间隔(秒) (默认: 1.0)")
    p_lat.add_argument("--timeout", type=float, default=2.0, help="超时时间(秒)")
    p_lat.add_argument("--save", help="保存测量结果到JSON文件")
    p_lat.set_defaults(func=do_latency)

    p_subnet = sub.add_parser("subnet", help="分析IP分布，推断子网划分")
    p_subnet.add_argument("--input", help="扫描结果JSON文件")
    p_subnet.add_argument("--save", help="保存推断结果到JSON文件")
    p_subnet.set_defaults(func=do_subnet)

    p_vlan = sub.add_parser("vlan", help="根据MAC前缀和端口特征推断VLAN划分")
    p_vlan.add_argument("--input", help="扫描结果JSON文件")
    p_vlan.add_argument("--save", help="保存推断结果到JSON文件")
    p_vlan.set_defaults(func=do_vlan)

    p_rules = sub.add_parser("rules", help="管理告警规则")
    rules_sub = p_rules.add_subparsers(dest="rules_command", help="规则操作")
    p_rules_list = rules_sub.add_parser("list", help="列出所有规则")
    p_rules_list.set_defaults(func=do_rules)
    p_rules_add = rules_sub.add_parser("add", help="添加告警规则")
    p_rules_add.add_argument("rule_type", choices=["new_host", "port_opened", "port_closed", "high_risk", "vendor_unknown", "latency_spike"], help="规则类型")
    p_rules_add.add_argument("--severity", choices=["CRITICAL", "WARNING", "INFO"], default="WARNING", help="告警严重等级")
    p_rules_add.add_argument("--port", type=int, help="指定端口号 (用于port_opened/port_closed/high_risk)")
    p_rules_add.add_argument("--threshold", type=float, help="阈值 (用于latency_spike)")
    p_rules_add.set_defaults(func=do_rules)
    p_rules_remove = rules_sub.add_parser("remove", help="移除告警规则")
    p_rules_remove.add_argument("rule_type", help="规则类型")
    p_rules_remove.add_argument("--port", type=int, help="指定端口号")
    p_rules_remove.set_defaults(func=do_rules)
    p_rules_test = rules_sub.add_parser("test", help="测试告警规则")
    p_rules_test.add_argument("--snapshot1", help="旧快照文件")
    p_rules_test.add_argument("--snapshot2", help="新快照文件")
    p_rules_test.set_defaults(func=do_rules)
    p_rules.set_defaults(func=do_rules)

    p_alert = sub.add_parser("alert-history", help="查看历史告警记录")
    p_alert.add_argument("--limit", type=int, default=50, help="显示最近N条记录 (默认: 50)")
    p_alert.add_argument("--save", help="导出告警记录到JSON文件")
    p_alert.set_defaults(func=do_alert_history)

    p_timeline = sub.add_parser("timeline", help="ASCII时间线展示多个快照间的变化摘要")
    p_timeline.add_argument("snapshots", nargs="+", help="时序快照文件列表 (按时间顺序)")
    p_timeline.set_defaults(func=do_timeline)

    p_replay = sub.add_parser("replay", help="生成HTML动画页面展示拓扑变化过程")
    p_replay.add_argument("snapshots", nargs="+", help="时序快照文件列表 (按时间顺序)")
    p_replay.add_argument("--output", default="replay.html", help="输出HTML文件路径 (默认: replay.html)")
    p_replay.set_defaults(func=do_replay)

    p_gen_timeline = sub.add_parser("generate-timeline", help="生成模拟时序快照文件用于演示")
    p_gen_timeline.add_argument("--count", type=int, default=5, help="生成快照数量 (默认: 5)")
    p_gen_timeline.add_argument("--output-dir", default="./timeline_data", help="输出目录 (默认: ./timeline_data)")
    p_gen_timeline.set_defaults(func=do_generate_timeline)

    p_cmp = sub.add_parser("compare", help="对比两个快照")
    p_cmp.add_argument("snapshot1", help="快照文件1 (旧)")
    p_cmp.add_argument("snapshot2", help="快照文件2 (新)")
    p_cmp.add_argument("--output", help="输出对比结果JSON")
    p_cmp.set_defaults(func=do_compare)

    p_save = sub.add_parser("save", help="保存快照")
    p_save.add_argument("--input", help="输入扫描结果JSON")
    p_save.add_argument("--output", default="snapshot.json", help="输出快照文件")
    p_save.set_defaults(func=do_save)

    p_watch = sub.add_parser("watch", help="定期扫描监控变化")
    p_watch.add_argument("subnet", help="目标网段")
    p_watch.add_argument("--ports", help="端口范围")
    p_watch.add_argument("--timeout", type=float, default=2.0, help="超时时间")
    p_watch.add_argument("--interface", help="指定网卡接口")
    p_watch.add_argument("--interval", type=int, default=60, help="扫描间隔(秒)")
    p_watch.add_argument("--alert-file", help="变化告警写入文件")
    p_watch.add_argument("--snapshot-dir", help="保存每次快照的目录")
    p_watch.add_argument("--with-rules", action="store_true", help="启用告警规则引擎")
    p_watch.add_argument("--rules-config", default="rules.yaml", help="告警规则配置文件 (默认: rules.yaml)")
    p_watch.set_defaults(func=do_watch)

    p_rep = sub.add_parser("report", help="生成报告")
    p_rep.add_argument("--input", help="扫描结果JSON文件")
    p_rep.add_argument("--markdown", help="导出Markdown报告")
    p_rep.add_argument("--json-out", help="导出JSON报告")
    p_rep.set_defaults(func=do_report)

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return

    try:
        args.func(args)
    except Exception as e:
        print(f"[!] 错误: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()