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
from datetime import datetime
from collections import defaultdict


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
            {"port": 80, "service": "HTTP", "status": "open", "server": "nginx/1.18.0", "title": "Router Admin"},
            {"port": 443, "service": "HTTPS", "status": "open", "server": "nginx/1.18.0", "title": "Router Admin"}
        ]
    },
    "hosts": [
        {
            "ip": "192.168.1.10",
            "mac": "AA:BB:CC:DD:EE:10",
            "hostname": "server01.local",
            "open_ports": [
                {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 9.0p1 Debian"},
                {"port": 80, "service": "HTTP", "status": "open", "server": "Apache/2.4.54", "title": "Welcome to Server01"},
                {"port": 443, "service": "HTTPS", "status": "open", "server": "Apache/2.4.54", "title": "Welcome to Server01"},
                {"port": 3306, "service": "MySQL", "status": "open", "banner": "8.0.31"},
                {"port": 8080, "service": "HTTP-Proxy", "status": "open", "server": "Tomcat/9.0.65", "title": "Tomcat Web App"}
            ]
        },
        {
            "ip": "192.168.1.11",
            "mac": "AA:BB:CC:DD:EE:11",
            "hostname": "server02.local",
            "open_ports": [
                {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 8.4p1 RHEL"},
                {"port": 5432, "service": "PostgreSQL", "status": "open", "banner": "14.5"},
                {"port": 6379, "service": "Redis", "status": "open", "banner": "Redis 7.0.5"}
            ]
        },
        {
            "ip": "192.168.1.20",
            "mac": "AA:BB:CC:DD:EE:20",
            "hostname": "desktop-01.local",
            "open_ports": [
                {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 9.1p1 Ubuntu"},
                {"port": 3389, "service": "RDP", "status": "open"},
                {"port": 5900, "service": "VNC", "status": "open"}
            ]
        },
        {
            "ip": "192.168.1.21",
            "mac": "AA:BB:CC:DD:EE:21",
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
            "mac": "AA:BB:CC:DD:EE:30",
            "hostname": "nas.local",
            "open_ports": [
                {"port": 21, "service": "FTP", "status": "open", "banner": "vsftpd 3.0.5"},
                {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 8.2p1"},
                {"port": 80, "service": "HTTP", "status": "open", "server": "lighttpd/1.4.67", "title": "NAS Dashboard"},
                {"port": 111, "service": "RPC", "status": "open"},
                {"port": 2049, "service": "NFS", "status": "open"}
            ]
        },
        {
            "ip": "192.168.1.40",
            "mac": "AA:BB:CC:DD:EE:40",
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
            "mac": "AA:BB:CC:DD:EE:50",
            "hostname": "iot-gateway.local",
            "open_ports": [
                {"port": 22, "service": "SSH", "status": "open", "banner": "Dropbear 2022.83"},
                {"port": 1883, "service": "MQTT", "status": "open"},
                {"port": 8080, "service": "HTTP-Proxy", "status": "open", "server": "Mosquitto HTTP"}
            ]
        },
        {
            "ip": "192.168.1.60",
            "mac": "AA:BB:CC:DD:EE:60",
            "hostname": "dev-server.local",
            "open_ports": [
                {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 9.2p1 Arch"},
                {"port": 80, "service": "HTTP", "status": "open", "server": "nginx/1.24.0", "title": "Dev Server"},
                {"port": 3000, "service": "Node.js", "status": "open", "server": "Express", "title": "Dev Dashboard"},
                {"port": 5000, "service": "Flask", "status": "open", "server": "Werkzeug/2.3.6", "title": "Flask API"},
                {"port": 5432, "service": "PostgreSQL", "status": "open", "banner": "15.3"},
                {"port": 27017, "service": "MongoDB", "status": "open", "banner": "MongoDB 6.0.6"}
            ]
        },
        {
            "ip": "192.168.1.70",
            "mac": "AA:BB:CC:DD:EE:70",
            "hostname": "monitor.local",
            "open_ports": [
                {"port": 22, "service": "SSH", "status": "open", "banner": "OpenSSH 8.6p1"},
                {"port": 3000, "service": "Grafana", "status": "open", "server": "Grafana", "title": "Grafana"},
                {"port": 5601, "service": "Kibana", "status": "open", "server": "Kibana", "title": "Kibana"},
                {"port": 9090, "service": "Prometheus", "status": "open", "server": "Prometheus", "title": "Prometheus"},
                {"port": 9200, "service": "Elasticsearch", "status": "open", "server": "Elasticsearch 8.8.2"}
            ]
        }
    ]
}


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
    def __init__(self, scan_data):
        self.scan_data = scan_data
        self.gateway = scan_data.get("gateway")
        self.hosts = scan_data.get("hosts", [])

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

        width = 1200
        height = 800
        gw_x, gw_y = width // 2, height // 2
        gw_r = 70

        host_r = 50
        radius = 280
        n = max(len(hosts), 1)

        node_defs = []
        edge_defs = []
        host_ips_json = []
        host_info_json = []

        for i, host in enumerate(hosts):
            angle = (2 * 3.1415926 * i) / n - 3.1415926 / 2
            hx = int(gw_x + radius * 3.1415926 / (n / 2 + 1) * 1.2 * (i - n / 2))
            hy = int(gw_y + 200 * (i % 2 - 0.5) + (i // 3 - n // 6) * 100)
            if len(hosts) <= 6:
                hx = int(gw_x + radius * 0.9 * (i - (n - 1) / 2) * 0.8)
                hy = int(gw_y + 150 * (i % 2 - 0.5) * 1.5)

            ports = host.get("open_ports", [])
            has_risk = any(p["port"] in HIGH_RISK_PORTS for p in ports)
            color = "#ff9999" if has_risk else "#99dd99"
            stroke = "#cc0000" if has_risk else "#006600"

            edge_defs.append(
                f'    <line x1="{gw_x}" y1="{gw_y}" x2="{hx}" y2="{hy}" stroke="#666" stroke-width="2"/>'
            )
            node_defs.append(f'''
    <g class="node" data-host-idx="{i}" onclick="showHostDetail({i})" style="cursor:pointer;">
      <circle cx="{hx}" cy="{hy}" r="{host_r}" fill="{color}" stroke="{stroke}" stroke-width="2"/>
      <text x="{hx}" y="{hy - 8}" text-anchor="middle" font-size="12" font-weight="bold" fill="#000">{host['ip']}</text>
      <text x="{hx}" y="{hy + 8}" text-anchor="middle" font-size="9" fill="#333">{len(ports)}个端口</text>
      <text x="{hx}" y="{hy + 20}" text-anchor="middle" font-size="8" fill="#555">{host['mac'][:14]}</text>
    </g>''')

            host_info_json.append({
                "ip": host["ip"],
                "mac": host["mac"],
                "hostname": host.get("hostname"),
                "open_ports": ports
            })

        gw_port_list = "\\n".join(f"{p['port']}/{p['service']}" for p in gw_ports)

        html = f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>局域网拓扑图 - {subnet}</title>
<style>
  body {{ margin: 0; padding: 20px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f5f5f5; }}
  .container {{ max-width: 1400px; margin: 0 auto; }}
  h1 {{ color: #333; text-align: center; }}
  .info-bar {{ background: #fff; padding: 12px 20px; border-radius: 8px; margin-bottom: 15px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); display: flex; gap: 30px; }}
  .info-item {{ font-size: 14px; }}
  .info-item strong {{ color: #555; }}
  svg {{ background: #fff; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); display: block; margin: 0 auto; }}
  .node:hover circle {{ stroke-width: 4; filter: brightness(1.1); }}
  .detail-panel {{ position: fixed; right: 20px; top: 100px; width: 380px; max-height: 500px; overflow-y: auto; background: #fff; border-radius: 8px; box-shadow: 0 4px 16px rgba(0,0,0,0.2); padding: 20px; display: none; z-index: 100; }}
  .detail-panel h3 {{ margin-top: 0; color: #333; border-bottom: 2px solid #eee; padding-bottom: 8px; }}
  .detail-panel .close-btn {{ float: right; cursor: pointer; background: #eee; border: none; padding: 4px 10px; border-radius: 4px; font-size: 14px; }}
  .detail-panel table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  .detail-panel th, .detail-panel td {{ border: 1px solid #eee; padding: 6px 10px; text-align: left; }}
  .detail-panel th {{ background: #f9f9f9; }}
  .risk-tag {{ background: #ffe0e0; color: #c00; padding: 2px 6px; border-radius: 3px; font-size: 11px; }}
  .legend {{ margin-top: 15px; background: #fff; padding: 12px 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); display: flex; gap: 30px; font-size: 13px; align-items: center; justify-content: center; }}
  .legend-item {{ display: flex; align-items: center; gap: 8px; }}
  .legend-box {{ width: 20px; height: 20px; border-radius: 4px; border: 2px solid; }}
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

    <!-- 连接线路 -->
{''.join(edge_defs)}

    <!-- 中心网关 -->
    <g class="node" onclick="showHostDetail(-1)" style="cursor:pointer;" filter="url(#shadow)">
      <circle cx="{gw_x}" cy="{gw_y}" r="{gw_r}" fill="url(#gwGrad)" stroke="#8B4513" stroke-width="3"/>
      <text x="{gw_x}" y="{gw_y - 12}" text-anchor="middle" font-size="14" font-weight="bold" fill="#8B4513">🌐 网关</text>
      <text x="{gw_x}" y="{gw_y + 6}" text-anchor="middle" font-size="12" font-weight="bold" fill="#000">{gw_ip}</text>
      <text x="{gw_x}" y="{gw_y + 22}" text-anchor="middle" font-size="10" fill="#333">{gw_mac[:14]}</text>
      <text x="{gw_x}" y="{gw_y + 38}" text-anchor="middle" font-size="10" fill="#555">{len(gw_ports)}个端口开放</text>
    </g>

    <!-- 主机节点 -->
{''.join(node_defs)}
  </svg>

  <div class="legend">
    <div class="legend-item"><div class="legend-box" style="background: url(#gwGrad); border-color: #8B4513;"></div> 网关</div>
    <div class="legend-item"><div class="legend-box" style="background: #99dd99; border-color: #006600;"></div> 普通主机</div>
    <div class="legend-item"><div class="legend-box" style="background: #ff9999; border-color: #cc0000;"></div> 有风险端口暴露</div>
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
const gateway = {json.dumps(gw, ensure_ascii=False) if gw else '{"ip": "'+gw_ip+'", "mac": "'+gw_mac+'", "open_ports": '+json.dumps(gw_ports)+'}'};

function showHostDetail(idx) {{
  let data = idx === -1 ? gateway : hosts[idx];
  let title = idx === -1 ? "🌐 网关信息" : "💻 主机 #"+(idx+1);
  document.getElementById("detailTitle").textContent = title;

  let html = `<p><strong>IP地址:</strong> ${{data.ip}}</p>`;
  html += `<p><strong>MAC地址:</strong> <code>${{data.mac}}</code></p>`;
  if (data.hostname) html += `<p><strong>主机名:</strong> ${{data.hostname}}</p>`;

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

    print()
    print(f"[+] 扫描完成: {len(scan_data.get('hosts', []))} 台主机, 网关: {scan_data.get('gateway', {}).get('ip', '未知')}")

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

    viz = TopologyVisualizer(scan_data)

    if args.ascii or (not args.dot and not args.html):
        print(viz.generate_ascii())

    if args.dot:
        viz.generate_dot(args.dot)
        print(f"[+] Graphviz DOT文件已导出: {args.dot}")
        print(f"    使用: dot -Tpng {args.dot} -o topology.png")

    if args.html:
        viz.generate_html(args.html)
        print(f"[+] HTML拓扑图已导出: {args.html}")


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
            variants.append(v)

        prev = variants[0]
        print(f"[+] 初始快照: {len(prev['hosts'])} 台主机")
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
            prev = current
            if counter == 1 and args.snapshot_dir:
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
  python netscan.py discover 192.168.1.0/24 --mock
  python netscan.py topology --input scan.json --dot out.dot --html topo.html
  python netscan.py compare snap1.json snap2.json
  python netscan.py save --input scan.json --output snap.json
  python netscan.py watch 192.168.1.0/24 --interval 60 --mock
  python netscan.py report --input scan.json --markdown report.md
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
    p_discover.set_defaults(func=do_discover)

    p_topo = sub.add_parser("topology", help="生成拓扑可视化")
    p_topo.add_argument("--input", help="扫描结果JSON文件")
    p_topo.add_argument("--ascii", action="store_true", help="输出ASCII拓扑图")
    p_topo.add_argument("--dot", help="导出为Graphviz DOT文件")
    p_topo.add_argument("--html", help="导出为HTML(SVG)拓扑图")
    p_topo.set_defaults(func=do_topology)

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