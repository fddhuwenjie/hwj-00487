#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import re
from dataclasses import dataclass
from typing import Optional, List, Dict


@dataclass
class OSFingerprintResult:
    os_name: str
    os_family: str
    confidence: float
    matched_rules: List[str]
    color: str
    icon: str


OS_COLOR_MAP = {
    "Windows 10": "#0078D7",
    "Windows 11": "#0078D7",
    "Windows Server": "#0078D7",
    "Windows": "#0078D7",
    "Linux Server": "#FCC624",
    "Linux Desktop": "#FCC624",
    "Linux": "#FCC624",
    "Ubuntu": "#E95420",
    "Debian": "#A81D33",
    "CentOS": "#262577",
    "RHEL": "#EE0000",
    "macOS": "#000000",
    "iOS": "#000000",
    "Router": "#00A651",
    "Switch": "#00A651",
    "Network Device": "#00A651",
    "Cisco Router": "#005073",
    "NAS": "#4285F4",
    "Synology": "#B5A670",
    "QNAP": "#004B8D",
    "Printer": "#EA4335",
    "HP Printer": "#0096D6",
    "IoT Device": "#9C27B0",
    "Unknown": "#9E9E9E",
}

OS_ICON_MAP = {
    "Windows 10": "🪟",
    "Windows 11": "🪟",
    "Windows Server": "🪟",
    "Windows": "🪟",
    "Linux Server": "🐧",
    "Linux Desktop": "🐧",
    "Linux": "🐧",
    "Ubuntu": "🐧",
    "Debian": "🐧",
    "CentOS": "🐧",
    "RHEL": "🐧",
    "macOS": "🍎",
    "iOS": "📱",
    "Router": "📡",
    "Switch": "🔀",
    "Network Device": "📶",
    "Cisco Router": "📡",
    "NAS": "💾",
    "Synology": "💾",
    "QNAP": "💾",
    "Printer": "🖨️",
    "HP Printer": "🖨️",
    "IoT Device": "🔌",
    "Unknown": "❓",
}


class OSFingerprinter:
    def __init__(self):
        self.rules = self._build_rules()

    def _build_rules(self) -> List[Dict]:
        return [
            {
                "name": "Windows (Common Ports)",
                "os_family": "Windows",
                "os_name": "Windows",
                "confidence": 0.7,
                "check": self._check_windows_common,
            },
            {
                "name": "Windows (Full Combo 135/139/445/3389)",
                "os_family": "Windows",
                "os_name": "Windows 10/11",
                "confidence": 0.95,
                "check": self._check_windows_full,
            },
            {
                "name": "Windows Server (3389 + SMB)",
                "os_family": "Windows",
                "os_name": "Windows Server",
                "confidence": 0.85,
                "check": self._check_windows_server,
            },
            {
                "name": "Linux Server (SSH + OpenSSH + kernel)",
                "os_family": "Linux",
                "os_name": "Linux Server",
                "confidence": 0.9,
                "check": self._check_linux_server,
            },
            {
                "name": "Ubuntu Linux",
                "os_family": "Linux",
                "os_name": "Ubuntu",
                "confidence": 0.92,
                "check": self._check_ubuntu,
            },
            {
                "name": "Debian Linux",
                "os_family": "Linux",
                "os_name": "Debian",
                "confidence": 0.92,
                "check": self._check_debian,
            },
            {
                "name": "RHEL/CentOS",
                "os_family": "Linux",
                "os_name": "CentOS/RHEL",
                "confidence": 0.92,
                "check": self._check_rhel,
            },
            {
                "name": "macOS (LibreSSL)",
                "os_family": "macOS",
                "os_name": "macOS",
                "confidence": 0.9,
                "check": self._check_macos_libressl,
            },
            {
                "name": "macOS (OpenSSH macOS)",
                "os_family": "macOS",
                "os_name": "macOS",
                "confidence": 0.93,
                "check": self._check_macos_openssh,
            },
            {
                "name": "Router/Switch (23/80/161 combo)",
                "os_family": "Network Device",
                "os_name": "Router/Switch",
                "confidence": 0.8,
                "check": self._check_router_combo,
            },
            {
                "name": "Router (HTTP title contains router)",
                "os_family": "Network Device",
                "os_name": "Router",
                "confidence": 0.9,
                "check": self._check_router_title,
            },
            {
                "name": "Switch (HTTP title contains switch)",
                "os_family": "Network Device",
                "os_name": "Switch",
                "confidence": 0.9,
                "check": self._check_switch_title,
            },
            {
                "name": "Cisco Router",
                "os_family": "Network Device",
                "os_name": "Cisco Router",
                "confidence": 0.95,
                "check": self._check_cisco,
            },
            {
                "name": "Synology NAS",
                "os_family": "NAS",
                "os_name": "Synology NAS",
                "confidence": 0.95,
                "check": self._check_synology,
            },
            {
                "name": "QNAP NAS",
                "os_family": "NAS",
                "os_name": "QNAP NAS",
                "confidence": 0.95,
                "check": self._check_qnap,
            },
            {
                "name": "NAS (Ports 139/445/5000/8080 combo)",
                "os_family": "NAS",
                "os_name": "NAS",
                "confidence": 0.8,
                "check": self._check_nas_combo,
            },
            {
                "name": "Printer (515/631/9100 combo)",
                "os_family": "Printer",
                "os_name": "Printer",
                "confidence": 0.85,
                "check": self._check_printer_combo,
            },
            {
                "name": "HP Printer",
                "os_family": "Printer",
                "os_name": "HP Printer",
                "confidence": 0.92,
                "check": self._check_hp_printer,
            },
            {
                "name": "IoT Device (MQTT/Dropbear)",
                "os_family": "IoT",
                "os_name": "IoT Device",
                "confidence": 0.75,
                "check": self._check_iot,
            },
        ]

    def _get_ports(self, host: Dict) -> set:
        return {p["port"] for p in host.get("open_ports", [])}

    def _get_port_info(self, host: Dict, port: int) -> Optional[Dict]:
        for p in host.get("open_ports", []):
            if p["port"] == port:
                return p
        return None

    def _get_banners(self, host: Dict) -> List[str]:
        banners = []
        for p in host.get("open_ports", []):
            if p.get("banner"):
                banners.append(p["banner"])
            if p.get("server"):
                banners.append(p["server"])
            if p.get("title"):
                banners.append(p["title"])
        return banners

    def _check_windows_common(self, host: Dict) -> Optional[str]:
        ports = self._get_ports(host)
        win_ports = {135, 139, 445}
        if win_ports.issubset(ports):
            return "Found Windows RPC/NetBIOS/SMB ports (135/139/445)"
        return None

    def _check_windows_full(self, host: Dict) -> Optional[str]:
        ports = self._get_ports(host)
        win_ports = {135, 139, 445, 3389}
        if win_ports.issubset(ports):
            return "Found 135/139/445/3389 combo - classic Windows desktop"
        return None

    def _check_windows_server(self, host: Dict) -> Optional[str]:
        ports = self._get_ports(host)
        if {445, 3389}.issubset(ports) and (3389 in ports):
            banners = " ".join(self._get_banners(host)).lower()
            if "server" in banners or 135 in ports or 139 in ports:
                return "SMB+RDP combo - likely Windows Server"
        return None

    def _check_linux_server(self, host: Dict) -> Optional[str]:
        ports = self._get_ports(host)
        if 22 not in ports:
            return None
        ssh_info = self._get_port_info(host, 22)
        if not ssh_info or not ssh_info.get("banner"):
            return None
        banner = ssh_info["banner"]
        m = re.search(r"OpenSSH[_\s]+(\d+\.\d+(?:p\d+)?)", banner, re.I)
        if m:
            kernel_m = re.search(r"(Linux|Ubuntu|Debian|RHEL|CentOS|Arch|Gentoo|Fedora)", banner, re.I)
            if kernel_m:
                return f"OpenSSH {m.group(1)} with {kernel_m.group(1)} in banner"
            return f"OpenSSH {m.group(1)} detected - Linux-like"
        return None

    def _check_ubuntu(self, host: Dict) -> Optional[str]:
        ssh_info = self._get_port_info(host, 22)
        if ssh_info and ssh_info.get("banner"):
            if "Ubuntu" in ssh_info["banner"]:
                m = re.search(r"Ubuntu\s*([\d.]+)?", ssh_info["banner"])
                ver = f" {m.group(1)}" if m and m.group(1) else ""
                return f"Ubuntu{ver} in SSH banner"
        return None

    def _check_debian(self, host: Dict) -> Optional[str]:
        ssh_info = self._get_port_info(host, 22)
        if ssh_info and ssh_info.get("banner"):
            if "Debian" in ssh_info["banner"]:
                return "Debian in SSH banner"
        return None

    def _check_rhel(self, host: Dict) -> Optional[str]:
        ssh_info = self._get_port_info(host, 22)
        if ssh_info and ssh_info.get("banner"):
            if re.search(r"RHEL|CentOS|Red\s*Hat", ssh_info["banner"], re.I):
                return "RHEL/CentOS in SSH banner"
        return None

    def _check_macos_libressl(self, host: Dict) -> Optional[str]:
        ssh_info = self._get_port_info(host, 22)
        if ssh_info and ssh_info.get("banner"):
            if "LibreSSL" in ssh_info["banner"]:
                return "LibreSSL in SSH banner - macOS signature"
        for banner in self._get_banners(host):
            if "LibreSSL" in banner:
                return "LibreSSL detected - macOS signature"
        return None

    def _check_macos_openssh(self, host: Dict) -> Optional[str]:
        ssh_info = self._get_port_info(host, 22)
        if ssh_info and ssh_info.get("banner"):
            if re.search(r"OpenSSH.*macOS|OpenSSH.*Apple|OpenSSH.*Darwin", ssh_info["banner"], re.I):
                return "OpenSSH for macOS in banner"
        return None

    def _check_router_combo(self, host: Dict) -> Optional[str]:
        ports = self._get_ports(host)
        combo1 = {23, 80, 161}
        combo2 = {80, 443, 22}
        if combo1.issubset(ports):
            return "Telnet+HTTP+SNMP combo (23/80/161) - Router/Switch"
        if combo2.issubset(ports) and len(ports) <= 8:
            return "Minimal HTTP/HTTPS/SSH - likely network device"
        return None

    def _check_router_title(self, host: Dict) -> Optional[str]:
        for p in host.get("open_ports", []):
            title = p.get("title", "")
            server = p.get("server", "")
            combined = f"{title} {server}".lower()
            if re.search(r"router|gateway|firewall|modem|adsl|fiberhome|tplink|tp-link|huawei|h3c|miwifi", combined):
                return f"HTTP title/server: '{title or server}' contains router keywords"
        return None

    def _check_switch_title(self, host: Dict) -> Optional[str]:
        for p in host.get("open_ports", []):
            title = p.get("title", "")
            combined = title.lower()
            if re.search(r"switch|ethernet\s*switch|managed\s*switch", combined):
                return f"HTTP title: '{title}' contains switch keywords"
        return None

    def _check_cisco(self, host: Dict) -> Optional[str]:
        banners = " ".join(self._get_banners(host)).lower()
        if "cisco" in banners:
            return "Cisco branding detected"
        ports = self._get_ports(host)
        if {23, 80}.issubset(ports) and len(ports) <= 6:
            for p in host.get("open_ports", []):
                if p.get("title") and re.search(r"cisco", p["title"], re.I):
                    return "Cisco in HTTP title"
        return None

    def _check_synology(self, host: Dict) -> Optional[str]:
        for p in host.get("open_ports", []):
            title = p.get("title", "")
            server = p.get("server", "")
            combined = f"{title} {server}".lower()
            if "synology" in combined or "dsm" in combined or "diskstation" in combined:
                return f"Synology detected in: '{title or server}'"
        ports = self._get_ports(host)
        if {5000, 5001}.issubset(ports):
            return "Synology DSM ports (5000/5001) open"
        return None

    def _check_qnap(self, host: Dict) -> Optional[str]:
        for p in host.get("open_ports", []):
            title = p.get("title", "")
            server = p.get("server", "")
            combined = f"{title} {server}".lower()
            if "qnap" in combined or "qts" in combined:
                return f"QNAP detected in: '{title or server}'"
        return None

    def _check_nas_combo(self, host: Dict) -> Optional[str]:
        ports = self._get_ports(host)
        nas_ports = {139, 445, 5000, 8080}
        common = nas_ports.intersection(ports)
        if len(common) >= 3:
            return f"NAS port combo: {sorted(common)} (3+ of 139/445/5000/8080)"
        return None

    def _check_printer_combo(self, host: Dict) -> Optional[str]:
        ports = self._get_ports(host)
        printer_ports = {515, 631, 9100}
        if printer_ports.issubset(ports):
            return "Printer combo: LPD(515)+IPP(631)+JetDirect(9100)"
        common = printer_ports.intersection(ports)
        if len(common) >= 2:
            return f"Printer ports: {sorted(common)} (2+ of 515/631/9100)"
        return None

    def _check_hp_printer(self, host: Dict) -> Optional[str]:
        for p in host.get("open_ports", []):
            title = p.get("title", "")
            server = p.get("server", "")
            combined = f"{title} {server}".lower()
            if re.search(r"hp|hewlett.*packard|laserjet|officejet", combined):
                ports = self._get_ports(host)
                if {515, 631, 9100}.intersection(ports):
                    return f"HP Printer: '{title or server}'"
        return None

    def _check_iot(self, host: Dict) -> Optional[str]:
        ports = self._get_ports(host)
        ssh_info = self._get_port_info(host, 22)
        if ssh_info and ssh_info.get("banner") and "Dropbear" in ssh_info["banner"]:
            return "Dropbear SSH - embedded/IoT device"
        if 1883 in ports or 8883 in ports:
            return "MQTT port open - IoT device"
        if 5683 in ports:
            return "CoAP port (5683) - IoT device"
        return None

    def fingerprint(self, host: Dict) -> OSFingerprintResult:
        matches = []
        best_os = "Unknown"
        best_family = "Unknown"
        best_confidence = 0.0
        best_rules = []

        for rule in self.rules:
            reason = rule["check"](host)
            if reason:
                matches.append((rule, reason))
                if rule["confidence"] > best_confidence:
                    best_confidence = rule["confidence"]
                    best_os = rule["os_name"]
                    best_family = rule["os_family"]
                    best_rules.append(f"{rule['name']}: {reason}")
                elif rule["confidence"] == best_confidence and rule["os_name"] != best_os:
                    best_rules.append(f"{rule['name']}: {reason}")

        if best_confidence < 0.5 and best_os == "Unknown":
            ports = self._get_ports(host)
            if 22 in ports:
                ssh_info = self._get_port_info(host, 22)
                if ssh_info and ssh_info.get("banner"):
                    if "OpenSSH" in ssh_info["banner"]:
                        best_os = "Linux"
                        best_family = "Linux"
                        best_confidence = 0.55
                        best_rules.append("OpenSSH detected - assumed Linux")

        color = OS_COLOR_MAP.get(best_os, OS_COLOR_MAP["Unknown"])
        icon = OS_ICON_MAP.get(best_os, OS_ICON_MAP["Unknown"])

        return OSFingerprintResult(
            os_name=best_os,
            os_family=best_family,
            confidence=round(best_confidence, 2),
            matched_rules=best_rules,
            color=color,
            icon=icon,
        )

    def fingerprint_all(self, hosts: List[Dict]) -> List[OSFingerprintResult]:
        return [self.fingerprint(h) for h in hosts]


def get_os_color(os_name: str) -> str:
    return OS_COLOR_MAP.get(os_name, OS_COLOR_MAP["Unknown"])


def get_os_icon(os_name: str) -> str:
    return OS_ICON_MAP.get(os_name, OS_ICON_MAP["Unknown"])
