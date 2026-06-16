#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import re
from typing import Optional, Dict, List, Tuple
from dataclasses import dataclass


@dataclass
class VendorResult:
    vendor: str
    confidence: float
    mac_prefix: str
    category: str


MAC_VENDOR_MAP: Dict[str, Tuple[str, str]] = {
    "00:03:93": ("Apple", "Desktop/Laptop"),
    "00:0A:95": ("Apple", "Desktop/Laptop"),
    "00:0C:29": ("VMware", "Virtual Machine"),
    "00:0E:0C": ("Cisco", "Router/Switch"),
    "00:10:FA": ("Apple", "Desktop/Laptop"),
    "00:11:22": ("Cisco", "Router/Switch"),
    "00:13:02": ("Apple", "Desktop/Laptop"),
    "00:14:22": ("Apple", "Desktop/Laptop"),
    "00:15:A9": ("Apple", "Desktop/Laptop"),
    "00:16:CB": ("Apple", "Desktop/Laptop"),
    "00:17:F2": ("Apple", "Desktop/Laptop"),
    "00:19:E3": ("Apple", "Desktop/Laptop"),
    "00:1A:2B": ("Apple", "Desktop/Laptop"),
    "00:1B:63": ("Apple", "Desktop/Laptop"),
    "00:1C:B3": ("Apple", "Desktop/Laptop"),
    "00:1D:4F": ("Apple", "Desktop/Laptop"),
    "00:1E:C2": ("Apple", "Desktop/Laptop"),
    "00:1F:5B": ("Apple", "Desktop/Laptop"),
    "00:21:E9": ("Apple", "Desktop/Laptop"),
    "00:22:41": ("Apple", "Desktop/Laptop"),
    "00:23:12": ("Apple", "Desktop/Laptop"),
    "00:23:32": ("Cisco", "Router/Switch"),
    "00:24:36": ("Apple", "Desktop/Laptop"),
    "00:25:00": ("Dell", "Desktop/Laptop"),
    "00:25:4B": ("Apple", "Desktop/Laptop"),
    "00:25:9C": ("Cisco", "Router/Switch"),
    "00:26:08": ("Apple", "Desktop/Laptop"),
    "00:26:4A": ("Apple", "Desktop/Laptop"),
    "00:26:B0": ("Apple", "Desktop/Laptop"),
    "00:26:BB": ("Apple", "Desktop/Laptop"),
    "00:30:44": ("Cisco", "Router/Switch"),
    "00:30:6E": ("Cisco", "Router/Switch"),
    "00:40:8B": ("HP", "Printer/Server"),
    "00:40:96": ("Cisco", "Router/Switch"),
    "00:50:56": ("VMware", "Virtual Machine"),
    "00:50:B6": ("Dell", "Desktop/Laptop"),
    "00:50:C2": ("Netgear", "Router/Switch"),
    "00:50:EA": ("Cisco", "Router/Switch"),
    "00:50:F2": ("Intel", "Network Card"),
    "00:05:9A": ("Cisco", "Router/Switch"),
    "00:08:C7": ("Cisco", "Router/Switch"),
    "00:0C:29": ("VMware", "Virtual Machine"),
    "00:0C:29": ("VMware", "Virtual Machine"),
    "00:12:F3": ("HP", "Printer/Server"),
    "00:14:4F": ("Cisco", "Router/Switch"),
    "00:15:5D": ("Microsoft", "Virtual Machine"),
    "00:18:8B": ("Intel", "Network Card"),
    "00:18:FE": ("TP-Link", "Router/Switch"),
    "00:1A:A0": ("Intel", "Network Card"),
    "00:1C:C0": ("Intel", "Network Card"),
    "00:1D:09": ("Intel", "Network Card"),
    "00:1E:8F": ("Intel", "Network Card"),
    "00:21:5A": ("Intel", "Network Card"),
    "00:21:9B": ("Dell", "Desktop/Laptop"),
    "00:22:64": ("HP", "Printer/Server"),
    "00:24:01": ("Dell", "Desktop/Laptop"),
    "00:24:D6": ("HP", "Printer/Server"),
    "00:26:57": ("HP", "Printer/Server"),
    "00:26:C7": ("Realtek", "Network Card"),
    "00:30:1B": ("Realtek", "Network Card"),
    "00:80:48": ("Realtek", "Network Card"),
    "00:80:C2": ("Realtek", "Network Card"),
    "00:90:0B": ("Realtek", "Network Card"),
    "00:0F:FE": ("Huawei", "Router/Switch"),
    "00:18:82": ("Huawei", "Router/Switch"),
    "00:25:9E": ("Huawei", "Router/Switch"),
    "00:E0:FC": ("TP-Link", "Router/Switch"),
    "00:0A:EB": ("TP-Link", "Router/Switch"),
    "00:1A:8D": ("H3C", "Router/Switch"),
    "00:0F:E2": ("H3C", "Router/Switch"),
    "00:1E:3A": ("H3C", "Router/Switch"),
    "00:21:27": ("ASUS", "Router/Laptop"),
    "00:0C:6E": ("ASUS", "Router/Laptop"),
    "00:1E:BD": ("ASUS", "Router/Laptop"),
    "00:00:00": ("Xerox", "Printer"),
    "00:00:AA": ("Intel", "Network Card"),
    "00:00:B4": ("IBM", "Server"),
    "00:00:C0": ("IBM", "Server"),
    "00:01:02": ("IBM", "Server"),
    "00:01:03": ("Intel", "Network Card"),
    "00:01:E6": ("Dell", "Desktop/Laptop"),
    "00:02:55": ("IBM", "Server"),
    "00:02:A5": ("Dell", "Desktop/Laptop"),
    "00:02:B3": ("Intel", "Network Card"),
    "00:03:FF": ("Microsoft", "Virtual Machine"),
    "00:04:23": ("Cisco", "Router/Switch"),
    "00:04:EA": ("HP", "Printer/Server"),
    "00:05:9A": ("Cisco", "Router/Switch"),
    "00:06:5B": ("Cisco", "Router/Switch"),
    "00:07:B4": ("Apple", "Desktop/Laptop"),
    "00:08:74": ("Apple", "Desktop/Laptop"),
    "00:08:E2": ("Apple", "Desktop/Laptop"),
    "00:09:E8": ("Apple", "Desktop/Laptop"),
    "00:0A:27": ("Cisco", "Router/Switch"),
    "00:0A:95": ("Apple", "Desktop/Laptop"),
    "00:0A:DB": ("Intel", "Network Card"),
    "00:0B:DB": ("Cisco", "Router/Switch"),
    "00:0C:29": ("VMware", "Virtual Machine"),
    "00:0C:6E": ("ASUS", "Router/Laptop"),
    "00:0C:85": ("Cisco", "Router/Switch"),
    "00:0C:CC": ("Intel", "Network Card"),
    "00:0D:60": ("Intel", "Network Card"),
    "00:0D:9D": ("ASUS", "Router/Laptop"),
    "00:0D:BC": ("Apple", "Desktop/Laptop"),
    "00:0E:08": ("Apple", "Desktop/Laptop"),
    "00:0E:2E": ("Dell", "Desktop/Laptop"),
    "00:0E:35": ("Apple", "Desktop/Laptop"),
    "00:0E:7D": ("Apple", "Desktop/Laptop"),
    "00:0E:A6": ("HP", "Printer/Server"),
    "00:0F:1F": ("Intel", "Network Card"),
    "00:10:4B": ("Realtek", "Network Card"),
    "00:10:5A": ("Cisco", "Router/Switch"),
    "00:10:60": ("IBM", "Server"),
    "00:10:7B": ("Intel", "Network Card"),
    "00:10:FA": ("Apple", "Desktop/Laptop"),
    "00:11:09": ("Apple", "Desktop/Laptop"),
    "00:11:24": ("Apple", "Desktop/Laptop"),
    "00:11:43": ("Cisco", "Router/Switch"),
    "00:11:5C": ("Apple", "Desktop/Laptop"),
    "00:11:85": ("Apple", "Desktop/Laptop"),
    "00:11:92": ("Apple", "Desktop/Laptop"),
    "00:11:A4": ("Dell", "Desktop/Laptop"),
    "00:11:D8": ("Apple", "Desktop/Laptop"),
    "00:11:E6": ("Apple", "Desktop/Laptop"),
    "AA:BB:CC": ("Mock-Device", "Testing"),
}


VENDOR_CATEGORY_GROUPS = {
    "Desktop/Laptop": ["Apple", "Dell", "HP", "Lenovo", "ASUS", "Acer", "MSI"],
    "Server": ["IBM", "HP", "Dell", "Oracle", "Fujitsu"],
    "Router/Switch": ["Cisco", "Huawei", "TP-Link", "H3C", "Netgear", "ASUS", "D-Link"],
    "Network Card": ["Intel", "Realtek", "Broadcom", "Qualcomm"],
    "Printer": ["HP", "Xerox", "Epson", "Canon", "Brother"],
    "Virtual Machine": ["VMware", "Microsoft", "Parallels", "VirtualBox"],
    "IoT Device": ["Xiaomi", "Sonoff", "Tuya", "ESP8266", "ESP32"],
}


def normalize_mac(mac: str) -> str:
    mac = mac.upper().replace("-", ":")
    parts = mac.split(":")
    if len(parts) >= 3:
        return ":".join(parts[:3])
    return mac


def lookup_vendor(mac: str) -> VendorResult:
    prefix = normalize_mac(mac)
    result = MAC_VENDOR_MAP.get(prefix)
    if result:
        return VendorResult(
            vendor=result[0],
            confidence=0.95,
            mac_prefix=prefix,
            category=result[1]
        )
    for full_prefix, (vendor, category) in MAC_VENDOR_MAP.items():
        if full_prefix.startswith(prefix) or prefix.startswith(full_prefix):
            return VendorResult(
                vendor=vendor,
                confidence=0.7,
                mac_prefix=full_prefix,
                category=category
            )
    return VendorResult(
        vendor="Unknown",
        confidence=0.0,
        mac_prefix=prefix,
        category="Unknown"
    )


def lookup_all(hosts: List[Dict]) -> List[VendorResult]:
    return [lookup_vendor(h.get("mac", "")) for h in hosts]


def get_vendor_category(vendor: str) -> str:
    for category, vendors in VENDOR_CATEGORY_GROUPS.items():
        if vendor in vendors:
            return category
    return "Unknown"


def infer_subnets(hosts: List[Dict]) -> Dict[str, List[Dict]]:
    import ipaddress
    subnet_groups = defaultdict(list)
    for host in hosts:
        ip = host.get("ip", "")
        try:
            ipaddr = ipaddress.ip_address(ip)
            network = ipaddress.ip_network(f"{ip}/24", strict=False)
            subnet_groups[str(network)].append(host)
        except:
            subnet_groups["unknown"].append(host)
    return dict(subnet_groups)


def infer_vlans(hosts: List[Dict]) -> Dict[str, List[Dict]]:
    vlan_groups = defaultdict(list)
    host_vendors = {}
    for host in hosts:
        vr = lookup_vendor(host.get("mac", ""))
        host_vendors[host.get("ip")] = vr

    vendor_port_keys = {}
    for host in hosts:
        ip = host.get("ip")
        vr = host_vendors.get(ip)
        if not vr:
            continue
        ports = sorted([p["port"] for p in host.get("open_ports", [])])
        port_signature = tuple(p for p in ports if p in [22, 23, 80, 443, 161, 3389, 21, 445, 139])
        key = f"{vr.vendor}_{'_'.join(str(p) for p in port_signature)}"
        if key not in vendor_port_keys:
            vendor_port_keys[key] = f"VLAN-{len(vendor_port_keys)+10:03d} ({vr.vendor})"
        vlan_groups[vendor_port_keys[key]].append(host)

    if not vlan_groups:
        return {"VLAN-001 (Default)": hosts}
    return dict(vlan_groups)


from collections import defaultdict
