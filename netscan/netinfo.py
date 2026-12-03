"""Detect the active local network: interface, IP, netmask, gateway, MAC, SSID."""
import ipaddress
import re
import socket
import subprocess
import sys

import psutil

IS_WIN = sys.platform.startswith("win")
NO_WINDOW = 0x08000000 if IS_WIN else 0  # CREATE_NO_WINDOW: no console flash


def run(cmd, timeout=6) -> str:
    try:
        out = subprocess.run(
            cmd, capture_output=True, timeout=timeout, creationflags=NO_WINDOW
        )
        return out.stdout.decode(errors="ignore")
    except Exception:
        return ""


def primary_ip() -> str:
    """IP of the interface the OS uses for the default route (no packet is sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def default_gateway() -> str:
    if IS_WIN:
        txt = run(["route", "print", "-4", "0.0.0.0"])
        # "          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.20     25"
        best = None
        for m in re.finditer(
            r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)",
            txt, re.M,
        ):
            gw, _iface, metric = m.group(1), m.group(2), int(m.group(3))
            if best is None or metric < best[1]:
                best = (gw, metric)
        return best[0] if best else ""
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if p[1] == "00000000" and int(p[3], 16) & 2:
                    return socket.inet_ntoa(bytes.fromhex(p[2])[::-1])
    except Exception:
        pass
    m = re.search(r"default via (\S+)", run(["ip", "route"]))
    return m.group(1) if m else ""


def wifi_ssid() -> str:
    if IS_WIN:
        m = re.search(r"^\s*SSID\s*:\s*(.+)$", run(["netsh", "wlan", "show", "interfaces"]), re.M)
        return m.group(1).strip() if m else ""
    out = run(["iwgetid", "-r"]).strip()
    return out


def detect(force_ip: str = "") -> dict:
    ip = force_ip or primary_ip()
    info = {
        "interface": "", "ip": ip, "netmask": "", "cidr": "", "mac": "",
        "gateway": default_gateway(), "ssid": wifi_ssid(), "hostname": socket.gethostname(),
    }
    for name, addrs in psutil.net_if_addrs().items():
        v4 = [a for a in addrs if a.family == socket.AF_INET and a.address == ip]
        if not v4:
            continue
        info["interface"] = name
        info["netmask"] = v4[0].netmask or "255.255.255.0"
        for a in addrs:
            if a.family == psutil.AF_LINK:
                info["mac"] = normalize_mac(a.address)
        break
    if not info["netmask"]:
        info["netmask"] = "255.255.255.0"
    net = ipaddress.IPv4Network(f"{ip}/{info['netmask']}", strict=False)
    info["cidr"] = str(net)
    return info


def hosts_to_scan(cidr: str, max_hosts: int, own_ip: str = "") -> list:
    net = ipaddress.IPv4Network(cidr, strict=False)
    if net.num_addresses - 2 > max_hosts and own_ip:
        # too big (e.g. a /16 office LAN) - scan only the block around our own address
        prefix = 32 - (max_hosts.bit_length() - 1)
        net = ipaddress.IPv4Network(f"{own_ip}/{prefix}", strict=False)
    return [str(h) for h in net.hosts()][:max_hosts]


def normalize_mac(mac: str) -> str:
    mac = (mac or "").strip().lower().replace("-", ":")
    parts = mac.split(":")
    if len(parts) != 6:
        return ""
    try:
        return ":".join(f"{int(p, 16):02x}" for p in parts)
    except ValueError:
        return ""
