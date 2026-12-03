"""Live device discovery.

Strategy (best available wins):
  1. scapy ARP sweep  - needs Npcap on Windows (or root on Linux). Fast and sees
                        every device, including ones that block ping.
  2. ping sweep + OS ARP table - works everywhere with no extras. Devices that
                        block ping still answer ARP, so reading the ARP table
                        after the sweep catches most of them anyway.
  3. TCP liveness     - second chance for known devices missed by 1/2 before
                        they are marked offline (Windows firewall blocks ping).
"""
import ipaddress
import random
import re
import socket
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor

from .netinfo import IS_WIN, NO_WINDOW, normalize_mac, run

_scan_cap = None   # bool: can scapy do a raw ARP sweep (pcap on Win / root on Linux)
_raw_cap = None    # (bool, reason): can we send raw frames to block (adds admin check)


def _is_admin() -> bool:
    if IS_WIN:
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    import os
    return os.geteuid() == 0


def _pcap_present():
    """(scapy_importable, pcap_backend_ready, detail)."""
    try:
        import scapy  # noqa: F401
    except Exception:
        return False, False, "Scapy isn't installed. Run:  pip install scapy"
    try:
        from scapy.all import conf
    except Exception as e:
        return True, False, f"Scapy failed to load ({e})"
    if IS_WIN and not getattr(conf, "use_pcap", False):
        return True, False, ('Npcap isn\'t installed. Get it from npcap.com, tick '
                             '"WinPcap API-compatible mode" during setup, then restart NetScan')
    return True, True, ""


# ---------------------------------------------------------------- scapy ARP
def scapy_available() -> bool:
    """True if a raw ARP sweep can run. Scanning falls back to ping if not."""
    global _scan_cap
    if _scan_cap is None:
        _, ready, _ = _pcap_present()
        _scan_cap = ready and (_is_admin() if not IS_WIN else True)
    return _scan_cap


def block_capability(refresh: bool = False):
    """(can_block, reason) with a precise reason naming the one thing to fix."""
    global _raw_cap
    if _raw_cap is None or refresh:
        _has_scapy, ready, detail = _pcap_present()
        if not ready:
            _raw_cap = (False, detail)
        elif not _is_admin():
            if IS_WIN:
                _raw_cap = (False, "Run NetScan as Administrator to send blocking packets "
                                   "(right-click run.py or start_netscan.bat → Run as administrator)")
            else:
                _raw_cap = (False, "Run NetScan as root (sudo) to send blocking packets")
        else:
            _raw_cap = (True, "")
    return _raw_cap


def arp_sweep(hosts: list, own_ip: str, timeout: float = 2.0) -> dict:
    """Return {ip: mac} via a layer-2 ARP broadcast sweep."""
    from scapy.all import ARP, Ether, conf, srp
    iface = conf.route.route(own_ip)[0] if own_ip else conf.iface
    found = {}
    # chunk so huge subnets do not build one giant packet list
    for i in range(0, len(hosts), 256):
        chunk = hosts[i:i + 256]
        pkts = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=chunk)
        ans, _ = srp(pkts, timeout=timeout, retry=1, iface=iface, verbose=False)
        for _, r in ans:
            mac = normalize_mac(r[ARP].hwsrc)
            if mac:
                found[r[ARP].psrc] = mac
    return found


def arp_probe(targets: list, own_ip: str, timeout: float = 1.5, retry: int = 2) -> dict:
    """Unicast ARP who-has aimed straight at each known (ip, mac).

    A broadcast sweep misses sleeping Wi-Fi phones: in power-save the AP drops
    broadcast/multicast to them. A *unicast* frame is different — the AP buffers
    it and hands it over when the phone wakes for its next beacon, so the phone
    answers. This is what brings "connected but asleep" phones back online.
    Returns {ip: mac} for the ones that replied.
    """
    from scapy.all import ARP, Ether, conf, srp
    iface = conf.route.route(own_ip)[0] if own_ip else conf.iface
    pkts = [Ether(dst=mac) / ARP(op=1, pdst=ip, hwdst=mac)
            for ip, mac in targets if ip and mac]
    if not pkts:
        return {}
    found = {}
    ans, _ = srp(pkts, timeout=timeout, retry=retry, iface=iface, verbose=False, inter=0.003)
    for _, r in ans:
        mac = normalize_mac(r[ARP].hwsrc)
        if mac:
            found[r[ARP].psrc] = mac
    return found


# ---------------------------------------------------------------- ping + ARP table
def ping(ip: str, timeout_ms: int = 700) -> float:
    """Return round-trip ms, or -1 if no reply."""
    if IS_WIN:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout_ms / 1000 + 2,
                           creationflags=NO_WINDOW)
    except Exception:
        return -1
    out = p.stdout.decode(errors="ignore")
    # Windows returns 0 for "Destination host unreachable", so require a TTL
    if p.returncode != 0 or "ttl=" not in out.lower():
        return -1
    m = re.search(r"time[=<]\s*([\d.]+)\s*ms", out, re.I)
    return float(m.group(1)) if m else 0.5


def ping_sweep(hosts: list, workers: int = 96) -> dict:
    """Return {ip: rtt_ms} for hosts answering ping."""
    alive = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for ip, rtt in zip(hosts, ex.map(ping, hosts)):
            if rtt >= 0:
                alive[ip] = rtt
    return alive


_BAD_MAC = {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}


def parse_arp_windows(txt: str) -> dict:
    out = {}
    for m in re.finditer(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})\s+(\w+)",
                         txt, re.M | re.I):
        if m.group(3).lower() != "dynamic":
            continue
        mac = normalize_mac(m.group(2))
        if mac and mac not in _BAD_MAC and not mac.startswith("01:00:5e"):
            out[m.group(1)] = mac
    return out


def parse_ip_neigh(txt: str) -> dict:
    out = {}
    for line in txt.splitlines():
        m = re.match(r"(\d+\.\d+\.\d+\.\d+)\s.*lladdr\s+([0-9a-f:]{17})\s+(\w+)", line, re.I)
        if m and m.group(3).upper() not in ("FAILED", "INCOMPLETE"):
            mac = normalize_mac(m.group(2))
            if mac and mac not in _BAD_MAC:
                out[m.group(1)] = mac
    return out


def arp_table(cidr: str = "") -> dict:
    if IS_WIN:
        table = parse_arp_windows(run(["arp", "-a"]))
    else:
        table = parse_ip_neigh(run(["ip", "neigh"]))
    if cidr:
        net = ipaddress.IPv4Network(cidr, strict=False)
        table = {ip: m for ip, m in table.items()
                 if ipaddress.IPv4Address(ip) in net and ip != str(net.broadcast_address)}
    return table


_FRESH = {"reachable", "delay", "probe", "permanent"}


def parse_netneighbor_csv(txt: str) -> dict:
    """Parse PowerShell Get-NetNeighbor CSV -> {ip: (mac, fresh)}."""
    out = {}
    for line in txt.splitlines():
        cells = [c.strip().strip('"') for c in line.split('","')]
        if len(cells) < 3 or cells[0].lower() == "ipaddress":
            continue
        ip, mac, state = cells[0], normalize_mac(cells[1]), cells[2].lower()
        if mac and mac not in _BAD_MAC and not mac.startswith("01:00:5e") and state != "unreachable":
            out[ip] = (mac, state in _FRESH)
    return out


def parse_ip_neigh_states(txt: str) -> dict:
    out = {}
    for line in txt.splitlines():
        m = re.match(r"(\d+\.\d+\.\d+\.\d+)\s.*lladdr\s+([0-9a-f:]{17})\s+(\w+)", line, re.I)
        if m and m.group(3).upper() not in ("FAILED", "INCOMPLETE"):
            mac = normalize_mac(m.group(2))
            if mac and mac not in _BAD_MAC:
                out[m.group(1)] = (mac, m.group(3).lower() in _FRESH)
    return out


def neighbor_table(cidr: str = "") -> dict:
    """{ip: (mac, fresh)} - fresh means the device answered ARP recently."""
    table = {}
    if IS_WIN:
        ps = run(["powershell", "-NoProfile", "-Command",
                  "Get-NetNeighbor -AddressFamily IPv4 | Select-Object IPAddress,LinkLayerAddress,State"
                  " | ConvertTo-Csv -NoTypeInformation"], timeout=10)
        table = parse_netneighbor_csv(ps)
        if not table:   # very old Windows / PowerShell blocked by policy
            table = {ip: (m, True) for ip, m in parse_arp_windows(run(["arp", "-a"])).items()}
    else:
        table = parse_ip_neigh_states(run(["ip", "neigh"]))
    if cidr:
        net = ipaddress.IPv4Network(cidr, strict=False)
        table = {ip: v for ip, v in table.items()
                 if ipaddress.IPv4Address(ip) in net and ip != str(net.broadcast_address)}
    return table


# ---------------------------------------------------------------- TCP liveness
PROBE_PORTS = (445, 139, 135, 3389, 80, 443, 22, 5357, 8080, 62078)


def tcp_alive(ip: str, timeout: float = 0.6) -> bool:
    """True if any probe port is open OR actively refuses (RST = host is there)."""
    for port in PROBE_PORTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            err = s.connect_ex((ip, port))
            if err == 0 or err in (111, 10061):  # ECONNREFUSED / WSAECONNREFUSED
                return True
        except OSError:
            pass
        finally:
            s.close()
    return False


# ---------------------------------------------------------------- name resolution
def reverse_dns(ip: str) -> str:
    try:
        name = socket.gethostbyaddr(ip)[0]
        return "" if name == ip else name
    except Exception:
        return ""


def _nb_encode(name: bytes) -> bytes:
    name = name.ljust(16, b"\x00")[:16]
    enc = bytearray()
    for b in name:
        enc += bytes(((b >> 4) + 0x41, (b & 0x0F) + 0x41))
    return b"\x20" + bytes(enc) + b"\x00"


def netbios_name(ip: str, timeout: float = 0.8) -> str:
    """NetBIOS node-status query (UDP 137) - gives Windows PC / NAS names."""
    tid = random.randint(0, 0xFFFF)
    pkt = struct.pack(">HHHHHH", tid, 0, 1, 0, 0, 0) + _nb_encode(b"*") + struct.pack(">HH", 0x21, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (ip, 137))
        data, _ = s.recvfrom(2048)
        return parse_nbstat(data)
    except Exception:
        return ""
    finally:
        s.close()


def parse_nbstat(data: bytes) -> str:
    try:
        off = 12 + 34 + 10          # header + answer name + type/class/ttl/rdlength
        count = data[off]
        off += 1
        for i in range(count):
            entry = data[off + i * 18: off + i * 18 + 18]
            name = entry[:15].decode("ascii", errors="ignore").strip()
            suffix = entry[15]
            flags = struct.unpack(">H", entry[16:18])[0]
            if suffix == 0x00 and not flags & 0x8000 and name:
                return name
    except Exception:
        pass
    return ""


def _dns_read_name(data: bytes, off: int):
    labels, jumped, end = [], False, off
    for _ in range(64):
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
            off, jumped = ptr, True
            continue
        labels.append(data[off + 1: off + 1 + ln].decode("utf-8", errors="ignore"))
        off += 1 + ln
    return ".".join(labels), (end if jumped else off)


def mdns_name(ip: str, timeout: float = 0.8) -> str:
    """Unicast mDNS PTR query - iPhones, Macs, Androids, printers, Chromecasts."""
    qname = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    q = b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".")) + b"\x00"
    pkt = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + q + struct.pack(">HH", 12, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (ip, 5353))
        data, _ = s.recvfrom(4096)
        return parse_mdns_ptr(data)
    except Exception:
        return ""
    finally:
        s.close()


def parse_mdns_ptr(data: bytes) -> str:
    try:
        qd, an = struct.unpack(">HH", data[4:8])
        off = 12
        for _ in range(qd):
            _, off = _dns_read_name(data, off)
            off += 4
        for _ in range(an):
            _, off = _dns_read_name(data, off)
            rtype, _, _, rdlen = struct.unpack(">HHIH", data[off:off + 10])
            off += 10
            if rtype == 12:
                name, _ = _dns_read_name(data, off)
                return name[:-6] if name.endswith(".local") else name
            off += rdlen
    except Exception:
        pass
    return ""


def resolve_name(ip: str) -> dict:
    """Best-effort names from every source; caller decides which to show."""
    return {"mdns": mdns_name(ip), "netbios": netbios_name(ip), "dns": reverse_dns(ip)}
