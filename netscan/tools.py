"""On-demand device tools (Fing's Tools section)."""
import re
import socket
import statistics
from concurrent.futures import ThreadPoolExecutor

from .discovery import ping
from .netinfo import IS_WIN, run

COMMON_PORTS = {
    20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP",
    80: "HTTP", 81: "HTTP alt", 88: "Kerberos", 110: "POP3", 111: "RPC", 123: "NTP", 135: "MS RPC",
    137: "NetBIOS", 139: "NetBIOS/SMB", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 515: "LPD printer", 548: "AFP", 554: "RTSP camera", 587: "SMTP submit",
    631: "IPP printer", 853: "DNS over TLS", 873: "rsync", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1194: "OpenVPN", 1433: "MS SQL", 1521: "Oracle", 1723: "PPTP", 1883: "MQTT",
    1900: "UPnP", 2049: "NFS", 2869: "UPnP", 3000: "Web app", 3306: "MySQL", 3389: "Remote Desktop",
    3478: "STUN", 5000: "UPnP / Synology", 5001: "Synology HTTPS", 5060: "SIP", 5222: "XMPP",
    5353: "mDNS", 5357: "WSD", 5432: "PostgreSQL", 5555: "ADB", 5900: "VNC", 6379: "Redis",
    6668: "Tuya", 7000: "AirPlay", 7547: "TR-069", 8000: "HTTP alt / DVR", 8008: "Chromecast",
    8009: "Chromecast", 8080: "HTTP proxy", 8081: "HTTP alt", 8443: "HTTPS alt", 8554: "RTSP",
    8765: "NetScan", 8883: "MQTT TLS", 8888: "HTTP alt", 9000: "Web app", 9100: "Printer RAW",
    9200: "Elasticsearch", 10000: "Webmin", 27017: "MongoDB", 32400: "Plex", 37777: "Dahua DVR",
    49152: "UPnP", 62078: "iPhone sync",
}


def ping_series(host: str, count: int = 5) -> dict:
    rtts = [ping(host, 1000) for _ in range(count)]
    ok = [r for r in rtts if r >= 0]
    return {
        "host": host, "sent": count, "received": len(ok),
        "loss_pct": round(100 * (count - len(ok)) / count),
        "min": min(ok) if ok else None, "avg": round(statistics.mean(ok), 1) if ok else None,
        "max": max(ok) if ok else None, "samples": rtts,
    }


def _probe(host, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return port if s.connect_ex((host, port)) == 0 else None
    except OSError:
        return None
    finally:
        s.close()


def port_scan(host: str, ports=None, timeout: float = 0.7) -> list:
    ports = sorted(ports or COMMON_PORTS)
    with ThreadPoolExecutor(max_workers=64) as ex:
        found = [p for p in ex.map(lambda p: _probe(host, p, timeout), ports) if p]
    return [{"port": p, "service": COMMON_PORTS.get(p, "")} for p in found]


def wake_on_lan(mac: str, broadcast: str = "255.255.255.255") -> bool:
    hexmac = mac.replace(":", "").replace("-", "")
    if len(hexmac) != 12:
        return False
    packet = b"\xff" * 6 + bytes.fromhex(hexmac) * 16
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        for port in (9, 7):
            s.sendto(packet, (broadcast, port))
        return True
    finally:
        s.close()


def traceroute(host: str, max_hops: int = 20) -> list:
    if IS_WIN:
        out = run(["tracert", "-d", "-h", str(max_hops), "-w", "600", host], timeout=90)
    else:
        out = run(["traceroute", "-n", "-m", str(max_hops), "-w", "1", host], timeout=90)
    hops = []
    for line in out.splitlines():
        m = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not m:
            continue
        ip = re.findall(r"\d+\.\d+\.\d+\.\d+", m.group(2))
        times = [float(t) for t in re.findall(r"<?(\d+(?:\.\d+)?)\s*ms", m.group(2))]
        hops.append({"hop": int(m.group(1)), "ip": ip[-1] if ip else "*",
                     "ms": round(statistics.mean(times), 1) if times else None})
    return hops
