"""Security overview + router vulnerability checks (Fing's Security tab).

Router checks are deliberately conservative and read-only:
  * open admin/service ports reachable from the LAN (telnet, http, etc.)
  * UPnP (SSDP) exposed — a common attack surface on consumer routers
  * whether the WAN/public IP answers on common ports from the LAN side
    (a weak proxy for "exposed to the internet"; a true external scan would
    have to come from outside, which NetScan can't safely do)
"""
import datetime
import socket
import struct

from . import db, tools

ROUTER_PORTS = {
    23: ("Telnet", "high", "Telnet is unencrypted and a frequent router exploit target. Disable it."),
    21: ("FTP", "medium", "FTP on a router is rarely needed and often insecure."),
    80: ("HTTP admin", "low", "Admin page over plain HTTP — fine on the LAN, but use HTTPS if offered."),
    443: ("HTTPS admin", "info", "Encrypted admin page."),
    7547: ("TR-069", "medium", "ISP remote-management port. Exploited in past botnets if exposed to WAN."),
    8080: ("HTTP alt", "low", "Alternate web admin port."),
    8443: ("HTTPS alt", "info", "Alternate secure admin port."),
    22: ("SSH", "low", "SSH access to the router."),
    53: ("DNS", "info", "Router is acting as a DNS resolver (normal)."),
    1900: ("UPnP/SSDP", "medium", "UPnP lets devices open ports automatically — handy but a real attack surface."),
    5000: ("UPnP", "medium", "UPnP service port."),
}


def _ssdp_present(timeout=2.0) -> bool:
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\n"
           'MAN:"ssdp:discover"\r\nMX:1\r\nST:ssdp:all\r\n\r\n').encode()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(timeout)
    try:
        s.sendto(msg, ("239.255.255.250", 1900))
        s.recvfrom(2048)
        return True
    except Exception:
        return False
    finally:
        s.close()


def scan_router(net: dict) -> dict:
    gw = (net or {}).get("gateway", "")
    if not gw:
        return {"ok": False, "error": "No gateway detected yet"}
    open_ports = {p["port"] for p in tools.port_scan(gw, ports=list(ROUTER_PORTS), timeout=1.0)}
    findings = []
    for port in sorted(open_ports):
        name, sev, note = ROUTER_PORTS.get(port, (f"Port {port}", "low", "Open service."))
        findings.append({"port": port, "service": name, "severity": sev, "note": note})
    upnp = _ssdp_present() or (1900 in open_ports) or (5000 in open_ports)
    if upnp and not any(f["port"] in (1900, 5000) for f in findings):
        findings.append({"port": 1900, "service": "UPnP/SSDP", "severity": "medium",
                         "note": "UPnP lets devices open ports automatically — a real attack surface."})
    score = _grade(findings)
    return {"ok": True, "gateway": gw, "findings": findings, "upnp": upnp,
            "grade": score, "checked": datetime.datetime.now().isoformat(timespec="seconds")}


def _grade(findings) -> str:
    if any(f["severity"] == "high" for f in findings):
        return "at risk"
    if sum(f["severity"] == "medium" for f in findings) >= 2:
        return "needs attention"
    if any(f["severity"] == "medium" for f in findings):
        return "fair"
    return "good"


def overview(nid: int) -> dict:
    from . import config
    devs = db.devices(nid)
    new = [d for d in devs if not d["confirmed"] and not d["is_self"]]
    blocked = [d for d in devs if d["blocked"]]
    blacklisted = [d for d in devs if d["blacklisted"]]
    return {
        "counts": {
            "new": len(new),
            "blocked": len(blocked),
            "blacklisted": len(blacklisted),
            "total": len(devs),
        },
        "new_devices": [{"id": d["id"], "name": d["name"], "ip": d["ip"], "mac": d["mac"],
                         "vendor": d["vendor"], "type": d["type"], "online": d["online"]} for d in new[:50]],
        "autoblock": bool(config.get("autoblock")),
        "can_block": True,  # filled by caller context via engine if needed
    }


# ------------------------------------------------------------------ presence
def presence_for(nid: int, person_id: int, rng: str) -> dict:
    """Return a 7-day x 24-hour presence grid for the heatmap.

    rng: "today" | "1" (yesterday) | "7" | "28" days back, aggregated per hour.
    """
    today = datetime.date.today()
    if rng == "today":
        days = [today.isoformat()]
    elif rng == "1":
        days = [(today - datetime.timedelta(days=1)).isoformat()]
    else:
        n = 7 if rng == "7" else 28 if rng == "28" else 7
        days = [(today - datetime.timedelta(days=i)).isoformat() for i in range(n)]
    seen = db.presence_grid(nid, person_id, days)
    # aggregate into 24 hour buckets: fraction of days present in that hour
    by_hour = [0] * 24
    for (_d, h) in seen:
        if 0 <= h < 24:
            by_hour[h] += 1
    denom = max(1, len(days))
    hours = [round(c / denom, 2) for c in by_hour]
    return {"days": days, "hours": hours, "day_count": len(days)}
