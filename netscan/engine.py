"""The live agent: a background loop that keeps the device list current."""
import json
import re
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import datetime

from . import blocker, classify, config, db, discovery, netinfo, notify, oui, sniffer, speedtest

NAME_REFRESH_SEC = 15 * 60
PUBLIC_REFRESH_SEC = 15 * 60


class Engine:
    def __init__(self):
        self.net = {}            # current interface info
        self.network_id = None
        self.public = {}         # public ip / isp
        self.rev = 0             # bumps on every change, clients use it to skip refreshes
        self.state = {"scanning": False, "last_scan": 0, "duration": 0, "method": "",
                      "error": "", "scan_count": 0}
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._names_due = {}     # device_id -> next name refresh time
        self._pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="resolve")
        self._last_public = 0
        self._ip_map = {}        # ip -> (network_id, device_id), refreshed each scan
        self._sched_blocked = set()   # MACs this session blocked via a schedule
        self._last_speed = 0

    # ----------------------------------------------------------- lifecycle
    def start(self):
        oui.load_async()
        db.prune_events()
        db.prune_sites()
        db.prune_speed()
        db.prune_presence()
        sniffer.sniffer.configure(self._device_for_ip, db.record_site, "")
        sniffer.sniffer.start()
        threading.Thread(target=self._loop, daemon=True, name="scan-loop").start()

    def _device_for_ip(self, ip):
        return self._ip_map.get(ip)

    def stop(self):
        self._stop.set()
        self._wake.set()
        blocker.manager.shutdown()   # un-poison every blocked device on exit
        sniffer.sniffer.stop()

    def scan_now(self):
        self._wake.set()

    def _bump(self):
        self.rev += 1

    # ----------------------------------------------------------- loop
    def _loop(self):
        while not self._stop.is_set():
            t0 = time.time()
            self.state["scanning"] = True
            self._bump()
            try:
                self._cycle()
                self.state["error"] = ""
            except Exception as e:  # never let the loop die
                self.state["error"] = f"{type(e).__name__}: {e}"
            self.state.update(scanning=False, last_scan=time.time(), duration=round(time.time() - t0, 1))
            self.state["scan_count"] += 1
            self._bump()
            if time.time() - self._last_public > PUBLIC_REFRESH_SEC:
                self._pool.submit(self._refresh_public)
            self._maybe_speed_test()
            self._wake.wait(timeout=max(5, config.get("scan_interval_sec")))
            self._wake.clear()

    def _cycle(self):
        info = netinfo.detect(config.get("interface_ip"))
        hosts = netinfo.hosts_to_scan(info["cidr"], config.get("max_hosts"), info["ip"])

        rtts = {}
        seen = None
        if discovery.scapy_available():
            try:
                seen = discovery.arp_sweep(hosts, info["ip"])
                self.state["method"] = "ARP sweep (Npcap)"
            except Exception:
                seen = None
        # Always do a ping sweep across the whole subnet as well. A ping forces
        # the OS to ARP-resolve each address, so devices that ignore the raw
        # broadcast sweep (power-save phones) or sit on the other adapter still
        # end up in the OS neighbor table, which we then fold in. This is what
        # makes the list match the router's own client list.
        rtts = discovery.ping_sweep(hosts)
        try:
            table = discovery.neighbor_table(info["cidr"])   # {ip: (mac, fresh)}
        except Exception:
            table = {}
        if seen is None:
            seen = {}
            self.state["method"] = "Ping + ARP table"
        added = 0
        for ip, (mac, fresh) in table.items():
            if (fresh or ip in rtts) and ip not in seen:
                seen[ip] = mac
                added += 1
        if added and "Npcap" in self.state.get("method", ""):
            self.state["method"] += f" + {added} from ARP table"
        if info["mac"]:
            seen[info["ip"]] = info["mac"]

        gw_mac = seen.get(info["gateway"]) or ""
        if not gw_mac and info["gateway"]:
            gw_mac = discovery.neighbor_table().get(info["gateway"], ("", False))[0]
        nid = db.upsert_network(gw_mac or f"cidr:{info['cidr']}", info["cidr"], info["ssid"])
        if nid != self.network_id:
            self.network_id = nid
            self._names_due.clear()
        info["network_id"] = nid
        info["gateway_mac"] = gw_mac
        self.net = info
        blocker.manager.init(info)

        # Second chance for known devices the sweep missed (mainly sleeping phones,
        # which ignore the broadcast sweep but answer a unicast, AP-buffered ARP).
        if discovery.scapy_available():
            known = db.devices(nid)
            cutoff = time.time() - 48 * 3600   # don't chase devices gone for days
            missing = [(d["ip"], d["mac"]) for d in known
                       if d["mac"] not in seen and d["mac"] and d["ip"]
                       and not d["is_self"] and d["last_seen"] >= cutoff]
            if missing:
                try:
                    revived = discovery.arp_probe(missing, info["ip"])
                    if revived:
                        seen.update(revived)
                        self.state["method"] += f" + {len(revived)} by unicast"
                except Exception:
                    pass

        self._merge(nid, seen, rtts, info)
        devs = db.devices(nid)
        self._ip_map = {d["ip"]: (nid, d["id"]) for d in devs}
        try:
            blocker.manager.reconcile(devs)
        except Exception:
            pass

    # ----------------------------------------------------------- merge results
    def _merge(self, nid, seen: dict, rtts: dict, info: dict):
        now = time.time()
        seen_macs = set()
        first_scan_of_network = not db.events(nid, 1)  # first visit: label devices "discovered", not "new"
        for ip, mac in seen.items():
            seen_macs.add(mac)
            row = db.device_by_mac(nid, mac)
            is_gw, is_self = ip == info["gateway"], ip == info["ip"]
            if row is None:
                vendor = oui.lookup(mac)
                dev_id = db.insert_device(
                    network_id=nid, mac=mac, ip=ip, vendor=vendor,
                    name_auto=info["hostname"] if is_self else "",
                    type_auto=classify.guess(vendor, "", (), is_gw, is_self),
                    online=1, rtt=rtts.get(ip, -1), is_gateway=int(is_gw), is_self=int(is_self),
                    randomized=int(oui.is_randomized(mac)),
                    confirmed=int(is_self or is_gw or first_scan_of_network),
                    first_seen=now, last_seen=now, last_change=now)
                is_new = not (is_self or is_gw or first_scan_of_network)
                db.add_event(nid, dev_id, "new_device" if is_new else "discovered", ip)
                self._names_due[dev_id] = 0
                self._bump()
                if is_new:
                    self._on_new_device(nid, dev_id, ip, mac, vendor)
                continue
            dev_id, upd = row["id"], {"last_seen": now, "rtt": rtts.get(ip, row["rtt"])}
            if not row["online"]:
                upd.update(online=1, last_change=now)
                db.add_event(nid, dev_id, "online", ip)
                self._bump()
                if row["notify"]:
                    notify.send("Device online", f"{self._dname(row)} is back online",
                                "online", row["mac"])
            if row["ip"] != ip:
                upd["ip"] = ip
                db.add_event(nid, dev_id, "ip_changed", f"{row['ip']} → {ip}")
                self._bump()
            if not row["vendor"] and oui.status()["status"] == "ready":
                v = oui.lookup(mac)
                if v:
                    upd["vendor"] = v
                    if not row["type_user"]:
                        upd["type_auto"] = classify.guess(v, row["name_auto"],
                                                          json.loads(row["ports"]), is_gw, is_self)
            upd.update(is_gateway=int(is_gw), is_self=int(is_self))
            db.update_device(dev_id, **upd)

        # devices we did not see this round
        offline_after = config.get("offline_after_sec")
        for row in db.q("SELECT * FROM devices WHERE network_id=? AND online=1", (nid,)):
            if row["mac"] in seen_macs:
                continue
            if now - row["last_seen"] < offline_after:
                continue
            if discovery.tcp_alive(row["ip"]):        # ping-blocked but alive
                db.update_device(row["id"], last_seen=now)
                continue
            db.update_device(row["id"], online=0, rtt=-1, last_change=now)
            db.add_event(nid, row["id"], "offline", row["ip"])
            self._bump()
            if row["notify"]:
                notify.send("Device offline", f"{self._dname(row)} went offline",
                            "offline", row["mac"])

        # presence + internet schedules, computed from the fresh device list
        self._record_presence(nid)
        self._apply_schedules(nid)

        # names: new devices immediately, the rest every 15 min while online
        for row in db.q("SELECT id, ip FROM devices WHERE network_id=? AND online=1", (nid,)):
            if now >= self._names_due.get(row["id"], 0):
                self._names_due[row["id"]] = now + NAME_REFRESH_SEC
                self._pool.submit(self._resolve, row["id"], row["ip"])

    # ----------------------------------------------------------- new features
    @staticmethod
    def _dname(row) -> str:
        return (row["name_user"] or row["name_auto"] or
                ("Private device" if row["randomized"] else row["vendor"]) or row["ip"])

    def _on_new_device(self, nid, dev_id, ip, mac, vendor):
        """Auto-block (if on) and alert when an unknown device joins."""
        if config.get("autoblock") and blocker.manager.capability()["can_block"]:
            if blocker.manager.block(mac, ip):
                db.update_device(dev_id, blocked=1)
                db.add_event(nid, dev_id, "blocked", "auto-blocked (new device)")
        if config.get("notify_enabled") and config.get("notify_new"):
            label = vendor or "Unknown maker"
            notify.send("New device joined",
                        f"{label} at {ip} joined your network", "new", mac)

    def _record_presence(self, nid):
        """Mark each assigned person present in the current local hour if any of
        their devices is online — feeds the People presence heatmap."""
        now = datetime.datetime.now()
        day, hour = now.date().isoformat(), now.hour
        rows = db.q("SELECT DISTINCT person_id FROM devices WHERE network_id=? AND online=1"
                    " AND person_id>0", (nid,))
        for r in rows:
            db.record_presence(nid, r["person_id"], day, hour)

    def _apply_schedules(self, nid):
        """Block/unblock each person's devices per their internet schedules.
        Only touches devices that schedules put in a blocked window; never
        overrides a manual block/blacklist."""
        if not blocker.manager.capability()["can_block"]:
            return
        now = datetime.datetime.now()
        minute = now.hour * 60 + now.minute
        weekday = now.weekday()   # Mon=0
        scheds = db.schedules(nid)
        blocked_persons = set()
        for s in scheds:
            if not s["enabled"]:
                continue
            days = {int(x) for x in str(s["days"]).split(",") if x != ""}
            if weekday not in days:
                continue
            if _in_window(minute, s["start_min"], s["end_min"]):
                blocked_persons.add(s["person_id"])
        for r in db.q("SELECT * FROM devices WHERE network_id=? AND person_id>0", (nid,)):
            want_block = r["person_id"] in blocked_persons
            # schedule-managed flag lives in a tiny in-memory set so we don't
            # fight manual blocks: we only auto-unblock what we auto-blocked.
            key = r["mac"]
            if want_block and not r["blocked"]:
                if blocker.manager.block(r["mac"], r["ip"]):
                    db.update_device(r["id"], blocked=1)
                    self._sched_blocked.add(key)
                    db.add_event(nid, r["id"], "blocked", "internet schedule")
                    self._bump()
            elif not want_block and key in self._sched_blocked and r["blocked"]:
                blocker.manager.unblock(r["mac"])
                db.update_device(r["id"], blocked=0)
                self._sched_blocked.discard(key)
                db.add_event(nid, r["id"], "unblocked", "internet schedule ended")
                self._bump()

    def _resolve(self, dev_id: int, ip: str):
        names = discovery.resolve_name(ip)
        row = db.q("SELECT * FROM devices WHERE id=?", (dev_id,), one=True)
        if not row:
            return
        best = pick_name(names)
        upd = {"names": json.dumps(names)}
        if best and not row["is_self"]:
            upd["name_auto"] = best
        if not row["type_user"]:
            upd["type_auto"] = classify.guess(row["vendor"], best or row["name_auto"],
                                              json.loads(row["ports"]),
                                              bool(row["is_gateway"]), bool(row["is_self"]))
        if best != row["name_auto"] or upd.get("type_auto") != row["type_auto"]:
            self._bump()
        db.update_device(dev_id, **upd)

    def _maybe_speed_test(self):
        hours = config.get("speed_auto_hours") or 0
        if hours <= 0 or speedtest.state()["running"]:
            return
        if time.time() - self._last_speed < hours * 3600:
            return
        self._last_speed = time.time()

        def job():
            r = speedtest.run()
            if r.get("ok") and self.network_id:
                db.add_speed(self.network_id, r)
                self._bump()
        self._pool.submit(job)

    def _refresh_public(self):
        self._last_public = time.time()
        try:
            req = urllib.request.Request("https://ipinfo.io/json", headers={"User-Agent": "NetScan"})
            with urllib.request.urlopen(req, timeout=8) as r:
                d = json.loads(r.read().decode())
            self.public = {"ip": d.get("ip", ""), "isp": re.sub(r"^AS\d+\s+", "", d.get("org", "")),
                           "city": d.get("city", ""), "country": d.get("country", "")}
            self._bump()
        except Exception:
            pass

    # ----------------------------------------------------------- read side
    def status(self) -> dict:
        nid = self.network_id
        devs = db.devices(nid) if nid else []
        net = db.get_network(nid) if nid else None
        return {
            "rev": self.rev,
            "network": {**self.net, "name": (net or {}).get("name") or self.net.get("ssid") or ""},
            "public": self.public,
            "counts": {"total": len(devs), "online": sum(d["online"] for d in devs),
                       "offline": sum(not d["online"] for d in devs),
                       "unconfirmed": sum(not d["confirmed"] for d in devs)},
            "scan": dict(self.state),
            "vendor_db": oui.status(),
            "npcap": discovery.scapy_available(),
            "blocking": blocker.manager.capability(),
            "sites": sniffer.sniffer.status(),
            "speed": {"state": speedtest.state(),
                      "last": db.last_speed(nid) if nid else None},
            "security": {"autoblock": bool(config.get("autoblock")),
                         "new": sum(not d["confirmed"] and not d["is_self"] for d in devs),
                         "blacklisted": sum(d["blacklisted"] for d in devs)},
            "notify": {"enabled": bool(config.get("notify_enabled")),
                       "new": bool(config.get("notify_new"))},
        }


def _in_window(minute, start, end) -> bool:
    """True if `minute` (0-1439) is inside [start, end), wrapping past midnight."""
    if start == end:
        return False
    if start < end:
        return start <= minute < end
    return minute >= start or minute < end   # overnight window (e.g. 22:00-06:00)


def pick_name(names: dict) -> str:
    for key in ("mdns", "netbios", "dns"):
        n = (names.get(key) or "").strip().rstrip(".")
        if n:
            return re.sub(r"\.(local|lan|home|localdomain|home\.arpa)$", "", n, flags=re.I)
    return ""


engine = Engine()