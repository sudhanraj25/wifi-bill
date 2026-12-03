"""SQLite storage.

Devices are keyed by (network, MAC), and a network is identified by its gateway's
MAC. A laptop that moves between home, office or a site keeps a separate device
list per network, as Fing does.
"""
import json
import sqlite3
import threading
import time

from .config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS networks (
  id INTEGER PRIMARY KEY, gateway_mac TEXT UNIQUE, cidr TEXT, ssid TEXT,
  name TEXT DEFAULT '', first_seen REAL, last_seen REAL
);
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY, network_id INTEGER, mac TEXT, ip TEXT,
  name_user TEXT DEFAULT '', name_auto TEXT DEFAULT '', names TEXT DEFAULT '{}',
  vendor TEXT DEFAULT '', type_auto TEXT DEFAULT 'unknown', type_user TEXT DEFAULT '',
  notes TEXT DEFAULT '', ports TEXT DEFAULT '[]', ports_scanned REAL DEFAULT 0,
  online INTEGER DEFAULT 0, rtt REAL DEFAULT -1, is_gateway INTEGER DEFAULT 0,
  is_self INTEGER DEFAULT 0, randomized INTEGER DEFAULT 0, confirmed INTEGER DEFAULT 0,
  blocked INTEGER DEFAULT 0, blacklisted INTEGER DEFAULT 0, notify INTEGER DEFAULT 0,
  person_id INTEGER DEFAULT 0,
  first_seen REAL, last_seen REAL, last_change REAL,
  UNIQUE(network_id, mac)
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, network_id INTEGER, device_id INTEGER, ts REAL,
  kind TEXT, detail TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_events_net_ts ON events(network_id, ts DESC);
CREATE INDEX IF NOT EXISTS ix_events_dev_ts ON events(device_id, ts DESC);
CREATE TABLE IF NOT EXISTS site_visits (
  id INTEGER PRIMARY KEY, network_id INTEGER, device_id INTEGER, domain TEXT,
  first_seen REAL, last_seen REAL, hits INTEGER DEFAULT 1,
  UNIQUE(network_id, device_id, domain)
);
CREATE INDEX IF NOT EXISTS ix_sites_dev ON site_visits(device_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS ix_sites_net ON site_visits(network_id, last_seen DESC);
CREATE TABLE IF NOT EXISTS speed_results (
  id INTEGER PRIMARY KEY, network_id INTEGER, ts REAL,
  ping_ms REAL, jitter_ms REAL, down_mbps REAL, up_mbps REAL
);
CREATE INDEX IF NOT EXISTS ix_speed_net_ts ON speed_results(network_id, ts DESC);
CREATE TABLE IF NOT EXISTS people (
  id INTEGER PRIMARY KEY, network_id INTEGER, name TEXT, color TEXT DEFAULT '',
  created REAL
);
CREATE TABLE IF NOT EXISTS schedules (
  id INTEGER PRIMARY KEY, network_id INTEGER, person_id INTEGER, name TEXT,
  days TEXT DEFAULT '0,1,2,3,4,5,6', start_min INTEGER, end_min INTEGER,
  enabled INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS presence (
  id INTEGER PRIMARY KEY, network_id INTEGER, person_id INTEGER,
  day TEXT, hour INTEGER, seen INTEGER DEFAULT 1,
  UNIQUE(network_id, person_id, day, hour)
);
CREATE INDEX IF NOT EXISTS ix_presence ON presence(network_id, person_id, day);
"""

_conn = None
_lock = threading.RLock()


def conn() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        _conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA journal_mode=WAL")
        _conn.executescript(SCHEMA)
        _migrate(_conn)
    return _conn


def _migrate(c):
    cols = {r["name"] for r in c.execute("PRAGMA table_info(devices)")}
    for name, ddl in [("blocked", "blocked INTEGER DEFAULT 0"),
                      ("blacklisted", "blacklisted INTEGER DEFAULT 0"),
                      ("notify", "notify INTEGER DEFAULT 0"),
                      ("person_id", "person_id INTEGER DEFAULT 0")]:
        if name not in cols:
            c.execute(f"ALTER TABLE devices ADD COLUMN {ddl}")
    c.commit()


def q(sql, args=(), one=False):
    with _lock:
        cur = conn().execute(sql, args)
        rows = cur.fetchall()
        conn().commit()
        return (rows[0] if rows else None) if one else rows


def ex(sql, args=()) -> int:
    with _lock:
        cur = conn().execute(sql, args)
        conn().commit()
        return cur.lastrowid


# ------------------------------------------------------------------ networks
def upsert_network(gateway_mac: str, cidr: str, ssid: str) -> int:
    now = time.time()
    row = q("SELECT id FROM networks WHERE gateway_mac=?", (gateway_mac,), one=True)
    if row:
        ex("UPDATE networks SET cidr=?, ssid=COALESCE(NULLIF(?,''),ssid), last_seen=? WHERE id=?",
           (cidr, ssid, now, row["id"]))
        return row["id"]
    return ex("INSERT INTO networks(gateway_mac,cidr,ssid,first_seen,last_seen) VALUES(?,?,?,?,?)",
              (gateway_mac, cidr, ssid, now, now))


def get_network(nid: int):
    r = q("SELECT * FROM networks WHERE id=?", (nid,), one=True)
    return dict(r) if r else None


def list_networks():
    return [dict(r) for r in q("SELECT * FROM networks ORDER BY last_seen DESC")]


# ------------------------------------------------------------------ devices
def device_row_to_api(r) -> dict:
    d = dict(r)
    d["names"] = json.loads(d.get("names") or "{}")
    d["ports"] = json.loads(d.get("ports") or "[]")
    vendor = "" if d["randomized"] else d["vendor"]
    d["name"] = (d["name_user"] or d["name_auto"] or vendor
                 or ("Gateway" if d["is_gateway"] else "Private device" if d["randomized"] else d["ip"]))
    d["type"] = d["type_user"] or d["type_auto"]
    for k in ("online", "is_gateway", "is_self", "randomized", "confirmed", "blocked",
              "blacklisted", "notify"):
        d[k] = bool(d.get(k))
    d["person_id"] = d.get("person_id") or 0
    return d


def devices(network_id: int) -> list:
    rows = q("SELECT * FROM devices WHERE network_id=? ORDER BY online DESC, last_seen DESC",
             (network_id,))
    return [device_row_to_api(r) for r in rows]


def device(dev_id: int):
    r = q("SELECT * FROM devices WHERE id=?", (dev_id,), one=True)
    return device_row_to_api(r) if r else None


def device_by_mac(network_id: int, mac: str):
    return q("SELECT * FROM devices WHERE network_id=? AND mac=?", (network_id, mac), one=True)


def insert_device(**f) -> int:
    cols = ",".join(f)
    return ex(f"INSERT INTO devices({cols}) VALUES({','.join('?' * len(f))})", tuple(f.values()))


def update_device(dev_id: int, **f):
    if not f:
        return
    sets = ",".join(f"{k}=?" for k in f)
    ex(f"UPDATE devices SET {sets} WHERE id=?", (*f.values(), dev_id))


def delete_device(dev_id: int):
    ex("DELETE FROM events WHERE device_id=?", (dev_id,))
    ex("DELETE FROM devices WHERE id=?", (dev_id,))


# ------------------------------------------------------------------ events
EVENT_KINDS = ("new_device", "discovered", "online", "offline", "ip_changed",
               "renamed", "blocked", "unblocked")


def add_event(network_id: int, device_id, kind: str, detail: str = ""):
    ex("INSERT INTO events(network_id,device_id,ts,kind,detail) VALUES(?,?,?,?,?)",
       (network_id, device_id, time.time(), kind, detail))


def events(network_id: int, limit: int = 100, device_id=None, since: float = 0) -> list:
    sql = ("SELECT e.*, COALESCE(NULLIF(d.name_user,''), NULLIF(d.name_auto,''),"
           " CASE WHEN d.randomized=1 THEN 'Private device' ELSE NULLIF(d.vendor,'') END,"
           " CASE WHEN d.is_gateway=1 THEN 'Gateway' ELSE d.ip END)"
           " AS device_name, COALESCE(NULLIF(d.type_user,''),d.type_auto) AS device_type"
           " FROM events e LEFT JOIN devices d ON d.id=e.device_id WHERE e.network_id=? AND e.ts>?")
    args = [network_id, since]
    if device_id:
        sql += " AND e.device_id=?"
        args.append(device_id)
    sql += " ORDER BY e.ts DESC LIMIT ?"
    args.append(limit)
    return [dict(r) for r in q(sql, args)]


def prune_events(days: int = 60):
    ex("DELETE FROM events WHERE ts<?", (time.time() - days * 86400,))


# ------------------------------------------------------------------ site visits
def record_site(network_id, device_id, domain, first, last, hits):
    with _lock:
        c = conn()
        cur = c.execute("SELECT id, hits FROM site_visits WHERE network_id=? AND device_id=? AND domain=?",
                        (network_id, device_id, domain))
        row = cur.fetchone()
        if row:
            c.execute("UPDATE site_visits SET last_seen=max(last_seen,?), hits=hits+? WHERE id=?",
                      (last, hits, row["id"]))
        else:
            c.execute("INSERT INTO site_visits(network_id,device_id,domain,first_seen,last_seen,hits)"
                      " VALUES(?,?,?,?,?,?)", (network_id, device_id, domain, first, last, hits))
        c.commit()


def device_sites(device_id, limit=50):
    return [dict(r) for r in q(
        "SELECT domain, first_seen, last_seen, hits FROM site_visits WHERE device_id=?"
        " ORDER BY last_seen DESC LIMIT ?", (device_id, limit))]


def network_sites(network_id, limit=200):
    return [dict(r) for r in q(
        "SELECT s.domain, s.last_seen, s.hits, s.device_id,"
        " COALESCE(NULLIF(d.name_user,''),NULLIF(d.name_auto,''),"
        " CASE WHEN d.randomized=1 THEN 'Private device' ELSE NULLIF(d.vendor,'') END, d.ip) AS device_name,"
        " COALESCE(NULLIF(d.type_user,''),d.type_auto) AS device_type"
        " FROM site_visits s LEFT JOIN devices d ON d.id=s.device_id"
        " WHERE s.network_id=? ORDER BY s.last_seen DESC LIMIT ?", (network_id, limit))]


def clear_sites(network_id, device_id=None):
    if device_id:
        ex("DELETE FROM site_visits WHERE device_id=?", (device_id,))
    else:
        ex("DELETE FROM site_visits WHERE network_id=?", (network_id,))


def prune_sites(days: int = 14):
    ex("DELETE FROM site_visits WHERE last_seen<?", (time.time() - days * 86400,))


# ------------------------------------------------------------------ speed results
def add_speed(network_id, r: dict):
    ex("INSERT INTO speed_results(network_id,ts,ping_ms,jitter_ms,down_mbps,up_mbps)"
       " VALUES(?,?,?,?,?,?)", (network_id, r.get("ts", time.time()), r.get("ping_ms"),
                                r.get("jitter_ms"), r.get("down_mbps"), r.get("up_mbps")))


def speed_history(network_id, limit=50):
    return [dict(r) for r in q("SELECT ts,ping_ms,jitter_ms,down_mbps,up_mbps FROM speed_results"
                               " WHERE network_id=? ORDER BY ts DESC LIMIT ?", (network_id, limit))]


def last_speed(network_id):
    r = q("SELECT ts,ping_ms,jitter_ms,down_mbps,up_mbps FROM speed_results"
          " WHERE network_id=? ORDER BY ts DESC LIMIT 1", (network_id,), one=True)
    return dict(r) if r else None


def prune_speed(days: int = 60):
    ex("DELETE FROM speed_results WHERE ts<?", (time.time() - days * 86400,))


# ------------------------------------------------------------------ people
PERSON_COLORS = ["#6fb7ff", "#5bd49b", "#f5b83d", "#c58af9", "#ff8fab", "#ffd166", "#64d2d2", "#ff9f6b"]


def people(network_id):
    rows = q("SELECT * FROM people WHERE network_id=? ORDER BY name", (network_id,))
    out = []
    for r in rows:
        d = dict(r)
        d["device_count"] = q("SELECT COUNT(*) c FROM devices WHERE person_id=?", (r["id"],), one=True)["c"]
        out.append(d)
    return out


def add_person(network_id, name):
    n = (q("SELECT COUNT(*) c FROM people WHERE network_id=?", (network_id,), one=True)["c"])
    color = PERSON_COLORS[n % len(PERSON_COLORS)]
    return ex("INSERT INTO people(network_id,name,color,created) VALUES(?,?,?,?)",
              (network_id, name.strip()[:40], color, time.time()))


def rename_person(pid, name):
    ex("UPDATE people SET name=? WHERE id=?", (name.strip()[:40], pid))


def delete_person(pid):
    ex("UPDATE devices SET person_id=0 WHERE person_id=?", (pid,))
    ex("DELETE FROM schedules WHERE person_id=?", (pid,))
    ex("DELETE FROM presence WHERE person_id=?", (pid,))
    ex("DELETE FROM people WHERE id=?", (pid,))


def assign_device(dev_id, person_id):
    ex("UPDATE devices SET person_id=? WHERE id=?", (person_id, dev_id))


def person_devices(person_id):
    return [device_row_to_api(r) for r in
            q("SELECT * FROM devices WHERE person_id=? ORDER BY online DESC", (person_id,))]


# ------------------------------------------------------------------ presence
def record_presence(network_id, person_id, day, hour):
    with _lock:
        c = conn()
        c.execute("INSERT OR IGNORE INTO presence(network_id,person_id,day,hour,seen) VALUES(?,?,?,?,1)",
                  (network_id, person_id, day, hour))
        c.commit()


def presence_grid(network_id, person_id, days):
    rows = q("SELECT day,hour FROM presence WHERE network_id=? AND person_id=? AND day IN (%s)"
             % ",".join("?" * len(days)), (network_id, person_id, *days))
    return {(r["day"], r["hour"]) for r in rows}


def prune_presence(days: int = 40):
    import datetime
    cutoff = (datetime.date.today() - datetime.timedelta(days=days)).isoformat()
    ex("DELETE FROM presence WHERE day<?", (cutoff,))


# ------------------------------------------------------------------ schedules
def schedules(network_id):
    return [dict(r) for r in q("SELECT * FROM schedules WHERE network_id=? ORDER BY id", (network_id,))]


def add_schedule(network_id, person_id, name, days, start_min, end_min):
    return ex("INSERT INTO schedules(network_id,person_id,name,days,start_min,end_min,enabled)"
              " VALUES(?,?,?,?,?,?,1)", (network_id, person_id, name[:40], days, start_min, end_min))


def update_schedule(sid, **f):
    if not f:
        return
    sets = ",".join(f"{k}=?" for k in f)
    ex(f"UPDATE schedules SET {sets} WHERE id=?", (*f.values(), sid))


def delete_schedule(sid):
    ex("DELETE FROM schedules WHERE id=?", (sid,))
