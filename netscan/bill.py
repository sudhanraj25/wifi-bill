"""WiFi Bill + Bill Guard, built into NetScan.

- Stores the monthly bill, members, payments, history and an activity log
  in NetScan's data folder (all local - no internet needed).
- Two logins: WIFI (user) sees only the Bill section; Sudhan (admin) sees
  everything and can verify payments, run the month and control the guard.
- The guard, after a chosen day of the month, blocks the internet (through
  NetScan's own blocker) for anyone the admin has NOT verified, and resumes
  it automatically once verified. Runs in this same process.
"""
import base64
import hashlib
import hmac
import json
import os
import threading
import time
from datetime import datetime

from . import config

try:
    from werkzeug.security import check_password_hash, generate_password_hash
except Exception:   # werkzeug ships with fastapi/starlette stack; fallback just in case
    def generate_password_hash(p):
        salt = os.urandom(16)
        return "pbkdf2$" + salt.hex() + "$" + hashlib.pbkdf2_hmac("sha256", p.encode(), salt, 200000).hex()

    def check_password_hash(h, p):
        try:
            _, salt, dig = h.split("$")
            return hmac.compare_digest(dig, hashlib.pbkdf2_hmac("sha256", p.encode(), bytes.fromhex(salt), 200000).hex())
        except Exception:
            return False

DATA = config.DATA_DIR
BILL_FILE = os.path.join(DATA, "bill.json")
USERS_FILE = os.path.join(DATA, "bill_users.json")
HISTORY_FILE = os.path.join(DATA, "bill_history.json")
LOG_FILE = os.path.join(DATA, "bill_log.json")
MAP_FILE = os.path.join(DATA, "bill_devices.json")
GUARD_FILE = os.path.join(DATA, "bill_guard.json")
SECRET_FILE = os.path.join(DATA, "bill_secret.key")

DEFAULT_MEMBERS = ["Rajesh", "Neeraj", "Arshadur", "Sudhan", "Munir", "Kamel", "Parveez",
                   "Farook", "Lemon", "Sharif", "Vishnu", "Pawan", "Gopi", "Azhar", "Adnan",
                   "Rupas", "Unni", "Ishaq", "Rasheed", "Chhan", "Anoop Singh", "Mike",
                   "Saikumar", "Jo", "Niraml", "Ashok", "Mukunda", "Afsar", "Rahul",
                   "Varghese", "Arshad", "Faheem", "Farid"]
DEFAULT_USERS = {"WIFI": {"password": "A123456", "role": "user"},
                 "Sudhan": {"password": "Mercury@123", "role": "admin"}}
DEFAULT_GUARD = {"block_day": 10, "enabled": False, "never_block_names": ["Sudhan"], "safe_macs": []}
METHODS = {"Cash", "Bank transfer", "Online", "Other"}
ADMIN = "admin"
_lock = threading.RLock()


# ---------------- storage ----------------
def _read(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return default


def _write(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def _secret():
    if not os.path.exists(SECRET_FILE):
        _write_text(SECRET_FILE, os.urandom(32).hex())
    return _read_text(SECRET_FILE).encode()


def _read_text(p):
    with open(p, encoding="utf-8") as f:
        return f.read().strip()


def _write_text(p, s):
    with open(p, "w", encoding="utf-8") as f:
        f.write(s)


def load_bill():
    b = _read(BILL_FILE, None)
    if b is None:
        b = {"month": datetime.now().strftime("%B %Y"), "amount": "1.300", "due": "",
             "members": [{"name": n, "paid": False} for n in DEFAULT_MEMBERS]}
        _write(BILL_FILE, b)
    b.setdefault("due", "")
    return b


def load_users():
    u = _read(USERS_FILE, None)
    if u is None:
        u = {k: {"hash": generate_password_hash(v["password"]), "role": v["role"]}
             for k, v in DEFAULT_USERS.items()}
        _write(USERS_FILE, u)
    return u


def guard_cfg():
    return {**DEFAULT_GUARD, **_read(GUARD_FILE, {})}


def device_map():
    return _read(MAP_FILE, {})


def now_stamp():
    return datetime.now().strftime("%d %b %I:%M %p")


def money(v):
    return f"{float(str(v).strip()):.3f}"


def norm_mac(m):
    m = (m or "").strip().lower().replace("-", ":")
    return m


def add_log(action, name, who, method=None):
    items = _read(LOG_FILE, [])
    e = {"t": int(time.time() * 1000), "who": who, "action": action, "name": name}
    if method:
        e["method"] = method
    items.insert(0, e)
    _write(LOG_FILE, items[:300])


# ---------------- auth (signed cookie) ----------------
def login(username, password):
    name = (username or "").strip()
    with _lock:
        users = load_users()
    match = next((u for u in users if u.lower() == name.lower()), None)
    if not match or not check_password_hash(users[match]["hash"], password or ""):
        return None
    return {"user": match, "role": users[match]["role"]}


def make_token(user, role):
    payload = base64.urlsafe_b64encode(json.dumps({"u": user, "r": role, "t": int(time.time())}).encode()).decode()
    sig = hmac.new(_secret(), payload.encode(), hashlib.sha256).hexdigest()[:32]
    return payload + "." + sig


def read_token(tok):
    try:
        payload, sig = (tok or "").split(".", 1)
        good = hmac.new(_secret(), payload.encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, good):
            return None
        d = json.loads(base64.urlsafe_b64decode(payload.encode()))
        return {"user": d["u"], "role": d["r"]}
    except Exception:
        return None


# ---------------- bill actions ----------------
def _member(b, i):
    return b["members"][i] if isinstance(i, int) and 0 <= i < len(b["members"]) else None


def state():
    with _lock:
        return load_bill()


def mark_paid(i, method, who, by_admin):
    method = method if method in METHODS else "Other"
    with _lock:
        b = load_bill()
        m = _member(b, i)
        if not m:
            return None, "Invalid member"
        if not m.get("paid"):
            m.update(paid=True, paid_at=now_stamp(), method=method)
            if by_admin:
                m["verified"] = True
            _write(BILL_FILE, b)
            add_log("paid", m["name"], who, method)
        return b, None


def set_verified(i, who):
    with _lock:
        b = load_bill()
        m = _member(b, i)
        if not m:
            return None, "Invalid member"
        if not m.get("paid"):
            return None, "Not paid yet"
        m["verified"] = True
        _write(BILL_FILE, b)
        add_log("verified", m["name"], who)
        return b, None


def unpay(i, who):
    with _lock:
        b = load_bill()
        m = _member(b, i)
        if not m:
            return None, "Invalid member"
        for k in ("paid_at", "method", "verified"):
            m.pop(k, None)
        m["paid"] = False
        _write(BILL_FILE, b)
        add_log("unpaid", m["name"], who)
        return b, None


def save_bill(month, amount, due):
    month = (month or "").strip()
    if not month:
        return None, "Enter month name"
    try:
        amount = money(amount)
    except ValueError:
        return None, "Invalid amount"
    with _lock:
        b = load_bill()
        b.update(month=month, amount=amount, due=str(due or ""))
        _write(BILL_FILE, b)
        return b, None


def new_month(month, amount, due, who):
    month = (month or "").strip()
    if not month:
        return None, "Enter month name"
    try:
        amount = money(amount)
    except ValueError:
        return None, "Invalid amount"
    with _lock:
        old = load_bill()
        hist = _read(HISTORY_FILE, [])
        hist.insert(0, {**old, "saved": int(time.time() * 1000)})
        _write(HISTORY_FILE, hist[:60])
        b = {"month": month, "amount": amount, "due": str(due or ""),
             "members": [{"name": m["name"], "paid": False} for m in old["members"]]}
        _write(BILL_FILE, b)
        add_log("month", month, who)
        return b, None


def set_members(names, who):
    names = [n.strip() for n in names if n and n.strip()]
    if not names:
        return None, "List is empty"
    with _lock:
        b = load_bill()
        old = {m["name"]: m for m in b["members"]}
        b["members"] = [old.get(n, {"name": n, "paid": False}) for n in names]
        _write(BILL_FILE, b)
        add_log("members", f"{len(names)} names", who)
        return b, None


def change_password(account, current, new, admin_user):
    account = {"wifi": "WIFI", "sudhan": "Sudhan"}.get((account or "").lower(), "")
    if len(new or "") < 6:
        return "Password must be at least 6 characters"
    with _lock:
        users = load_users()
        if account not in users:
            return "Unknown account"
        if not check_password_hash(users[admin_user]["hash"], current or ""):
            return "Your admin password is wrong"
        users[account]["hash"] = generate_password_hash(new)
        _write(USERS_FILE, users)
        add_log("password", account, admin_user)
    return None


def history():
    return _read(HISTORY_FILE, [])


def activity():
    return _read(LOG_FILE, [])[:100]


def set_map(name, macs):
    name = (name or "").strip()
    if not name:
        return "No name"
    macs = sorted({norm_mac(x) for x in macs if norm_mac(x)})
    with _lock:
        m = device_map()
        if macs:
            m[name] = macs
        else:
            m.pop(name, None)
        _write(MAP_FILE, m)
    return None


def set_guard(**kw):
    with _lock:
        g = guard_cfg()
        for k in ("block_day", "enabled", "never_block_names", "safe_macs"):
            if k in kw and kw[k] is not None:
                g[k] = kw[k]
        _write(GUARD_FILE, g)
        return g


# ---------------- the guard (in-process, uses NetScan's blocker) ----------------
def guard_report(today_day=None):
    """Who the guard would block right now, with per-member status."""
    if today_day is None:
        today_day = datetime.now().day
    b = load_bill()
    g = guard_cfg()
    dmap = device_map()
    never = {n.strip().lower() for n in g.get("never_block_names", [])}
    safe = {norm_mac(x) for x in g.get("safe_macs", [])}
    active = today_day >= int(g.get("block_day", 10))
    targets, rows = set(), []
    for m in b["members"]:
        name = m["name"]
        macs = [norm_mac(x) for x in dmap.get(name, [])]
        is_safe = name.strip().lower() in never
        blockable = [x for x in macs if x not in safe]
        should = active and not m.get("verified") and not is_safe
        if should:
            targets.update(blockable)
        rows.append({"name": name, "paid": bool(m.get("paid")), "verified": bool(m.get("verified")),
                     "macs": macs, "mapped": bool(macs),
                     "status": ("safe" if is_safe else "ok" if m.get("verified")
                                else "waiting" if not active else "blocked" if blockable else "unmapped")})
    return {"active": active, "block_day": int(g.get("block_day", 10)), "enabled": bool(g.get("enabled")),
            "today": today_day, "rows": rows, "targets": sorted(targets)}


_guard_state = {"blocked": set()}


def _guard_tick():
    from . import db
    from .blocker import manager
    from .engine import engine
    rep = guard_report()
    if not rep["enabled"]:
        return
    nid = engine.network_id
    if not nid:
        return
    if not manager.capability()["can_block"]:
        return
    want = set(rep["targets"])
    have = _guard_state["blocked"]
    for mac in want - have:
        row = db.device_by_mac(nid, mac)
        if row and manager.block(row["mac"], row["ip"]):
            db.update_device(row["id"], blocked=1)
            db.add_event(nid, row["id"], "blocked", "unpaid bill")
            have.add(mac)
    for mac in have - want:
        manager.unblock(mac)
        row = db.device_by_mac(nid, mac)
        if row:
            db.update_device(row["id"], blocked=0)
            db.add_event(nid, row["id"], "unblocked", "bill paid")
        have.discard(mac)
    engine._bump()


def start_guard(interval=60):
    def loop():
        time.sleep(8)   # let the first network scan finish
        while True:
            try:
                _guard_tick()
            except Exception:
                pass
            time.sleep(interval)
    threading.Thread(target=loop, daemon=True, name="bill-guard").start()
