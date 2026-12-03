"""REST API v1.

Local requests (the desktop window) need no token. Requests from other machines
(the Android app in linked mode) must send the header  X-Auth-Token: <token>.
The token is shown on the desktop Settings page.
"""
import json
import socket
import time
from pathlib import Path

from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse

from . import bill, blocker, classify, config, db, security, speedtest, tools
from .engine import engine

WEB_DIR = Path(__file__).parent / "web"
LOCAL = {"127.0.0.1", "::1", "localhost", "testclient"}

app = FastAPI(title="NetScan", version=str(config.API_VERSION), docs_url="/api/docs",
              redoc_url=None, openapi_url="/api/openapi.json")


@app.middleware("http")
async def auth(request: Request, call_next):
    path = request.url.path
    # /api/bill/* has its own login (cookie), so it is open to everyone on the LAN.
    if path.startswith("/api/") and path != "/api/info" and not path.startswith("/api/bill"):
        client = request.client.host if request.client else ""
        if client not in LOCAL and request.headers.get("X-Auth-Token") != config.get("token"):
            # also allow an admin signed in through the bill (Sudhan) from any device
            w = bill.read_token(request.cookies.get("bill_session", ""))
            if not (w and w.get("role") == "admin"):
                return JSONResponse({"detail": "Missing or wrong X-Auth-Token"}, status_code=401)
    return await call_next(request)


# ================================================================== WiFi Bill + Guard
COOKIE = "bill_session"


def _who(request: Request):
    return bill.read_token(request.cookies.get(COOKIE, ""))


def _need_login(request: Request):
    w = _who(request)
    if not w:
        raise HTTPException(401, "Please sign in")
    return w


def _need_admin(request: Request):
    w = _need_login(request)
    if w["role"] != "admin":
        raise HTTPException(403, "Admin only")
    return w


@app.post("/api/bill/login")
def bill_login(body: dict = Body(...)):
    w = bill.login(body.get("username", ""), body.get("password", ""))
    if not w:
        raise HTTPException(401, "Wrong username or password")
    resp = JSONResponse({"user": w["user"], "role": w["role"]})
    resp.set_cookie(COOKIE, bill.make_token(w["user"], w["role"]),
                    max_age=30 * 24 * 3600, httponly=True, samesite="lax")
    return resp


@app.post("/api/bill/logout")
def bill_logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(COOKIE)
    return resp


@app.get("/api/bill/me")
def bill_me(request: Request):
    return _need_login(request)


@app.get("/api/bill/state")
def bill_state(request: Request):
    _need_login(request)
    return bill.state()


@app.post("/api/bill/pay")
def bill_pay(request: Request, body: dict = Body(...)):
    w = _need_login(request)
    b, err = bill.mark_paid(body.get("i"), str(body.get("method", "Cash")), w["user"], w["role"] == "admin")
    if err:
        raise HTTPException(400, err)
    return b


@app.post("/api/bill/verify")
def bill_verify(request: Request, body: dict = Body(...)):
    w = _need_admin(request)
    b, err = bill.set_verified(body.get("i"), w["user"])
    if err:
        raise HTTPException(400, err)
    return b


@app.post("/api/bill/unpay")
def bill_unpay(request: Request, body: dict = Body(...)):
    w = _need_admin(request)
    b, err = bill.unpay(body.get("i"), w["user"])
    if err:
        raise HTTPException(400, err)
    return b


@app.post("/api/bill/save")
def bill_save(request: Request, body: dict = Body(...)):
    _need_admin(request)
    b, err = bill.save_bill(body.get("month"), body.get("amount"), body.get("due"))
    if err:
        raise HTTPException(400, err)
    return b


@app.post("/api/bill/newmonth")
def bill_newmonth(request: Request, body: dict = Body(...)):
    w = _need_admin(request)
    b, err = bill.new_month(body.get("month"), body.get("amount"), body.get("due"), w["user"])
    if err:
        raise HTTPException(400, err)
    return b


@app.post("/api/bill/members")
def bill_members(request: Request, body: dict = Body(...)):
    w = _need_admin(request)
    names = str(body.get("names", "")).splitlines()
    b, err = bill.set_members(names, w["user"])
    if err:
        raise HTTPException(400, err)
    return b


@app.post("/api/bill/password")
def bill_password(request: Request, body: dict = Body(...)):
    w = _need_admin(request)
    err = bill.change_password(body.get("account"), body.get("current"), body.get("new"), w["user"])
    if err:
        raise HTTPException(400, err)
    return {"ok": True}


@app.get("/api/bill/history")
def bill_history(request: Request):
    _need_admin(request)
    return bill.history()


@app.get("/api/bill/activity")
def bill_activity(request: Request):
    _need_admin(request)
    return bill.activity()


@app.get("/api/bill/guard")
def bill_guard(request: Request):
    _need_admin(request)
    rep = bill.guard_report()
    rep["map"] = bill.device_map()
    rep["can_block"] = blocker.manager.capability()["can_block"]
    rep["block_reason"] = blocker.manager.capability()["reason"]
    return rep


@app.post("/api/bill/guard")
def bill_guard_set(request: Request, body: dict = Body(...)):
    _need_admin(request)
    kw = {}
    if "block_day" in body:
        kw["block_day"] = max(1, min(28, int(body["block_day"])))
    if "enabled" in body:
        kw["enabled"] = bool(body["enabled"])
    return bill.set_guard(**kw)


@app.get("/api/bill/devices")
def bill_devices(request: Request):
    _need_admin(request)
    nid = engine.network_id
    out = []
    for d in (db.devices(nid) if nid else []):
        if d.get("is_self") or d.get("is_gateway"):
            continue
        out.append({"mac": d.get("mac"), "name": d.get("name"), "ip": d.get("ip"), "online": bool(d.get("online"))})
    return out


@app.post("/api/bill/map")
def bill_map_set(request: Request, body: dict = Body(...)):
    _need_admin(request)
    err = bill.set_map(body.get("name"), body.get("macs", []))
    if err:
        raise HTTPException(400, err)
    return bill.device_map()


def _dev_or_404(dev_id: int) -> dict:
    d = db.device(dev_id)
    if not d or d["network_id"] != engine.network_id:
        raise HTTPException(404, "Device not found on the current network")
    return d


# ------------------------------------------------------------------ info / status
@app.get("/api/info")
def info():
    return {"app": "NetScan", "api_version": config.API_VERSION, "hostname": socket.gethostname()}


@app.get("/api/status")
def status():
    return engine.status()


@app.post("/api/scan")
def scan():
    engine.scan_now()
    return {"ok": True}


# ------------------------------------------------------------------ devices
@app.get("/api/devices")
def devices(since_rev: int = -1):
    if since_rev == engine.rev:
        return {"rev": engine.rev, "unchanged": True, "devices": []}
    nid = engine.network_id
    return {"rev": engine.rev, "unchanged": False, "devices": db.devices(nid) if nid else []}


@app.get("/api/devices/{dev_id}")
def device(dev_id: int):
    return _dev_or_404(dev_id)


@app.patch("/api/devices/{dev_id}")
def edit_device(dev_id: int, body: dict = Body(...)):
    _dev_or_404(dev_id)
    upd = {}
    if "name" in body:
        upd["name_user"] = str(body["name"] or "").strip()[:80]
    if "type" in body:
        t = str(body["type"] or "")
        if t and t not in classify.TYPES:
            raise HTTPException(400, f"type must be one of {classify.TYPES}")
        upd["type_user"] = t
    if "notes" in body:
        upd["notes"] = str(body["notes"] or "")[:1000]
    if "confirmed" in body:
        upd["confirmed"] = int(bool(body["confirmed"]))
    db.update_device(dev_id, **upd)
    if "name_user" in upd:
        db.add_event(engine.network_id, dev_id, "renamed", upd["name_user"])
    engine._bump()
    return db.device(dev_id)


@app.delete("/api/devices/{dev_id}")
def remove_device(dev_id: int):
    _dev_or_404(dev_id)
    db.delete_device(dev_id)
    engine._bump()
    return {"ok": True}


@app.get("/api/devices/{dev_id}/events")
def device_events(dev_id: int, limit: int = 50):
    _dev_or_404(dev_id)
    return db.events(engine.network_id, limit, device_id=dev_id)


@app.get("/api/devices/{dev_id}/sites")
def device_sites(dev_id: int, limit: int = 50):
    _dev_or_404(dev_id)
    return db.device_sites(dev_id, min(limit, 200))


@app.get("/api/sites")
def sites(limit: int = 200):
    nid = engine.network_id
    return {"sites": db.network_sites(nid, min(limit, 500)) if nid else [],
            "capture": engine.status()["sites"]}


@app.delete("/api/sites")
def clear_sites(dev_id: int = -1):
    nid = engine.network_id
    db.clear_sites(nid, dev_id if dev_id > 0 else None)
    engine._bump()
    return {"ok": True}


@app.post("/api/devices/{dev_id}/ports")
async def scan_ports(dev_id: int):
    d = _dev_or_404(dev_id)
    found = await run_in_threadpool(tools.port_scan, d["ip"])
    ports = [p["port"] for p in found]
    upd = {"ports": json.dumps(ports), "ports_scanned": time.time()}
    if not d["type_user"]:
        upd["type_auto"] = classify.guess(d["vendor"], d["name_auto"], ports, d["is_gateway"], d["is_self"])
    db.update_device(dev_id, **upd)
    engine._bump()
    return {"ports": found}


@app.post("/api/devices/{dev_id}/wol")
def wol(dev_id: int):
    d = _dev_or_404(dev_id)
    return {"ok": tools.wake_on_lan(d["mac"])}


@app.post("/api/devices/{dev_id}/block")
def block_device(dev_id: int):
    d = _dev_or_404(dev_id)
    if d["is_self"] or d["is_gateway"]:
        raise HTTPException(400, "This PC and the gateway can't be blocked")
    cap = blocker.manager.capability()
    if not cap["can_block"]:
        raise HTTPException(409, f"Blocking is unavailable: {cap['reason']}")
    if not blocker.manager.block(d["mac"], d["ip"]):
        raise HTTPException(409, "Could not start the block")
    db.update_device(dev_id, blocked=1)
    db.add_event(engine.network_id, dev_id, "blocked", d["ip"])
    engine._bump()
    return db.device(dev_id)


@app.post("/api/devices/{dev_id}/unblock")
def unblock_device(dev_id: int):
    d = _dev_or_404(dev_id)
    blocker.manager.unblock(d["mac"])
    db.update_device(dev_id, blocked=0)
    db.add_event(engine.network_id, dev_id, "unblocked", d["ip"])
    engine._bump()
    return db.device(dev_id)


# ------------------------------------------------------------------ events / networks
@app.get("/api/events")
def events(limit: int = 100, since: float = 0):
    nid = engine.network_id
    return db.events(nid, min(limit, 500), since=since) if nid else []


@app.get("/api/networks")
def networks():
    return db.list_networks()


@app.patch("/api/networks/{nid}")
def rename_network(nid: int, body: dict = Body(...)):
    db.ex("UPDATE networks SET name=? WHERE id=?", (str(body.get("name", ""))[:60], nid))
    engine._bump()
    return {"ok": True}


# ------------------------------------------------------------------ tools
# ------------------------------------------------------------------ speed test
@app.get("/api/speed")
def speed_status():
    nid = engine.network_id
    return {"state": speedtest.state(),
            "last": db.last_speed(nid) if nid else None,
            "history": db.speed_history(nid, 60) if nid else []}


@app.post("/api/speed/run")
async def speed_run():
    if speedtest.state()["running"]:
        raise HTTPException(409, "A speed test is already running")
    result = await run_in_threadpool(speedtest.run)
    if result.get("ok") and engine.network_id:
        db.add_speed(engine.network_id, result)
        engine._bump()
    return result


# ------------------------------------------------------------------ security
@app.get("/api/security")
def security_overview():
    nid = engine.network_id
    return security.overview(nid) if nid else {}


@app.post("/api/security/scan-router")
async def security_scan_router():
    return await run_in_threadpool(security.scan_router, engine.net)


@app.patch("/api/security/autoblock")
def security_autoblock(body: dict = Body(...)):
    on = bool(body.get("enabled"))
    config.update(autoblock=on)
    return {"autoblock": on}


@app.post("/api/devices/{dev_id}/blacklist")
def blacklist_device(dev_id: int, body: dict = Body(...)):
    d = _dev_or_404(dev_id)
    if d["is_self"] or d["is_gateway"]:
        raise HTTPException(400, "This PC and the gateway can't be blacklisted")
    on = bool(body.get("blacklisted", True))
    db.update_device(dev_id, blacklisted=int(on))
    if on and not d["blocked"]:
        if blocker.manager.capability()["can_block"]:
            blocker.manager.block(d["mac"], d["ip"]); db.update_device(dev_id, blocked=1)
    elif not on and d["blocked"]:
        blocker.manager.unblock(d["mac"]); db.update_device(dev_id, blocked=0)
    db.add_event(engine.network_id, dev_id, "blacklisted" if on else "unblacklisted", d["ip"])
    engine._bump()
    return db.device(dev_id)


# ------------------------------------------------------------------ people
@app.get("/api/people")
def list_people():
    nid = engine.network_id
    return db.people(nid) if nid else []


@app.post("/api/people")
def create_person(body: dict = Body(...)):
    name = str(body.get("name", "")).strip()
    if not name:
        raise HTTPException(400, "Name required")
    pid = db.add_person(engine.network_id, name)
    engine._bump()
    return {"id": pid}


@app.patch("/api/people/{pid}")
def edit_person(pid: int, body: dict = Body(...)):
    if "name" in body:
        db.rename_person(pid, str(body["name"]))
    engine._bump()
    return {"ok": True}


@app.delete("/api/people/{pid}")
def remove_person(pid: int):
    db.delete_person(pid)
    engine._bump()
    return {"ok": True}


@app.get("/api/people/{pid}/presence")
def person_presence(pid: int, range: str = "7"):
    return security.presence_for(engine.network_id, pid, range)


@app.post("/api/devices/{dev_id}/assign")
def assign(dev_id: int, body: dict = Body(...)):
    _dev_or_404(dev_id)
    db.assign_device(dev_id, int(body.get("person_id", 0)))
    engine._bump()
    return db.device(dev_id)


# ------------------------------------------------------------------ schedules
@app.get("/api/schedules")
def list_schedules():
    nid = engine.network_id
    return db.schedules(nid) if nid else []


@app.post("/api/schedules")
def create_schedule(body: dict = Body(...)):
    nid = engine.network_id
    sid = db.add_schedule(nid, int(body["person_id"]), str(body.get("name", "Limit")),
                          str(body.get("days", "0,1,2,3,4,5,6")),
                          int(body["start_min"]), int(body["end_min"]))
    engine._bump()
    return {"id": sid}


@app.patch("/api/schedules/{sid}")
def edit_schedule(sid: int, body: dict = Body(...)):
    allowed = {k: body[k] for k in ("name", "days", "start_min", "end_min", "enabled") if k in body}
    if "enabled" in allowed:
        allowed["enabled"] = int(bool(allowed["enabled"]))
    db.update_schedule(sid, **allowed)
    engine._bump()
    return {"ok": True}


@app.delete("/api/schedules/{sid}")
def remove_schedule(sid: int):
    db.delete_schedule(sid)
    engine._bump()
    return {"ok": True}


@app.patch("/api/devices/{dev_id}/notify")
def set_notify(dev_id: int, body: dict = Body(...)):
    _dev_or_404(dev_id)
    db.update_device(dev_id, notify=int(bool(body.get("notify"))))
    engine._bump()
    return db.device(dev_id)


@app.post("/api/tools/ping")
async def tool_ping(body: dict = Body(...)):
    return await run_in_threadpool(tools.ping_series, str(body.get("host", "")), 5)


@app.post("/api/tools/traceroute")
async def tool_trace(body: dict = Body(...)):
    return await run_in_threadpool(tools.traceroute, str(body.get("host", "8.8.8.8")))


# ------------------------------------------------------------------ settings (desktop only)
@app.get("/api/settings")
def get_settings(request: Request):
    cfg = config.load()
    if request.client and request.client.host not in LOCAL:
        cfg.pop("token", None)
    cfg["lan_url"] = f"http://{engine.net.get('ip', '')}:{cfg['port']}"
    return cfg


@app.patch("/api/settings")
def set_settings(request: Request, body: dict = Body(...)):
    if request.client and request.client.host not in LOCAL:
        raise HTTPException(403, "Settings can only be changed on the desktop")
    allowed = {k: body[k] for k in ("scan_interval_sec", "offline_after_sec", "interface_ip",
                                    "notify_enabled", "notify_new", "speed_auto_hours") if k in body}
    cfg = config.update(**allowed)
    engine.scan_now()
    return cfg


# ------------------------------------------------------------------ web UI
@app.get("/")
def index():
    return FileResponse(WEB_DIR / "index.html")