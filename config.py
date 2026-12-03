"""App configuration, data paths and the API auth token."""
import json
import os
import secrets
import sys
import threading
from pathlib import Path

APP_NAME = "NetScan"
API_VERSION = 1


def _data_dir() -> Path:
    # Portable: keep all data in a "data" folder inside the app, so the whole
    # thing is one self-contained app. Falls back to the user profile if the
    # app folder is read-only.
    app_root = Path(__file__).resolve().parent.parent
    d = app_root / "data"
    try:
        d.mkdir(parents=True, exist_ok=True)
        test = d / ".w"; test.write_text("1"); test.unlink()
        return d
    except Exception:
        if sys.platform.startswith("win"):
            base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        else:
            base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
        d = base / "NetScan"; d.mkdir(parents=True, exist_ok=True)
        return d


DATA_DIR = _data_dir()
DB_PATH = DATA_DIR / "netscan.db"
OUI_PATH = DATA_DIR / "oui.csv"
CONFIG_PATH = DATA_DIR / "config.json"

DEFAULTS = {
    "port": 8765,
    "bind": "0.0.0.0",            # 0.0.0.0 so the Android app can link over LAN
    "scan_interval_sec": 30,      # full sweep interval
    "offline_after_sec": 300,     # unseen this long -> offline (grace for sleeping phones)
    "max_hosts": 1024,            # cap sweep size (/22)
    "interface_ip": "",           # force a specific local IP/interface; "" = auto
    "token": "",
    "autoblock": False,           # auto-block newly-seen unknown devices
    "notify_new": True,           # desktop alert when a new/unknown device joins
    "notify_enabled": True,       # master switch for desktop alerts
    "speed_auto_hours": 0,        # auto speed test every N hours (0 = off)
}

_lock = threading.Lock()
_cfg: dict = {}


def load() -> dict:
    global _cfg
    with _lock:
        data = {}
        if CONFIG_PATH.exists():
            try:
                data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            except Exception:
                data = {}
        cfg = {**DEFAULTS, **data}
        if not cfg["token"]:
            cfg["token"] = secrets.token_urlsafe(24)
        CONFIG_PATH.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        _cfg = cfg
        return dict(cfg)


def get(key: str):
    if not _cfg:
        load()
    return _cfg.get(key, DEFAULTS.get(key))


def update(**kwargs) -> dict:
    if not _cfg:
        load()
    with _lock:
        for k, v in kwargs.items():
            if k in DEFAULTS:
                _cfg[k] = v
        CONFIG_PATH.write_text(json.dumps(_cfg, indent=2), encoding="utf-8")
        return dict(_cfg)
