"""MAC -> vendor lookup.

Uses the official IEEE registry (downloaded once to the data folder, refreshed
every 30 days). Phones and laptops with "private Wi-Fi address" turned on use a
random, locally-administered MAC that belongs to no vendor; we label those as
"Private (randomized)" instead of a misleading "Unknown".
"""
import csv
import io
import threading
import time
import urllib.request

from .config import OUI_PATH

IEEE_URLS = [
    "https://standards-oui.ieee.org/oui/oui.csv",
    "http://standards-oui.ieee.org/oui/oui.csv",
]
REFRESH_SEC = 30 * 86400

_db: dict = {}
_status = "not_loaded"   # not_loaded | downloading | ready | failed
_lock = threading.Lock()


def status() -> dict:
    return {"status": _status, "entries": len(_db)}


def is_randomized(mac: str) -> bool:
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


def lookup(mac: str) -> str:
    if not mac:
        return ""
    if is_randomized(mac):
        return "Private (randomized)"
    return _db.get(mac.replace(":", "")[:6].upper(), "")


def _parse(text: str) -> dict:
    out = {}
    for row in csv.DictReader(io.StringIO(text)):
        a = (row.get("Assignment") or "").strip().upper()
        n = (row.get("Organization Name") or "").strip()
        if len(a) == 6 and n:
            out[a] = _tidy(n)
    return out


def _tidy(name: str) -> str:
    for suffix in (", Inc.", " Inc.", ",Inc.", " Co.,Ltd", " Co., Ltd.", " Co.,Ltd.", " Corporation",
                   " Corp.", " Limited", " Ltd.", " Ltd", " GmbH", " LLC", " Technologies"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name.strip(" ,")


def _download() -> str:
    for url in IEEE_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 NetScan"})
            with urllib.request.urlopen(req, timeout=60) as r:
                data = r.read().decode("utf-8", errors="ignore")
            if "Assignment" in data[:200]:
                return data
        except Exception:
            continue
    return ""


def _load_worker():
    global _db, _status
    text = ""
    fresh = OUI_PATH.exists() and time.time() - OUI_PATH.stat().st_mtime < REFRESH_SEC
    if OUI_PATH.exists():
        text = OUI_PATH.read_text(encoding="utf-8", errors="ignore")
        with _lock:
            _db = _parse(text)
            _status = "ready" if _db else "failed"
    if not fresh:
        if not _db:
            _status = "downloading"
        new = _download()
        if new:
            OUI_PATH.write_text(new, encoding="utf-8")
            with _lock:
                _db = _parse(new)
                _status = "ready"
        elif not _db:
            _status = "failed"


def load_async():
    threading.Thread(target=_load_worker, daemon=True, name="oui-loader").start()
