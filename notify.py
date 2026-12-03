"""Desktop/tray notifications.

Uses the tray icon (pystray) when the launcher provides it, so alerts appear as
native balloon/toast notifications on Windows. Falls back to the `plyer` or
`win10toast` libraries if present, and finally to a no-op (the event is still
recorded and shown in the app's Activity feed).
"""
import threading
import time

_tray = None          # set by run.py if a pystray Icon exists
_last = {}            # (kind, key) -> ts, to throttle duplicate alerts
_THROTTLE = 30.0
_lock = threading.Lock()


def set_tray(icon):
    global _tray
    _tray = icon


def _throttled(kind, key) -> bool:
    now = time.time()
    with _lock:
        k = (kind, key)
        if now - _last.get(k, 0) < _THROTTLE:
            return True
        _last[k] = now
        return False


def send(title: str, message: str, kind: str = "", key: str = ""):
    if _throttled(kind, key):
        return
    # 1) tray balloon (best on Windows)
    if _tray is not None:
        try:
            _tray.notify(message, title)
            return
        except Exception:
            pass
    # 2) plyer
    try:
        from plyer import notification
        notification.notify(title=title, message=message, app_name="NetScan", timeout=6)
        return
    except Exception:
        pass
    # 3) win10toast
    try:
        from win10toast import ToastNotifier
        ToastNotifier().show_toast(title, message, duration=6, threaded=True)
        return
    except Exception:
        pass
    # 4) no-op: the event still lands in the Activity feed
