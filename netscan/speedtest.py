"""Internet performance: latency, jitter, download and (light) upload.

No third-party speedtest library — it measures against public endpoints over
plain HTTPS so it works through the normal network stack (no Npcap needed):

  * latency / jitter : repeated small HTTPS GETs to a fast CDN, timed
  * download         : pull a few MB from Cloudflare's speed endpoint
  * upload           : POST a few MB to httpbin (coarse, but indicative)

Results are deliberately labelled "approximate" — a browser-based test on a
wired machine is the reference; this is for trend and sanity, like Fing's
Internet performance strip.
"""
import json
import statistics
import time
import urllib.request

UA = {"User-Agent": "NetScan/1.0"}

LATENCY_URL = "https://www.cloudflare.com/cdn-cgi/trace"
DOWN_URL = "https://speed.cloudflare.com/__down?bytes={n}"
UP_URL = "https://speed.cloudflare.com/__up"

_state = {"running": False, "phase": "", "progress": 0.0,
          "last": None, "error": ""}


def state() -> dict:
    return dict(_state)


def _get(url, timeout=15):
    req = urllib.request.Request(url, headers=UA)
    return urllib.request.urlopen(req, timeout=timeout)


def measure_latency(samples=6):
    times = []
    for _ in range(samples):
        t = time.perf_counter()
        try:
            with _get(LATENCY_URL, timeout=5) as r:
                r.read()
            times.append((time.perf_counter() - t) * 1000)
        except Exception:
            pass
        time.sleep(0.05)
    if not times:
        return None, None
    times.sort()
    keep = times[: max(1, len(times) - 1)]        # drop the worst outlier
    ping = round(statistics.mean(keep), 1)
    jitter = round(statistics.pstdev(keep), 1) if len(keep) > 1 else 0.0
    return ping, jitter


def measure_download(target_bytes=8_000_000, timeout=20):
    t = time.perf_counter()
    got = 0
    try:
        with _get(DOWN_URL.format(n=target_bytes), timeout=timeout) as r:
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                got += len(chunk)
                if time.perf_counter() - t > timeout:
                    break
    except Exception:
        if got == 0:
            return None
    dt = time.perf_counter() - t
    if dt <= 0 or got == 0:
        return None
    return round((got * 8) / dt / 1_000_000, 1)       # Mbps


def measure_upload(target_bytes=4_000_000, timeout=20):
    payload = b"0" * target_bytes
    t = time.perf_counter()
    try:
        req = urllib.request.Request(UP_URL, data=payload, headers={**UA, "Content-Type": "application/octet-stream"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            r.read()
    except Exception:
        return None
    dt = time.perf_counter() - t
    if dt <= 0:
        return None
    return round((target_bytes * 8) / dt / 1_000_000, 1)


def run(progress_cb=None) -> dict:
    """Run a full test. Returns the result dict; also stashed in _state['last']."""
    if _state["running"]:
        return {"error": "A test is already running"}
    _state.update(running=True, phase="latency", progress=0.05, error="")

    def step(phase, pct):
        _state.update(phase=phase, progress=pct)
        if progress_cb:
            progress_cb(dict(_state))

    try:
        step("latency", 0.1)
        ping, jitter = measure_latency()
        step("download", 0.35)
        down = measure_download()
        step("upload", 0.75)
        up = measure_upload()
        step("done", 1.0)
        result = {"ts": time.time(), "ping_ms": ping, "jitter_ms": jitter,
                  "down_mbps": down, "up_mbps": up,
                  "ok": any(v is not None for v in (ping, down, up))}
        _state["last"] = result
        _state["error"] = "" if result["ok"] else "Could not reach the test servers"
        return result
    except Exception as e:
        _state["error"] = f"{type(e).__name__}: {e}"
        return {"error": _state["error"]}
    finally:
        _state.update(running=False, phase="", progress=0.0)
