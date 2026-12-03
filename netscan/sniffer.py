"""Passive site-activity capture — which domains each device looks up or connects to.

Reads three things off the wire with Npcap, without ever sending or forwarding a
packet (so it can't disrupt the network):

  * DNS queries (UDP 53)            -> the domain a device looked up
  * TLS SNI in the ClientHello (443) -> the domain an HTTPS connection is for
  * HTTP Host header (80)            -> the domain of a plain-HTTP request

What you get is the DOMAIN (instagram.com), never the full URL or page, and
nothing when a device uses encrypted DNS (DoH/DoT) and dials an IP directly.

What it can SEE depends on where this PC sits:
  * this PC is the gateway, or on a switch mirror port -> sees every device
  * an ordinary switch / Wi-Fi                         -> mostly this PC only
To capture one specific device without changing the network, use Monitor mode
(ARP intercept) — a separate, opt-in feature.
"""
import struct
import threading
import time

FLUSH_SEC = 5.0

# domains too noisy to be useful — telemetry / CDNs / OS background chatter
_NOISE = (
    "in-addr.arpa", "ip6.arpa", ".local", ".lan", "._tcp", "._udp", "._dns-sd",
    "wpad", "isatap", "dns.msftncsi.com", "msftconnecttest.com", "windowsupdate.com",
    "update.microsoft.com", "time.windows.com", "ntp.", "push.apple.com",
    "mesu.apple.com", "gvt1.com", "gvt2.com",
)


def _is_noise(domain: str) -> bool:
    d = domain.lower()
    return any(n in d for n in _NOISE)


# ------------------------------------------------------------- protocol parsers
def dns_qname(pkt) -> str:
    try:
        from scapy.all import DNS, DNSQR
        if pkt.haslayer(DNSQR) and (not pkt.haslayer(DNS) or pkt[DNS].qr == 0):
            name = pkt[DNSQR].qname
            return (name.decode() if isinstance(name, bytes) else str(name)).rstrip(".")
    except Exception:
        pass
    return ""


def tls_sni(payload: bytes) -> str:
    """Extract the server_name from a TLS ClientHello, with full bounds checks."""
    try:
        if len(payload) < 45 or payload[0] != 0x16:        # not a handshake record
            return ""
        if payload[5] != 0x01:                              # not ClientHello
            return ""
        p = 43                                              # past record+hs hdr, ver, random
        sid = payload[p]; p += 1 + sid                      # session id
        cs = struct.unpack(">H", payload[p:p + 2])[0]; p += 2 + cs   # cipher suites
        cm = payload[p]; p += 1 + cm                        # compression methods
        if p + 2 > len(payload):
            return ""
        ext_total = struct.unpack(">H", payload[p:p + 2])[0]; p += 2
        end = min(len(payload), p + ext_total)
        while p + 4 <= end:
            etype, elen = struct.unpack(">HH", payload[p:p + 4]); p += 4
            if etype == 0x0000:                             # server_name
                # server_name_list(2) + name_type(1) + name_len(2) + name
                np = p + 2 + 1
                nlen = struct.unpack(">H", payload[np:np + 2])[0]; np += 2
                return payload[np:np + nlen].decode("ascii", errors="ignore")
            p += elen
    except Exception:
        pass
    return ""


def http_host(payload: bytes) -> str:
    try:
        head = payload[:800]
        if not head[:7] in (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELE", b"OPTI", b"PATC"):
            # cheap prefix check without listing every verb exactly
            if not any(head.startswith(m) for m in (b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"CONNECT")):
                return ""
        i = head.lower().find(b"\r\nhost:")
        if i < 0:
            return ""
        j = head.find(b"\r\n", i + 2)
        host = head[i + 7: j if j > 0 else None].strip().decode("ascii", errors="ignore")
        return host.split(":")[0]
    except Exception:
        return ""


class Sniffer:
    def __init__(self):
        self._sniffer = None
        self.running = False
        self.reason = "not started"
        self._buf = {}                      # (src_ip, domain) -> [first, last, hits, kind]
        self._lock = threading.Lock()
        self._resolve = None                # ip -> (network_id, device_id) | None
        self._record = None                 # (net_id, dev_id, domain, first, last, hits) -> None
        self._self_ip = ""

    def configure(self, resolve, record, self_ip):
        self._resolve, self._record, self._self_ip = resolve, record, self_ip

    # ------------------------------------------------------------- lifecycle
    def start(self):
        if self.running:
            return
        from .discovery import scapy_available
        if not scapy_available():
            self.reason = "needs Npcap (same as scanning/blocking)"
            return
        try:
            from scapy.all import AsyncSniffer
        except Exception as e:
            self.reason = f"scapy unavailable ({e})"
            return
        self._sniffer = AsyncSniffer(
            filter="udp port 53 or tcp port 80 or tcp port 443",
            prn=self._on_packet, store=False)
        try:
            self._sniffer.start()
        except Exception as e:
            self.reason = f"could not start capture ({e})"
            return
        self.running = True
        self.reason = ""
        threading.Thread(target=self._flush_loop, daemon=True, name="site-flush").start()

    def stop(self):
        self.running = False
        try:
            if self._sniffer:
                self._sniffer.stop()
        except Exception:
            pass

    def status(self) -> dict:
        return {"running": self.running, "reason": self.reason, "buffered": len(self._buf)}

    # ------------------------------------------------------------- capture
    def _on_packet(self, pkt):
        try:
            from scapy.all import IP, IPv6, TCP, Raw
            if pkt.haslayer(IP):
                src = pkt[IP].src
            elif pkt.haslayer(IPv6):
                src = pkt[IPv6].src
            else:
                return
            domain, kind = "", ""
            if pkt.haslayer(TCP) and pkt.haslayer(Raw):
                load = bytes(pkt[Raw].load)
                dport = pkt[TCP].dport
                if dport == 443:
                    domain, kind = tls_sni(load), "https"
                elif dport == 80:
                    domain, kind = http_host(load), "http"
            else:
                domain, kind = dns_qname(pkt), "dns"
            if not domain or _is_noise(domain):
                return
            domain = domain.lower().lstrip(".")
            now = time.time()
            with self._lock:
                rec = self._buf.get((src, domain))
                if rec:
                    rec[1] = now; rec[2] += 1
                else:
                    self._buf[(src, domain)] = [now, now, 1, kind]
        except Exception:
            pass

    def _flush_loop(self):
        while self.running:
            time.sleep(FLUSH_SEC)
            self._flush()

    def _flush(self):
        with self._lock:
            buf, self._buf = self._buf, {}
        if not buf or not self._resolve or not self._record:
            return
        for (src, domain), (first, last, hits, kind) in buf.items():
            who = self._resolve(src)
            if not who:
                continue
            net_id, dev_id = who
            try:
                self._record(net_id, dev_id, domain, first, last, hits)
            except Exception:
                pass


sniffer = Sniffer()
