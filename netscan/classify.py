"""Guess a device type from vendor, hostname and open ports. User choice always wins."""
import re

TYPES = ["router", "computer", "laptop", "phone", "tablet", "tv", "printer", "camera",
         "speaker", "nas", "console", "watch", "network", "iot", "unknown"]

_NAME_RULES = [
    (r"ipad|tab[-_ ]|galaxy-?tab|tablet|kindle|fire-", "tablet"),
    (r"iphone|android|galaxy|pixel|redmi|oneplus|oppo|vivo|realme|huawei-|honor|poco|moto", "phone"),
    (r"macbook|laptop|thinkpad|ideapad|vivobook|zenbook|latitude|elitebook|probook|inspiron|surface", "laptop"),
    (r"desktop|-pc\b|^pc-|imac|workstation|optiplex|win-|desktop-", "computer"),
    (r"tv|bravia|roku|chromecast|firetv|fire-tv|appletv|apple-tv|webos|tizen|androidtv", "tv"),
    (r"printer|epson|hp[a-f0-9]{6}|canon|brother|laserjet|deskjet|officejet", "printer"),
    (r"cam|ipc|dvr|nvr|hikvision|dahua|ezviz|imou", "camera"),
    (r"echo|alexa|sonos|homepod|nest-?(mini|audio)|google-?home|speaker", "speaker"),
    (r"nas|synology|diskstation|qnap|readynas|truenas", "nas"),
    (r"playstation|ps[45]|xbox|nintendo|switch", "console"),
    (r"watch", "watch"),
    (r"esp[-_]?\d|esp32|tasmota|shelly|tuya|sonoff|smartplug|bulb|wiz|yeelight", "iot"),
    (r"router|gateway|archer|tplink-|ap-|unifi|mikrotik|deco|eero|switch-|extender", "network"),
]

_VENDOR_RULES = [
    (r"hikvision|dahua|ezviz|axis comm|uniview|reolink", "camera"),
    (r"espressif|tuya|shenzhen|itead|shelly|signify|philips lighting|lifx", "iot"),
    (r"synology|qnap|western digital", "nas"),
    (r"sonos|amazon|bose", "speaker"),
    (r"sony interactive|nintendo", "console"),
    (r"roku|lg electronics|tcl|hisense|vizio", "tv"),
    (r"seiko epson|brother industries|canon|lexmark|kyocera|ricoh|xerox", "printer"),
    (r"tp-link|netgear|ubiquiti|mikrotik|d-link|zyxel|aruba|cisco|juniper|tenda|huawei device|zte|"
     r"ruijie|fortinet|cambium", "network"),
    (r"apple|samsung|xiaomi|oneplus|oppo|vivo|realme|motorola|huawei|honor|google", "phone"),
    (r"intel|dell|lenovo|hewlett|hp inc|asustek|micro-star|gigabyte|acer|liteon|azurewave|"
     r"realtek|microsoft", "computer"),
    (r"raspberry", "iot"),
    (r"private \(randomized\)", "phone"),   # modern phones randomize their MAC
]


def guess(vendor: str, name: str, ports=(), is_gateway=False, is_self=False) -> str:
    if is_gateway:
        return "router"
    if is_self:
        return "computer"
    n = (name or "").lower()
    for rx, t in _NAME_RULES:
        if n and re.search(rx, n):
            return t
    ports = set(ports or ())
    if ports & {9100, 631, 515}:
        return "printer"
    if ports & {554, 8000, 37777}:
        return "camera"
    if 62078 in ports:
        return "phone"           # iOS lockdown service
    if 3389 in ports or 445 in ports:
        return "computer"
    v = (vendor or "").lower()
    for rx, t in _VENDOR_RULES:
        if v and re.search(rx, v):
            return t
    return "unknown"
