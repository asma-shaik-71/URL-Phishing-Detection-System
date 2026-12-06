import math
import re
from collections import Counter
from urllib.parse import urlparse

NUM_COLS = [
    "host_len", "num_dots", "num_hyphens", "num_subdomains",
    "has_ip", "digit_ratio", "host_entropy", "tld_len",
]


def _entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in counts.values())


def get_host(url):
    raw = str(url).strip()
    if not raw.startswith(("http://", "https://")):
        raw = "http://" + raw
    try:
        host = (urlparse(raw).hostname or "").lower()
    except ValueError:
        host = ""
    if host.startswith("www."):
        host = host[4:]
    return host


def make_row(url):
    host = get_host(url)
    parts = host.split(".")
    return {
        "host": host,
        "host_len": len(host),
        "num_dots": host.count("."),
        "num_hyphens": host.count("-"),
        "num_subdomains": max(len(parts) - 2, 0),
        "has_ip": int(bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))),
        "digit_ratio": sum(c.isdigit() for c in host) / max(len(host), 1),
        "host_entropy": _entropy(host),
        "tld_len": len(parts[-1]) if parts else 0,
    }