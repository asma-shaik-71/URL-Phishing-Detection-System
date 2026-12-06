import pandas as pd

# Ye platforms alag alag logon ko subdomain dete hain, isliye inke subdomain trusted nahi
SHARED_HOSTING = {
    "github.io", "blogspot.com", "firebaseapp.com", "web.app", "herokuapp.com",
    "amazonaws.com", "cloudfront.net", "azurewebsites.net", "weebly.com",
    "wixsite.com", "000webhostapp.com", "netlify.app", "vercel.app",
    "pages.dev", "workers.dev", "wordpress.com", "godaddysites.com",
    "myshopify.com", "appspot.com", "onrender.com", "glitch.me",
}

_exact = None
_sub = None


def load_tranco():
    t = pd.read_csv("tranco.csv", header=None, names=["rank", "domain"])
    t["rank"] = pd.to_numeric(t["rank"], errors="coerce")
    t = t.dropna().sort_values("rank")
    t["domain"] = t["domain"].astype(str).str.lower()
    return t


def _load():
    global _exact, _sub
    if _exact is not None:
        return
    try:
        t = load_tranco()
        _exact = set(t["domain"].head(100000))
        _sub = set(t["domain"].head(1000)) - SHARED_HOSTING
    except FileNotFoundError:
        _exact, _sub = set(), set()


def is_trusted(host):
    _load()
    host = host.lower()
    if host.startswith("www."):
        host = host[4:]
    if host in _exact:
        return True
    parts = host.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in _sub:
            return True
    return False