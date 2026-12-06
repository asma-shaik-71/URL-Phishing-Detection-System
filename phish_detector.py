"""
URL Phishing Detection System
Author: Shaik Asma
Based on HookPhish by Olivier Konaté (https://github.com/0liverFlow/HookPhish),
released under the MIT License.
"""

import os
import re
import socket
import ssl
import time
from urllib.parse import urlparse

import joblib
import pandas as pd
import requests
import whois

from allowlist import is_trusted
from features import NUM_COLS, get_host, make_row

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
try:
    MODEL = joblib.load(os.path.join(BASE_DIR, "model.pkl"))
except FileNotFoundError:
    MODEL = None

NUM_LABELS = {
    "host_len": "long domain name",
    "num_dots": "many dots in domain",
    "num_hyphens": "hyphens in domain",
    "num_subdomains": "many subdomains",
    "has_ip": "IP address used as host",
    "digit_ratio": "many digits in domain",
    "host_entropy": "random-looking domain",
    "tld_len": "unusual domain ending length",
}


def _pretty(name):
    if name.startswith("txt__"):
        return f'domain contains "{name[5:]}"'
    return NUM_LABELS.get(name.replace("num__", ""), name)


def _overlaps(a, b):
    a, b = a.strip(), b.strip()
    if a in b or b in a:
        return True
    return any(a[i:i + 3] in b for i in range(len(a) - 2))


def _ml_score(host, top=5):
    """Returns (phishing probability, [(reason, weight), ...])"""
    row = pd.DataFrame([make_row(host)])[["host"] + NUM_COLS]
    prob = float(MODEL.predict_proba(row)[0][1])

    pre = MODEL.named_steps["pre"]
    clf = MODEL.named_steps["clf"]
    xt = pre.transform(row)
    xt = xt.toarray() if hasattr(xt, "toarray") else xt
    contrib = xt[0] * clf.coef_[0]
    names = pre.get_feature_names_out()

    reasons, kept = [], []
    for i in contrib.argsort()[::-1]:
        if contrib[i] <= 0.05 or len(reasons) == top:
            break
        n = names[i]
        if n.startswith("txt__"):
            tok = n[5:]
            if len(tok.strip()) < 4 and not tok.startswith("."):
                continue                      # bahut chhote tukde
            if any(_overlaps(tok, k) for k in kept):
                continue                      # pehle se kept tukde se overlap
            kept.append(tok)
        reasons.append((_pretty(n), float(contrib[i])))
    return prob, reasons

class PhishDetector:

    def __init__(self, url: str):
        if not url.startswith(("http://", "https://")):
            raise ValueError("URL must start with http:// or https://")

        self.original_url = url
        self.final_url = url
        self.domain = self._extract_domain(url)
        self.defanged_url = self._defang(url)

        self.notes = []              # extra observations (score mein nahi jodte)
        self.google_flagged = False

        self.ip_address = "Unable to resolve"
        self.registrar = "Unknown"
        self.age_days = None
        self.ssl_ok = None

        self.model_prob = None       # model ka raw score
        self.prob = 0.0              # final score (GUI bar)
        self.risk = "LOW"
        self.reasons = []            # verdict ke karan
        self.basis = ""

    # -----------------------
    # UTILITIES
    # -----------------------
    @staticmethod
    def _extract_domain(url: str) -> str:
        return urlparse(url).hostname or ""

    @staticmethod
    def _defang(url: str) -> str:
        return (url.replace("https://", "hxxps://")
                   .replace("http://", "hxxp://")
                   .replace(".", "[.]"))

    def resolve_ip(self):
        try:
            self.ip_address = socket.gethostbyname(self.domain)
        except (socket.gaierror, UnicodeError):
            self.ip_address = "Unable to resolve"
            self.notes.append("Domain does not resolve (cannot verify the site)")

    # -----------------------
    # URL REDIRECTION
    # -----------------------
    def get_url_redirections(self):
        try:
            r = requests.get(
                self.original_url,
                timeout=10,
                allow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0"},
            )
            self.final_url = r.url
            self.domain = self._extract_domain(r.url)

            if len(r.history) >= 2:
                self.notes.append(f"Multiple redirects detected ({len(r.history)})")

        except requests.RequestException:
            self.notes.append("Redirection check failed (site unreachable)")

    # -----------------------
    # GOOGLE SAFE BROWSING
    # -----------------------
    def check_google_safe_browsing(self, api_key):
        if not api_key:
            return

        endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        payload = {
            "client": {"clientId": "url-phishing-detector", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": self.final_url}],
            },
        }

        try:
            response = requests.post(
                endpoint, params={"key": api_key}, json=payload, timeout=10
            )
            if "matches" in response.json():
                self.google_flagged = True
        except (requests.RequestException, ValueError):
            self.notes.append("Google Safe Browsing check failed")

    # -----------------------
    # WHOIS DOMAIN AGE
    # -----------------------
    def get_whois_info(self):
        try:
            info = whois.whois(self.domain)
            self.registrar = info.registrar or "Unknown"

            created = info.creation_date
            if isinstance(created, list):
                created = created[0]

            if created:
                self.age_days = int((time.time() - created.timestamp()) / 86400)
                if self.age_days < 30:
                    self.notes.append("Very new domain (<30 days)")
                elif self.age_days < 90:
                    self.notes.append("New domain (<90 days)")
            else:
                self.notes.append("Domain age unknown")

        except Exception:
            self.registrar = "WHOIS lookup failed"
            self.notes.append("WHOIS lookup failed")

    # -----------------------
    # SSL CHECK
    # -----------------------
    def check_ssl(self):
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.domain, 443), timeout=3) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.domain):
                    pass
            self.ssl_ok = True
        except (ssl.SSLError, OSError, ValueError):
            self.ssl_ok = False
            self.notes.append("SSL certificate issue")

    # -----------------------
    # FINAL VERDICT (ML + allowlist + Google)
    # -----------------------
    def assess(self):
        hosts = {get_host(self.original_url), get_host(self.final_url)}
        hosts.discard("")

        # ML score: sabse risky host ka
        best = (0.0, [])
        for h in hosts:
            score = _ml_score(h)
            if score[0] >= best[0]:
                best = score
        self.model_prob, ml_reasons = best

        if self.google_flagged:
            self.prob, self.risk = 1.0, "HIGH"
            self.basis = "Google Safe Browsing flagged this URL"
            self.reasons = [("Listed in Google Safe Browsing", 0.0)]
            return

        if hosts and all(is_trusted(h) for h in hosts):
            self.prob = min(self.model_prob, 0.10)
            self.risk = "LOW"
            self.basis = "Known popular domain (Tranco top list)"
            self.reasons = [("Known popular domain", 0.0)]
            return

        self.prob = self.model_prob
        self.reasons = ml_reasons
        self.basis = "ML model (domain pattern analysis)"
        if self.prob >= 0.7:
            self.risk = "HIGH"
        elif self.prob >= 0.4:
            self.risk = "MEDIUM"
        else:
            self.risk = "LOW"


# ==========================================
# MAIN FUNCTION
# ==========================================
def detect_phishing(url):
    try:
        if MODEL is None:
            return {
                "risk": "UNKNOWN",
                "prob": 0.0,
                "reasons": [],
                "details": "model.pkl not found. Run train_model.py first.",
            }

        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        chk_host = get_host(url)
        if not re.fullmatch(r"[^\s./]+(\.[^\s./]+)+", chk_host):
            return {
                "risk": "UNKNOWN",
                "prob": 0.0,
                "reasons": [],
                "details": f"Invalid URL: '{url}'\n"
                           "Please enter a full domain, e.g. example.com "
                           "or https://example.com/login",
            }

        d = PhishDetector(url)

        d.get_url_redirections()
        d.resolve_ip()
        d.get_whois_info()
        d.check_ssl()
        d.check_google_safe_browsing(os.getenv("GOOGLE_SAFE_BROWSING_API_KEY"))
        d.assess()

        if d.age_days is None:
            age_text = "Unknown"
        else:
            age_text = f"{round(d.age_days / 365, 2)} years ({d.age_days} days)"
        ssl_text = "Valid SSL Certificate" if d.ssl_ok else "Invalid or Missing SSL"

        details = (
            f"Original URL : {d.original_url}\n"
            f"Final URL    : {d.final_url}\n"
            f"Domain       : {d.domain}\n"
            f"IP Address   : {d.ip_address}\n"
            f"Registrar    : {d.registrar}\n"
            f"Domain Age   : {age_text}\n"
            f"SSL Status   : {ssl_text}\n\n"
            f"Verdict basis    : {d.basis}\n"
            f"Raw model score  : {d.model_prob * 100:.1f}% phishing\n"
            f"Final risk score : {d.prob * 100:.1f}%\n\n"
        )

        details += "Why:\n"
        for reason, weight in d.reasons:
            tag = f"  (+{weight:.2f})" if weight else ""
            details += f"- {reason}{tag}\n"

        details += "\nExtra observations (not scored):\n"
        if d.notes:
            for n in d.notes:
                details += f"- {n}\n"
        else:
            details += "- None\n"

        details += f"\nFINAL RISK LEVEL : {d.risk}\n"

        return {
            "risk": d.risk,
            "prob": d.prob,
            "reasons": d.reasons,
            "details": details,
        }

    except Exception as e:
        return {"risk": "UNKNOWN", "prob": 0.0, "reasons": [], "details": f"System Error: {e}"}