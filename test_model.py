import joblib
import pandas as pd
from allowlist import is_trusted
from features import NUM_COLS, get_host, make_row

model = joblib.load("model.pkl")

tests = [
    "https://www.google.com",
    "https://github.com/torvalds/linux",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.amazon.in/gp/cart/view.html",
    "https://mail.google.com/mail/u/0/",
    "https://login.microsoftonline.com",
    "https://www.flipkart.com/mobiles",
    "http://secure-paypal-login.verify-account.xyz",
    "http://192.168.1.5/login/update.php",
    "http://sbi-netbanking-update.gq/login",
    "http://amazon-prize-winner.firebaseapp.com",
    "http://google.com.evil-login.xyz",
    "http://paypal.com-secure.xyz",
    "http://evil.github.io/login",
]

print(f"{'model%':>7} | allowlist | url")
for url in tests:
    row = pd.DataFrame([make_row(url)])[["host"] + NUM_COLS]
    prob = model.predict_proba(row)[0][1]
    trusted = "TRUSTED" if is_trusted(get_host(url)) else "no"
    print(f"{prob*100:6.1f}% | {trusted:9s} | {url}")