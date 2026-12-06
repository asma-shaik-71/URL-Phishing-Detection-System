# URL Phishing Detection System

A desktop tool that checks a URL and tells you how likely it is to be phishing, **and explains why**.

It combines three signals: a machine-learning model trained on real phishing and legitimate domains, a list of popular trusted domains, and (optionally) Google Safe Browsing. Every verdict comes with a risk score and the top signals behind it, so the result is never a black box.

**Author:** Shaik Asma
**Based on:** [HookPhish](https://github.com/0liverFlow/HookPhish) by Olivier Konaté (see [Acknowledgements](#acknowledgements))

> Educational and defensive use only. This is a learning project, not a replacement for professional security tools.

## Screenshots

| Safe site | Suspicious URL |
|---|---|
| ![Safe site result](screenshots/safe.png) | ![Phishing-like URL result](screenshots/phishing.png) |

## Features

- **ML risk score (0 to 100%)** from a Logistic Regression model trained on domain patterns
- **Explainable results:** a "Why" section lists the top signals that pushed the score up (for example the `.gq` ending, hyphens in the domain, a very long domain name)
- **Hybrid verdict**, applied in this order:
  1. Google Safe Browsing flags the URL (optional API key) -> **HIGH**
  2. Domain is in the Tranco popular-domains list -> **LOW**
  3. Otherwise the ML model decides: 70% or more -> **HIGH**, 40% to 70% -> **MEDIUM**, below 40% -> **LOW**
- **Extra observations** shown but not scored: redirects, domain age (WHOIS), SSL status, whether the domain resolves
- **Redirect-aware:** both the entered host and the final host after redirects are checked
- **GUI** built with CustomTkinter: threaded scanning (the window never freezes), color-coded risk bar, headless-Chrome screenshot preview, and one-click PDF report saved to your Downloads folder

## How the model works

- **Training data:** the PhiUSIIL Phishing URL Dataset (UCI Machine Learning Repository), plus Tranco-ranked popular domains (rank 2,001 to 50,000) as extra legitimate examples. The top 2,000 popular domains are held out of training so they can be used as a fair test.
- **Features:** character n-grams (3 to 5 characters) of the hostname, plus 8 numeric host features (length, dots, hyphens, subdomains, IP-as-host, digit ratio, entropy, TLD length).
- **Model:** Logistic Regression. Its weights are directly readable, which is what powers the "Why" section (feature value times learned weight).
- **Only the hostname is used.** The scheme (`http` or `https`), `www.` and the URL path are removed before training. See the next section for why.

### Results (held-out test set, 52,089 unique hosts)

| Class | Precision | Recall | F1 |
|---|---|---|---|
| Legitimate | 0.89 | 0.94 | 0.91 |
| Phishing | 0.85 | 0.75 | 0.80 |

Overall accuracy: **88%**.

In plain words: when the model says "phishing" it is right about 85% of the time, but it misses roughly 1 in 4 phishing hosts.

## What I learned: the dataset bias story

This project went through three versions, and the first one looked better than it was.

1. **v1 (full URL features):** about 85 to 87% accuracy on the test split. But when I tried real URLs such as a GitHub repository, a Wikipedia article and an Amazon page, **all of them scored 100% phishing**. The model had learned "URL has a path = phishing". I checked the data: in this dataset, 0% of legitimate URLs contain a path, while about 60% of phishing URLs do. The accuracy number was real on the test split, but only because the test split had the same bias.
2. **v2 (hostname only):** removing the path fixed that, but well-known sites like Google still scored about 74% phishing. Most legitimate examples in the dataset are small, unknown sites, so the model had never seen big brands as "legitimate".
3. **v3 (current):** added Tranco popular domains as extra legitimate training data, held out the top 2,000 for testing, and added the allowlist step to the verdict. Even so, about 8% of the held-out top-2,000 sites are still scored as phishing-like by the model alone (mostly infrastructure domains such as update or proxy services). This is exactly why the allowlist is part of the final verdict instead of trusting the model on its own.

The takeaway: a good score on a test split does not mean the model works on real URLs. Testing with hand-picked real examples caught what the metrics hid.

## Limitations

- **Hostname only.** Phishing that hides inside a trusted host or in the URL path (for example a malicious page on a legitimate hosting site) is not detected by the model.
- **The allowlist trusts hostnames, not pages.** A trusted domain is treated as safe even if one page on it is malicious. Shared-hosting domains (such as `github.io` or `firebaseapp.com`) are excluded from subdomain trust.
- **Recall is 75%** on the test set, so some phishing hosts will be missed.
- **Trained mostly on one dataset,** so results on other data may differ.
- **A domain that does not exist can still score high** because it looks random. The "Extra observations" section tells you when a domain does not resolve.
- Domain age, redirects and SSL are shown as information only and do not change the score.
- Tested on **Python 3.14.2** only.

## Setup

1. Clone the repository and open the folder.
2. Install the dependencies:
   ```
   pip install -r requirements.txt
   ```
   `scikit-learn` is pinned to the exact version that produced `model.pkl`. A different version may fail to load it or behave differently.
3. **Download the Tranco list** (used for the popular-domain allowlist) from [tranco-list.eu](https://tranco-list.eu). Save it as `tranco.csv` in the project folder. It is a headerless CSV with two columns: `rank,domain`. Without this file the app still runs, but the allowlist is empty and popular sites rely on the model alone.
4. Run the app:
   ```
   python gui.py
   ```

The screenshot button needs Google Chrome installed and an internet connection (the Chrome driver is downloaded automatically).

### Optional: Google Safe Browsing

Create an API key for the Safe Browsing API and set it as an environment variable before starting the app.

PowerShell:
```
$env:GOOGLE_SAFE_BROWSING_API_KEY="your_key_here"
python gui.py
```
Never commit your key to the repository.

### Retraining the model (optional)

1. Download the PhiUSIIL Phishing URL Dataset from the UCI Machine Learning Repository and save it as `dataset.csv` in the project folder.
2. Make sure `tranco.csv` is present (see step 3 above).
3. Run:
   ```
   python train_model.py
   ```
   This prints the evaluation report and overwrites `model.pkl`.

To sanity-check the model on a few hand-picked URLs: `python test_model.py`

The datasets are not included in this repository. Please check their own terms of use.

## Project structure

```
gui.py              Desktop app (CustomTkinter)
phish_detector.py   Scan logic and final verdict
features.py         Hostname feature extraction
allowlist.py        Tranco popular-domain allowlist
train_model.py      Model training and evaluation
test_model.py       Quick check on sample URLs
model.pkl           Trained model
requirements.txt    Pinned dependencies
screenshots/        Images used in this README
```

## Acknowledgements

This project is based on [HookPhish](https://github.com/0liverFlow/HookPhish) by Olivier Konaté (0liverFlow), released under the MIT License. The original license and copyright notice are kept in the `LICENSE` file.

Data sources: the PhiUSIIL Phishing URL Dataset (UCI Machine Learning Repository) and the [Tranco](https://tranco-list.eu) ranking of popular domains.

## What I added

- ML-based risk scoring (Logistic Regression on hostname character n-grams)
- Hybrid verdict: Tranco allowlist, Google Safe Browsing override and the ML model
- Explainable results (the top signals behind each verdict)
- Redesigned GUI with threaded scanning, a color-coded risk bar and one-click PDF reports
- An honest evaluation write-up, including the dataset bias I found and how I handled it

## License

MIT License. See the [LICENSE](LICENSE) file. The original copyright (c) 2023 Olivier Konaté is retained, with additional copyright (c) 2026 Shaik Asma for the changes in this version.
