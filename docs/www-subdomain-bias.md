# Known Limitation: Non-`www.` Apex Domain Bias

**Status:** Known limitation, fix planned for v2

---

## 1. Issue Found

Valid URLs on bare apex domains (without `www.`) are flagged as phishing with high confidence, while adding `www.` flips the exact same URL to genuine:

| URL | `num_subdomains` | Prediction | Confidence |
|---|---:|---|---|
| `https://github.com/Abijith-RA/TrustLink/tree/main?tab=readme-ov-file` | `0` | **Phishing (`0`)** | `99.97%` |
| `https://www.github.com/Abijith-RA/TrustLink/tree/main?tab=readme-ov-file` | `1` | **Genuine (`1`)** | `81.59%` |

---

## 2. Why It Happens

Checking `Data/clean_data.csv` (`235,370` rows) for `://www.` shows why the model treats missing `www.` as phishing:

| Label in `clean_data.csv` | No `www.` (`False`) | Has `www.` (`True`) |
|---|---:|---:|
| **0 (Phishing)** | `58,785` | `41,735` |
| **1 (Genuine)** | **`0`** | `134,850` |

All **`134,850` legitimate URLs** in the PhiUSIIL dataset start with `https://www.`, while **`0`** legitimate rows lack `www.`. Because of that dataset shortcut, `XGBoost` treats `num_subdomains == 0` as a strong phishing signal.

---

## 3. Planned Fix (v2)

1. **Multi-source training data:** Mix PhiUSIIL with legitimate non-`www` URLs and real subpages (from **Tranco Top 1M** + **Common Crawl** / public sitemaps) alongside fresh phishing feeds (**OpenPhish**, **PhishTank**, **URLhaus**).
2. **Strip optional leading `www.`:** Normalize a leading `www.` in `urlSplit/extract.py` once multi-source data is added so `github.com` and `www.github.com` produce identical host features.
