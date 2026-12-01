# Project Challenges & Solutions

A simple log of the real issues hit while building **TrustLink** and how each one was fixed.

| # | Challenge | Status |
|---|---|---|
| 1 | Dataset has 56 columns, user only gives 1 URL | Solved |
| 2 | Model flagged valid URLs with paths & missed decoy subdomains | Solved (see #3 for `www.` bias) |
| 3 | Legitimate links without `www.` (e.g. `github.com`) flagged as phishing | Known limitation, fix planned |

---

## 1. Predicting from a Single URL

**Stage:** Feature Extraction / Prediction

### What went wrong
- The raw dataset (`PhiUSIIL`) has **56 columns** (including HTML tags, CSS/JS counts, and external links).
- A user checking a link in the API only pastes **one URL string** (for example, `https://www.google.com`).

### Why it happened
A machine learning model cannot read a raw URL string directly—it expects the same numeric columns it was trained on, and webpage HTML columns do not exist from a URL string alone.

### How we fixed it
1. **Cleaned the dataset** in `Eda/dataEngineering.ipynb` by dropping the 53 webpage/HTML columns and keeping unique URLs + labels in `Data/clean_data.csv` (`235,370` rows).
2. **Built a URL feature extractor** (`urlSplit/extract.py`) using `urlparse` and `tldextract` so any single URL is turned into features on the fly.
3. **Trained and served one pipeline** (`model/modelTraining.ipynb` + `api/main.py`) where `POST /predict` accepts `{"url": "..."}`, runs `extraction_features()`, and returns the prediction with probabilities.

### Result
**Solved.** The API predicts directly from a single URL string (`90%` accuracy on the 47,074-row test split after removing the `is_https` dataset shortcut; see `docs/retrain-http-bias.md`).

---

## 2. Dataset Path Bias & Brand-Decoy Subdomains

**Stage:** Model Evaluation / Feature Engineering

### What went wrong
1. **Valid URLs with paths failed:** Links like `https://www.google.com/search?q=python` looked suspicious when `path_length` was included.
2. **Decoy subdomains fooled the model:** Fake links like `https://www.google.com.ui.xyz` predicted **genuine** because `www.google.com` was hidden inside the subdomain of `ui.xyz`.
3. **TF-IDF on the full domain hurt real brands:** Feeding the whole domain name into TF-IDF caused `https://www.google.com` to look like phishing, because phishing links in the dataset often contain words like `google` or `github`.

### Why it happened
- **Dataset bias:** In `Data/clean_data.csv`, **100% of legitimate URLs** are bare root domains with **no path** (`/`), so any path looked like phishing.
- **Missing signals:** The first 12 features had no check for TLD endings (`.xyz`, `.top`, invalid TLDs) or decoy brands/TLDs inside subdomains.

### How we fixed it
Updated `urlSplit/extract.py` and retrained the pipeline in `model/modelTraining.ipynb`:
- **Removed `path_length`** so legitimate URLs with paths/queries are not penalized.
- **Scoped TF-IDF to `tld_text` only** (`char_wb`, n-grams `2–4`) so the model learns risky vs common TLDs without penalizing real brand domains.
- **Added 15 host & scheme features**, including:
  - `has_valid_tld` (catches fake TLDs like `.xyzzz`)
  - `has_tld_in_subdomain` (catches `.com` hidden in `www.google.com.ui.xyz`)
  - `has_suspicious_subdomain` (flags brand/auth words inside subdomains)
  - `is_https`, `has_at`, `has_ip`, and host length/dot/hyphen/digit counts

### Result
**Solved on tested cases:**
- `https://www.google.com` → **genuine**
- `https://www.google.com/search?q=python` → **genuine**
- `https://www.google.com.ui.xyz` → **phishing link**
- `https://www.google.com.ui.xyzzz` → **phishing link**

**Known limitation:** Bare apex URLs without a subdomain (such as `https://github.com/login`) are still flagged as phishing (see Challenge #3).

---

## 3. Non-`www.` Apex Domain Bias

**Stage:** Dataset Coverage / Generalization

### What went wrong
- Valid URLs without `www.` (for example, `https://github.com/Abijith-RA/TrustLink/tree/main?tab=readme-ov-file`) predict **Phishing (`99.97%`)**, while adding `www.` (`https://www.github.com/...`) predicts **Genuine (`81.59%`)**.

### Why it happened
- In `Data/clean_data.csv`, **0 out of 134,850** legitimate URLs omit `://www.`, compared to `58,785` non-`www.` phishing URLs.

### Planned fix
- Expand the v2 training dataset with real non-`www.` legitimate URLs and paths (Tranco + Common Crawl) alongside fresh phishing feeds (OpenPhish / PhishTank), and normalize optional leading `www.` in `urlSplit/extract.py`. See [docs/www-subdomain-bias.md](www-subdomain-bias.md).

### Result
**Known limitation, fix planned.**
