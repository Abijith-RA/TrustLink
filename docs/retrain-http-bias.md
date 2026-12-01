# Retrain Report: Removing the `is_https` Shortcut

**Branch:** `fix/remove-is-https-retrain`  
**Files Changed:** `urlSplit/extract.py`, `model/xgb_phishing.joblib` (local model artifact)

---

## 1. Issue Found

When testing a normal `http://` link such as:
- `http://www.youtube.com/watch?v=j5-MIV___oQ8`

the previous model predicted **`Phishing Link` with `100.0%` confidence**.

---

## 2. Why It Happened

Checking `Data/clean_data.csv` (`235,370` rows) showed an extreme split on `http://` vs `https://`:

| Label | `http://` (`is_https = 0`) | `https://` (`is_https = 1`) |
|---|---:|---:|
| **0 (Phishing)** | `51,635` | `48,885` |
| **1 (Genuine)** | **`0`** | `134,850` |

Because **0 out of 134,850** legitimate URLs in the dataset used `http://`, XGBoost learned a dataset shortcut:
- Whenever `is_https == 0`, immediately predict `100%` phishing without checking the domain, subdomain, or TLD.

In real-world usage, not every `http://` URL is phishing—especially when a user copies an `http://` link for a legitimate site like `youtube.com` or `google.com`.

---

## 3. What Was Changed

1. Removed `"is_https"` from `NUM_COLS` and `extraction_features()` in `urlSplit/extract.py`, and added `is_typosquat_brand` + `has_suspicious_domain_word` (leaving `tld_text` + **16** host/domain/TLD numeric features).
2. Retrained the `ColumnTransformer` + `XGBClassifier` pipeline in `model/modelTraining.ipynb` and saved the updated `model/xgb_phishing.joblib`.

---

## 4. Before vs. After Results

### Test Split (`47,074` rows)
- **Before (with `is_https`):** `99%` accuracy (inflated by the `http://` dataset shortcut).
- **After (without `is_https`):** `90%` accuracy (`phishing` F1: `0.87`, `legitimate` F1: `0.92`).

### Sample URL Checks (After Retrain)

| URL | Prediction | Confidence |
|---|---|---|
| `http://www.youtube.com/watch?v=j5-MIV___oQ8` | **Genuine (`1`)** | `81.76%` |
| `https://www.youtube.com/watch?v=j5-MIV___oQ8` | **Genuine (`1`)** | `81.76%` |
| `http://www.google.com` | **Genuine (`1`)** | `81.59%` |
| `https://www.google.com/search?q=python` | **Genuine (`1`)** | `81.59%` |
| `https://www.paypa1-support.com/login` | **Phishing (`0`)** | `99.02%` |
| `https://www.google.com.ui.xyz` | **Phishing (`0`)** | `98.26%` |
| `https://www.google.com.ui.xyzzz` | **Phishing (`0`)** | `95.91%` |
| `http://paypal.com.account-verify.top/login` | **Phishing (`0`)** | `99.99%` |
| `http://192.168.1.1/login` | **Phishing (`0`)** | `99.99%` |

---

## 5. Takeaway

High accuracy on a single dataset can hide spurious shortcuts. Removing `is_https` lowered the raw test accuracy from `99%` to `90%`, but fixed the false-positive bug so `http://` and `https://` links are both evaluated on their actual domain structure.
