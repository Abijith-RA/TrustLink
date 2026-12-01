# TrustLink

A machine learning project that checks whether a link is **genuine** or a **phishing link**.

## About

Phishing links trick people into giving away passwords and personal data. TrustLink extracts features directly from a pasted URL string and uses a trained XGBoost pipeline served through a FastAPI backend.

## Dataset

* **PhiUSIIL Phishing URL Dataset** (`235,795` raw rows, `56` columns)
* Kaggle: https://www.kaggle.com/datasets/joebeachcapital/phiusiil-phishing-url
* Cleaned dataset (`Data/clean_data.csv`): `235,370` unique URLs (`URL` and `label`), created in [Eda/dataEngineering.ipynb](Eda/dataEngineering.ipynb)

## Project Progress

* [x] Load and clean the data (`Eda/dataEngineering.ipynb`)
* [x] Extract host, TLD, and URL structure features (`urlSplit/extract.py`)
* [x] Train and save XGBoost + TF-IDF pipeline (`model/modelTraining.ipynb`, `90%` test accuracy)
* [x] Build FastAPI prediction API (`api/main.py` — `/`, `/health`, `/predict`)
* [x] Build dark HTML page (`frontend/index.html`)
* [x] Connect frontend UI to `/predict`

## Project Structure

```text
TrustLink/
├── api/main.py                  # FastAPI app (/, /health, /predict)
├── docs/challenges.md           # Problems faced and how they were solved
├── docs/retrain-http-bias.md    # Retrain report on removing is_https shortcut
├── docs/www-subdomain-bias.md   # Known limitation: non-www apex domain bias
├── Eda/dataEngineering.ipynb    # Data cleaning -> Data/clean_data.csv
├── frontend/index.html          # Dark UI page connected to /predict
├── model/modelTraining.ipynb    # Trains Pipeline and saves model/xgb_phishing.joblib
├── urlSplit/extract.py          # Feature extraction (tld_text + 16 numeric features)
└── pyproject.toml               # uv dependencies
```

## Getting Started

1. Clone and install dependencies:
   ```bash
   git clone https://github.com/Abijith-RA/TrustLink.git
   cd TrustLink
   uv sync
   ```
2. Train the model (if `model/xgb_phishing.joblib` is not present locally) by running [model/modelTraining.ipynb](model/modelTraining.ipynb). `Data/clean_data.csv` is already included in the repository, and training takes about **35–40 seconds** on CPU.
3. Start the API:
   ```bash
   uv run uvicorn api.main:app --reload
   ```
4. Open `http://127.0.0.1:8000/` to use the web UI, or `http://127.0.0.1:8000/docs` to test `POST /predict` directly with:
   ```json
   {
     "url": "https://www.google.com"
   }
   ```

## Demo

Sample API outputs from `POST /predict`:

```json
{
  "url": "https://www.paypa1-support.com/login",
  "status": "phishing link",
  "label": 0,
  "phishing_probability": 0.9902,
  "legitimate_probability": 0.0098
}
```

- `https://www.google.com/search?q=python` → `genuine` (`81.59%`)
- `https://www.news-portal.net/latest` → `suspicious` (`69.78%` — borderline `50%–75%` warning band)
- `https://www.paypa1-support.com/login` → `phishing link` (`99.02%`)

## Limitations

- **Subdomain & apex-domain bias:** In the PhiUSIIL dataset, all `134,850` legitimate URLs start with `www.`. Bare apex URLs (`https://github.com/Abijith-RA/TrustLink` → phishing vs `https://www.github.com/Abijith-RA/TrustLink` → genuine) or non-`www` subdomains (`https://docs.python.org`) can be flagged as phishing. See [docs/www-subdomain-bias.md](docs/www-subdomain-bias.md).
- **Unicode / IDN homographs:** Lookalike non-ASCII domains (for example, Cyrillic characters replacing Latin letters) are not yet normalized to Punycode before feature extraction.
- **Brand list scope:** Typosquatting detection checks against a small starter set of `KNOWN_BRANDS` and hyphenated lure words in [urlSplit/extract.py](urlSplit/extract.py).

## Tech Stack

Python (`>=3.11`), `uv`, `pandas`, `scikit-learn`, `xgboost`, `tldextract`, `joblib`, `fastapi`, `pydantic`, `uvicorn`, HTML/CSS/JS

## Status

End-to-end phishing URL detection is working (`90%` accuracy on the 47,074-row test split after removing the `is_https` dataset shortcut). The dark UI in [frontend/index.html](frontend/index.html) is connected to FastAPI `/predict` and displays `genuine`, `suspicious`, or `phishing link` with confidence scores.

## License

This project is licensed under the [MIT License](LICENSE).
