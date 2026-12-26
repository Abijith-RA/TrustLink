from pathlib import Path

import joblib
import pandas as pd
from fastapi import FastAPI
from fastapi.responses import JSONResponse, FileResponse
from pydantic import BaseModel, Field, field_validator

from urlSplit.extract import FEATURE_COLS, extraction_features

app = FastAPI(
    title="Phishing link prediction",
    description="Phishing link or not prediction model with probability",
)

MODEL_PATH = Path(__file__).resolve().parent.parent / "model" / "xgb_phishing.joblib"
model = joblib.load(MODEL_PATH)

FRONTEND_PATH = Path(__file__).resolve().parent.parent / "frontend" / "index.html"


class URLRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, examples=["https://www.google.com"])

    @field_validator("url")
    @classmethod
    def must_be_full_url(cls, value: str) -> str:
        value = value.strip()
        if not value.lower().startswith(("http://", "https://")):
            raise ValueError("Please paste a full link starting with http:// or https://")
        if any(ch.isspace() for ch in value):
            raise ValueError("URL cannot contain spaces")
        return value

@app.get("/")
def index():
    return FileResponse(FRONTEND_PATH)


@app.get("/health")
def health():
    return JSONResponse(status_code=200, content={"status": "ok"})


@app.post("/predict")
def predict(data: URLRequest):
    features = extraction_features(data.url)
    X = pd.DataFrame([features])[FEATURE_COLS]

    pred = int(model.predict(X)[0])
    proba = model.predict_proba(X)[0]  # [prob_phishing (0), prob_legitimate (1)]
    phish_prob = float(proba[0])
    legit_prob = float(proba[1])

    is_homograph = bool(
        features["has_mixed_script"] == 1 or features["is_homograph"] == 1
    )
    reason = None
    if is_homograph:
        pred = 0
        phish_prob = max(phish_prob, 0.99)
        legit_prob = round(1.0 - phish_prob, 4)
        reason = "Homograph attack detected"

    if pred == 0:
        status = "phishing link"
    elif legit_prob < 0.75:
        status = "suspicious"
    else:
        status = "genuine"

    return JSONResponse(
        status_code=200,
        content={
            "url": data.url,
            "status": status,
            "label": pred,
            "is_homograph": is_homograph,
            "reason": reason,
            "phishing_probability": round(phish_prob, 4),
            "legitimate_probability": round(legit_prob, 4),
        },
    )
