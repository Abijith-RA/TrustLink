from pathlib import Path

import joblib
import pandas as pd
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from urlSplit.extract import FEATURE_COLS, extraction_features

app = FastAPI(
    title="Phishing link prediction",
    description="Phishing link or not prediction model with probability",
)

MODEL_PATH = Path(__file__).resolve().parent.parent / "model" / "xgb_phishing.joblib"
model = joblib.load(MODEL_PATH)


class URLRequest(BaseModel):
    url: str = Field(..., min_length=1, examples=["https://www.google.com"])


@app.get("/")
def index():
    return {"message": "Welcome home page"}


@app.get("/health")
def health():
    return JSONResponse(status_code=200, content={"status": "ok"})


@app.post("/predict")
def predict(data: URLRequest):
    features = extraction_features(data.url)
    X = pd.DataFrame([features])[FEATURE_COLS]

    pred = int(model.predict(X)[0])
    proba = model.predict_proba(X)[0]  # [prob_phishing (0), prob_legitimate (1)]

    return JSONResponse(
        status_code=200,
        content={
            "url": data.url,
            "status": "genuine" if pred == 1 else "phishing link",
            "label": pred,
            "phishing_probability": round(float(proba[0]), 4),
            "legitimate_probability": round(float(proba[1]), 4),
        },
    )
