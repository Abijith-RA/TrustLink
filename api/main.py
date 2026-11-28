from pathlib import Path

import joblib
from fastapi import FastAPI, responses
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
import pandas as pd

from urlSplit.extract import extraction_features, NUM_COLS

app = FastAPI(title="Phishing link prediction", description="Phishing link or not prediction model with probabilty")

MODEL_PATH = Path(__file__).resolve().parent.parent / "model" / "xgb_phishing.joblib"
model = joblib.load(MODEL_PATH)

class URLRequest(BaseModel):
    url: str = Field(..., min_length=1, examples=["https://www.google.com"])

@app.get("/")
def index():
    return {"message" : "Welcome home page"}

@app.get("/health")
def health():
    return JSONResponse(status_code=200, content={"status": "ok"})

@app.post("/predict")
def predict(data: URLRequest):
    features = extraction_features(data.url)
    X = pd.DataFrame([features])[NUM_COLS]

    pred = int(model.predict(X)[0])

    if pred == 1:
        return JSONResponse(status_code=200, content={"status": "ok"})
    else:
        return JSONResponse(status_code=200, content={"status": "error"})
