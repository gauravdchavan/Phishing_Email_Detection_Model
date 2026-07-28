import os
import json
import joblib
import pandas as pd
from typing import Optional
from fastapi import FastAPI, HTTPException, Query
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from src.feature_extraction import extract_threat_indicators
from src.model_trainer import train_and_evaluate_model

app = FastAPI(
    title="Phishing Email Detection API",
    description="Machine Learning API for detecting phishing emails based on textual content and URL features using Scikit-Learn",
    version="1.0.0"
)

# Enable CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "models", "phishing_detector.joblib")
METRICS_PATH = os.path.join(BASE_DIR, "models", "metrics.json")
DATA_PATH = os.path.join(BASE_DIR, "data", "phishing_emails.csv")
STATIC_DIR = os.path.join(BASE_DIR, "static")

# Global loaded model reference
model_pipeline = None

def get_loaded_model():
    global model_pipeline
    if model_pipeline is None:
        if os.path.exists(MODEL_PATH):
            model_pipeline = joblib.load(MODEL_PATH)
        else:
            print("Model missing, running initial training...")
            model_pipeline, _ = train_and_evaluate_model(data_path=DATA_PATH)
    return model_pipeline

class EmailInput(BaseModel):
    subject: Optional[str] = ""
    sender: Optional[str] = ""
    body: str

@app.get("/api/status")
def get_status():
    model_exists = os.path.exists(MODEL_PATH)
    data_count = 0
    if os.path.exists(DATA_PATH):
        df = pd.read_csv(DATA_PATH)
        data_count = len(df)

    return {
        "status": "online",
        "model_loaded": model_exists,
        "total_dataset_samples": data_count,
        "framework": "Scikit-Learn (Random Forest Classifier)"
    }

@app.get("/api/metrics")
def get_metrics():
    if not os.path.exists(METRICS_PATH):
        train_and_evaluate_model(data_path=DATA_PATH)
    
    with open(METRICS_PATH, "r") as f:
        metrics = json.load(f)
    return metrics

@app.post("/api/predict")
def predict_email(input_data: EmailInput):
    model = get_loaded_model()
    if not input_data.body.strip():
        raise HTTPException(status_code=400, detail="Email body content cannot be empty.")

    full_text = f"Subject: {input_data.subject}\nSender: {input_data.sender}\n\n{input_data.body}"

    # Prediction & probability
    prediction = model.predict([full_text])[0]
    probabilities = model.predict_proba([full_text])[0] if hasattr(model, "predict_proba") else [0.5, 0.5]
    
    phishing_prob = float(probabilities[1])
    safe_prob = float(probabilities[0])
    is_phishing = bool(prediction == 1)

    # Detailed URL and threat extraction
    threat_info = extract_threat_indicators(full_text)

    # Score calculation
    confidence_pct = round(phishing_prob * 100 if is_phishing else safe_prob * 100, 2)
    risk_score = round(phishing_prob * 100, 1)

    label_str = "Phishing" if is_phishing else "Safe"
    risk_level = "CRITICAL" if risk_score > 75 else ("HIGH" if risk_score > 50 else ("MEDIUM" if risk_score > 25 else "LOW"))

    return {
        "label": label_str,
        "is_phishing": is_phishing,
        "confidence_score": confidence_pct,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "phishing_probability": round(phishing_prob, 4),
        "safe_probability": round(safe_prob, 4),
        "detected_urls": threat_info["urls"],
        "threat_indicators": threat_info["threat_indicators"],
        "analyzed_length": len(full_text)
    }

@app.get("/api/dataset")
def get_dataset(
    page: int = Query(1, ge=1),
    limit: int = Query(10, ge=1, le=100),
    search: Optional[str] = None,
    label: Optional[str] = None
):
    if not os.path.exists(DATA_PATH):
        generate_phishing_dataset(output_path=DATA_PATH)
        
    df = pd.read_csv(DATA_PATH)

    if label is not None and label in ["0", "1", "Phishing", "Safe"]:
        if label == "Phishing" or label == "1":
            df = df[df["label"] == 1]
        elif label == "Safe" or label == "0":
            df = df[df["label"] == 0]

    if search:
        search_lower = search.lower()
        df = df[
            df["subject"].str.lower().str.contains(search_lower, na=False) |
            df["body"].str.lower().str.contains(search_lower, na=False) |
            df["sender"].str.lower().str.contains(search_lower, na=False)
        ]

    total_records = len(df)
    start_idx = (page - 1) * limit
    end_idx = start_idx + limit

    records = df.iloc[start_idx:end_idx].to_dict(orient="records")

    return {
        "page": page,
        "limit": limit,
        "total_records": total_records,
        "total_pages": (total_records + limit - 1) // limit,
        "records": records
    }

@app.post("/api/train")
def retrain_model():
    global model_pipeline
    model_pipeline, metrics = train_and_evaluate_model(data_path=DATA_PATH)
    return {
        "message": "Model retrained successfully!",
        "metrics": metrics
    }

# Mount static web app UI
if os.path.exists(STATIC_DIR):
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")
