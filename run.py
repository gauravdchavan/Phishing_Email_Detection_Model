import os
import sys
import uvicorn

from src.dataset_generator import generate_phishing_dataset
from src.model_trainer import train_and_evaluate_model

def main():
    print("=" * 60)
    print("      PHISHING EMAIL DETECTION MODEL & SECURITY DASHBOARD      ")
    print("=" * 60)

    # 1. Dataset Generation Check
    data_path = os.path.join("data", "phishing_emails.csv")
    if not os.path.exists(data_path):
        print("\n[Step 1/3] Generating synthetic phishing and safe email dataset...")
        generate_phishing_dataset(output_path=data_path, num_samples=1200)
    else:
        print(f"\n[Step 1/3] Found existing dataset at {data_path}")

    # 2. Model Training & Evaluation
    model_path = os.path.join("models", "phishing_detector.joblib")
    if not os.path.exists(model_path):
        print("\n[Step 2/3] Training Scikit-learn Machine Learning Models...")
        pipeline, metrics = train_and_evaluate_model(data_path=data_path)
    else:
        print(f"\n[Step 2/3] Trained Scikit-learn model ready at {model_path}")

    # 3. Launch Web Server
    print("\n[Step 3/3] Launching Web Application Dashboard...")
    print("Web Dashboard URL: http://localhost:8000")
    print("Press Ctrl+C to stop the server.\n")

    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000, reload=False)

if __name__ == "__main__":
    main()
