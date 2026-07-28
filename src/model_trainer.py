import os
import json
import joblib
import pandas as pd
import numpy as np

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report
)

from src.dataset_generator import generate_phishing_dataset
from src.feature_extraction import EmailFeatureExtractor

def train_and_evaluate_model(data_path="data/phishing_emails.csv", model_dir="models"):
    """
    Trains Scikit-learn classification models on phishing dataset,
    evaluates metrics, and saves trained model bundle.
    """
    os.makedirs(model_dir, exist_ok=True)
    
    if not os.path.exists(data_path):
        print(f"Dataset missing at {data_path}, generating new dataset...")
        df = generate_phishing_dataset(output_path=data_path)
    else:
        df = pd.read_csv(data_path)

    X = df["full_text"]
    y = df["label"]

    # Stratified Train/Test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    print(f"Data split: {len(X_train)} training samples, {len(X_test)} test samples.")

    # Combined Feature Pipeline (Textual TF-IDF + Custom URL/Urgency Features)
    combined_features = FeatureUnion([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), max_features=2000, lowercase=True)),
        ("custom_features", Pipeline([
            ("extractor", EmailFeatureExtractor()),
            ("scaler", StandardScaler())
        ]))
    ])

    # Candidate Classifiers
    candidate_models = {
        "Random Forest": RandomForestClassifier(n_estimators=100, random_state=42),
        "Logistic Regression": LogisticRegression(max_iter=1000, random_state=42),
        "Gradient Boosting": GradientBoostingClassifier(random_state=42),
        "Multinomial Naive Bayes": MultinomialNB()
    }

    best_model_name = None
    best_score = -1
    best_pipeline = None
    model_comparison_results = {}

    for name, clf in candidate_models.items():
        if name == "Multinomial Naive Bayes":
            # Naive Bayes cannot take negative values from StandardScaler, so use min TF-IDF union
            pipeline = Pipeline([
                ("features", FeatureUnion([
                    ("tfidf", TfidfVectorizer(ngram_range=(1, 2), max_features=2000, lowercase=True)),
                    ("custom_features", EmailFeatureExtractor())
                ])),
                ("classifier", clf)
            ])
        else:
            pipeline = Pipeline([
                ("features", combined_features),
                ("classifier", clf)
            ])

        pipeline.fit(X_train, y_train)
        y_pred = pipeline.predict(X_test)
        f1 = f1_score(y_test, y_pred)
        acc = accuracy_score(y_test, y_pred)

        model_comparison_results[name] = {
            "accuracy": float(acc),
            "f1_score": float(f1)
        }

        print(f"Model [{name}]: Test Accuracy = {acc:.4f}, F1-Score = {f1:.4f}")

        if f1 > best_score:
            best_score = f1
            best_model_name = name
            best_pipeline = pipeline

    print(f"\nWinning Model: {best_model_name} (F1 Score = {best_score:.4f})")

    # Evaluate best model thoroughly on Test Set
    y_pred_best = best_pipeline.predict(X_test)
    y_proba_best = best_pipeline.predict_proba(X_test)[:, 1] if hasattr(best_pipeline, "predict_proba") else None

    acc = accuracy_score(y_test, y_pred_best)
    prec = precision_score(y_test, y_pred_best)
    rec = recall_score(y_test, y_pred_best)
    f1 = f1_score(y_test, y_pred_best)
    cm = confusion_matrix(y_test, y_pred_best) # [[TN, FP], [FN, TP]]

    tn, fp, fn, tp = cm.ravel()

    # Extract Top Features if Random Forest or Logistic Regression
    top_features = []
    try:
        classifier = best_pipeline.named_steps["classifier"]
        feature_union = best_pipeline.named_steps["features"]
        
        tfidf_names = feature_union.transformer_list[0][1].get_feature_names_out().tolist()
        custom_names = EmailFeatureExtractor().feature_names
        all_feature_names = tfidf_names + custom_names

        if hasattr(classifier, "feature_importances_"):
            importances = classifier.feature_importances_
            indices = np.argsort(importances)[::-1][:15]
            for idx in indices:
                top_features.append({
                    "feature": all_feature_names[idx],
                    "importance": round(float(importances[idx]), 4)
                })
        elif hasattr(classifier, "coef_"):
            coefs = classifier.coef_[0]
            indices = np.argsort(np.abs(coefs))[::-1][:15]
            for idx in indices:
                top_features.append({
                    "feature": all_feature_names[idx],
                    "importance": round(float(coefs[idx]), 4)
                })
    except Exception as e:
        print(f"Could not extract feature importances: {e}")

    metrics_payload = {
        "best_model_name": best_model_name,
        "accuracy": round(float(acc), 4),
        "precision": round(float(prec), 4),
        "recall": round(float(rec), 4),
        "f1_score": round(float(f1), 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
            "matrix": cm.tolist()
        },
        "model_comparison": model_comparison_results,
        "top_features": top_features,
        "total_test_samples": len(y_test)
    }

    # Save trained pipeline model
    model_file = os.path.join(model_dir, "phishing_detector.joblib")
    joblib.dump(best_pipeline, model_file)
    print(f"Saved trained model pipeline to {model_file}")

    # Save metrics json
    metrics_file = os.path.join(model_dir, "metrics.json")
    with open(metrics_file, "w") as f:
        json.dump(metrics_payload, f, indent=2)
    print(f"Saved model metrics to {metrics_file}")

    return best_pipeline, metrics_payload

if __name__ == "__main__":
    train_and_evaluate_model()
