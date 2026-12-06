"""
Model Training Script — Phishing URL Detection System
======================================================
Trains Random Forest, Decision Tree, and Logistic Regression classifiers
on phishing URL feature data. Evaluates all models and saves the best one.

Usage:
    python train_model.py

Output:
    model.pkl          — best trained model
    model_report.txt   — performance metrics
"""

import os
import pickle
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, confusion_matrix, classification_report
)
from feature_extraction import extract_features, FEATURE_NAMES

# ── Constants ──────────────────────────────────────────────────────────────────
DATASET_PATH = "phishing_dataset.csv"
MODEL_OUTPUT  = "model.pkl"
REPORT_OUTPUT = "model_report.txt"
RANDOM_STATE  = 42


# ── Dataset Generation (fallback if no real dataset) ──────────────────────────
def generate_synthetic_dataset(n_samples: int = 5000) -> pd.DataFrame:
    """
    Generates a balanced synthetic dataset for demonstration.
    In production, replace with real Kaggle dataset (e.g., UCI Phishing Websites).
    """
    np.random.seed(RANDOM_STATE)
    rows = []

    # --- Phishing samples ---
    phishing_urls = [
        f"http://secure-login-{service}-update{i}.verify-account.com/login?user=test@{service}.com"
        for service in ["paypal", "ebay", "amazon", "apple", "netflix", "microsoft"]
        for i in range(n_samples // 12)
    ]
    phishing_urls += [
        f"http://192.168.{np.random.randint(0,255)}.{np.random.randint(0,255)}/login/verify"
        for _ in range(n_samples // 4)
    ]

    # --- Legitimate samples ---
    legitimate_urls = [
        f"https://www.{domain}.com/{path}"
        for domain in ["google", "github", "stackoverflow", "wikipedia", "amazon",
                       "microsoft", "apple", "linkedin", "twitter", "youtube"]
        for path in ["", "about", "products", "contact", "help", "search"]
        for _ in range(n_samples // 60)
    ]

    for url in phishing_urls[:n_samples // 2]:
        features = extract_features(url)
        rows.append(features + [1])  # label 1 = phishing

    for url in legitimate_urls[:n_samples // 2]:
        features = extract_features(url)
        rows.append(features + [0])  # label 0 = legitimate

    cols = FEATURE_NAMES + ["label"]
    df = pd.DataFrame(rows, columns=cols)
    df = df.sample(frac=1, random_state=RANDOM_STATE).reset_index(drop=True)
    return df


def load_or_generate_dataset() -> pd.DataFrame:
    """Load real CSV dataset or generate synthetic data."""
    if os.path.exists(DATASET_PATH):
        print(f"[+] Loading dataset from '{DATASET_PATH}'")
        df = pd.read_csv(DATASET_PATH)
        # Expect columns matching FEATURE_NAMES + 'label'
        required = set(FEATURE_NAMES + ["label"])
        if required.issubset(set(df.columns)):
            return df
        else:
            print("[!] Dataset columns mismatch — generating synthetic data instead.")
    else:
        print("[!] Dataset not found — generating synthetic dataset for demonstration.")

    df = generate_synthetic_dataset()
    df.to_csv(DATASET_PATH, index=False)
    print(f"[+] Synthetic dataset saved to '{DATASET_PATH}' ({len(df)} rows)")
    return df


# ── Model Training & Evaluation ───────────────────────────────────────────────
def evaluate_model(name: str, model, X_test, y_test, report_lines: list):
    """Compute and display metrics for a trained model."""
    y_pred = model.predict(X_test)
    acc  = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec  = recall_score(y_test, y_pred, zero_division=0)
    f1   = f1_score(y_test, y_pred, zero_division=0)
    cm   = confusion_matrix(y_test, y_pred)

    print(f"\n{'='*50}")
    print(f"  Model: {name}")
    print(f"{'='*50}")
    print(f"  Accuracy : {acc:.4f}")
    print(f"  Precision: {prec:.4f}")
    print(f"  Recall   : {rec:.4f}")
    print(f"  F1 Score : {f1:.4f}")
    print(f"  Confusion Matrix:\n{cm}")

    report_lines.append(f"\n{'='*50}")
    report_lines.append(f"Model: {name}")
    report_lines.append(f"Accuracy : {acc:.4f}")
    report_lines.append(f"Precision: {prec:.4f}")
    report_lines.append(f"Recall   : {rec:.4f}")
    report_lines.append(f"F1 Score : {f1:.4f}")
    report_lines.append(f"Confusion Matrix:\n{cm}")

    return {"name": name, "model": model, "accuracy": acc, "f1": f1}


def train():
    print("\n" + "="*60)
    print("  AI Phishing Detection — Model Training Pipeline")
    print("="*60)

    # 1. Load data
    df = load_or_generate_dataset()
    X = df[FEATURE_NAMES].values
    y = df["label"].values
    print(f"\n[+] Dataset shape: {df.shape}")
    print(f"[+] Phishing samples : {(y == 1).sum()}")
    print(f"[+] Legitimate samples: {(y == 0).sum()}")

    # 2. Split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=RANDOM_STATE, stratify=y
    )
    print(f"\n[+] Training set: {X_train.shape[0]} | Test set: {X_test.shape[0]}")

    # 3. Define models
    models = {
        "Random Forest": RandomForestClassifier(
            n_estimators=100, max_depth=15, random_state=RANDOM_STATE, n_jobs=-1
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=12, random_state=RANDOM_STATE
        ),
        "Logistic Regression": LogisticRegression(
            max_iter=1000, random_state=RANDOM_STATE
        ),
    }

    # 4. Train and evaluate
    report_lines = ["Phishing URL Detection — Model Evaluation Report", "="*60]
    results = []

    for name, model in models.items():
        print(f"\n[*] Training {name}...")
        model.fit(X_train, y_train)

        # Cross-validation score
        cv_scores = cross_val_score(model, X_train, y_train, cv=5, scoring="f1")
        print(f"    CV F1 (mean ± std): {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

        result = evaluate_model(name, model, X_test, y_test, report_lines)
        result["cv_f1"] = cv_scores.mean()
        results.append(result)

    # 5. Select best model
    best = max(results, key=lambda r: r["f1"])
    print(f"\n{'='*60}")
    print(f"[+] BEST MODEL: {best['name']}")
    print(f"    Accuracy: {best['accuracy']:.4f} | F1: {best['f1']:.4f}")
    print(f"{'='*60}")

    report_lines.append(f"\nBEST MODEL SELECTED: {best['name']}")
    report_lines.append(f"Accuracy: {best['accuracy']:.4f} | F1: {best['f1']:.4f}")

    # 6. Save model
    with open(MODEL_OUTPUT, "wb") as f:
        pickle.dump(best["model"], f)
    print(f"[+] Model saved to '{MODEL_OUTPUT}'")

    # 7. Save report
    with open(REPORT_OUTPUT, "w") as f:
        f.write("\n".join(report_lines))
    print(f"[+] Report saved to '{REPORT_OUTPUT}'")

    return best["model"]


if __name__ == "__main__":
    train()
