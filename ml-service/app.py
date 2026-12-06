"""
Flask ML API — Phishing Detection Service
==========================================
Serves the trained ML model as a REST API for the Node.js backend.

Endpoints:
    POST /predict        — Predict URL phishing status
    GET  /health         — Health check
    GET  /model-info     — Model metadata

Run:
    python app.py
"""

import os
import pickle
import numpy as np
from flask import Flask, request, jsonify
from flask_cors import CORS
from feature_extraction import (
    extract_features,
    get_human_readable_indicators,
    get_feature_dict,
    FEATURE_NAMES
)

# ── App Setup ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app)  # Allow Node.js backend to call this API

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")

# ── Load Model ─────────────────────────────────────────────────────────────────
def load_model():
    """Load or train model on startup."""
    if os.path.exists(MODEL_PATH):
        with open(MODEL_PATH, "rb") as f:
            model = pickle.load(f)
        print(f"[+] Model loaded from '{MODEL_PATH}'")
        return model
    else:
        print("[!] No model.pkl found — training model now...")
        from train_model import train
        model = train()
        return model

model = load_model()


# ── Risk Level Helper ──────────────────────────────────────────────────────────
def get_threat_level(risk_score: float) -> str:
    if risk_score >= 0.61:
        return "HIGH RISK"
    elif risk_score >= 0.31:
        return "SUSPICIOUS"
    else:
        return "SAFE"

def get_prediction_label(risk_score: float) -> str:
    if risk_score >= 0.61:
        return "phishing"
    elif risk_score >= 0.31:
        return "suspicious"
    else:
        return "legitimate"


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/health", methods=["GET"])
def health():
    """Health check endpoint."""
    return jsonify({
        "status": "ok",
        "service": "Phishing Detection ML API",
        "model_loaded": model is not None,
        "version": "1.0.0"
    })


@app.route("/model-info", methods=["GET"])
def model_info():
    """Returns metadata about the loaded model."""
    model_type = type(model).__name__
    return jsonify({
        "model_type": model_type,
        "features": FEATURE_NAMES,
        "feature_count": len(FEATURE_NAMES),
        "labels": {
            "0": "legitimate",
            "1": "phishing"
        }
    })


@app.route("/predict", methods=["POST"])
def predict():
    """
    Main prediction endpoint.

    Request body (JSON):
        { "url": "http://example.com" }

    Response (JSON):
        {
            "url": "...",
            "prediction": "phishing" | "suspicious" | "legitimate",
            "risk_score": 0.92,
            "threat_level": "HIGH RISK" | "SUSPICIOUS" | "SAFE",
            "features_detected": ["long_url", ...],
            "feature_values": { ... },
            "confidence": 0.92
        }
    """
    # ── Input validation ──────────────────────────────────────────────────────
    data = request.get_json(silent=True)
    if not data or "url" not in data:
        return jsonify({
            "error": "Missing 'url' field in request body",
            "example": {"url": "http://example.com"}
        }), 400

    url = str(data["url"]).strip()
    if not url:
        return jsonify({"error": "URL cannot be empty"}), 400

    if len(url) > 2048:
        return jsonify({"error": "URL too long (max 2048 characters)"}), 400

    try:
        # ── Feature extraction ────────────────────────────────────────────────
        features = extract_features(url)
        feature_array = np.array(features).reshape(1, -1)

        # ── Prediction ────────────────────────────────────────────────────────
        raw_prediction = model.predict(feature_array)[0]

        # Get probability (phishing = class 1)
        if hasattr(model, "predict_proba"):
            proba = model.predict_proba(feature_array)[0]
            risk_score = float(proba[1])  # probability of class 1 (phishing)
        else:
            # Fallback for models without predict_proba
            risk_score = float(raw_prediction)

        # ── Classification ────────────────────────────────────────────────────
        threat_level  = get_threat_level(risk_score)
        prediction    = get_prediction_label(risk_score)
        indicators    = get_human_readable_indicators(url)
        feature_dict  = get_feature_dict(url)

        response = {
            "url": url,
            "prediction": prediction,
            "risk_score": round(risk_score, 4),
            "risk_percentage": round(risk_score * 100, 1),
            "threat_level": threat_level,
            "features_detected": indicators,
            "feature_values": feature_dict,
            "confidence": round(max(risk_score, 1 - risk_score), 4)
        }

        print(f"[PREDICT] {url[:60]}... → {prediction} ({risk_score:.2%})")
        return jsonify(response)

    except Exception as e:
        print(f"[ERROR] Prediction failed for URL '{url}': {e}")
        return jsonify({
            "error": "Internal prediction error",
            "message": str(e)
        }), 500


# ── Batch Predict (bonus endpoint) ───────────────────────────────────────────
@app.route("/predict-batch", methods=["POST"])
def predict_batch():
    """Predict multiple URLs in one request."""
    data = request.get_json(silent=True)
    if not data or "urls" not in data:
        return jsonify({"error": "Missing 'urls' array in request body"}), 400

    urls = data["urls"]
    if not isinstance(urls, list) or len(urls) == 0:
        return jsonify({"error": "'urls' must be a non-empty array"}), 400

    if len(urls) > 50:
        return jsonify({"error": "Maximum 50 URLs per batch request"}), 400

    results = []
    for url in urls:
        try:
            features = extract_features(str(url).strip())
            feature_array = np.array(features).reshape(1, -1)
            if hasattr(model, "predict_proba"):
                risk_score = float(model.predict_proba(feature_array)[0][1])
            else:
                risk_score = float(model.predict(feature_array)[0])

            results.append({
                "url": url,
                "prediction": get_prediction_label(risk_score),
                "risk_score": round(risk_score, 4),
                "threat_level": get_threat_level(risk_score)
            })
        except Exception as e:
            results.append({"url": url, "error": str(e)})

    return jsonify({"results": results, "count": len(results)})


# ── Entry Point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("\n" + "="*55)
    print("  Phishing Detection ML API starting on port 5001")
    print("="*55 + "\n")
    app.run(host="0.0.0.0", port=5001, debug=True)
