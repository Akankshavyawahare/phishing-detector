/**
 * API Routes
 * ==========
 */

const express = require("express");
const router = express.Router();
const axios = require("axios");
const ScanHistory = require("../models/ScanHistory");

const ML_API_URL = process.env.ML_API_URL || "http://127.0.0.1:5001";

// ── URL Scanning ──────────────────────────────────────────────────────────────
router.post("/scan", async (req, res) => {
  const startTime = Date.now();
  try {
    const { url } = req.body;

    if (!url || typeof url !== "string" || !url.trim()) {
      return res.status(400).json({ success: false, error: "URL is required" });
    }

    const cleanURL = url.trim();

    // Call Flask ML API
    let mlResult;
    try {
      const response = await axios.post(`${ML_API_URL}/predict`, { url: cleanURL }, { timeout: 15000 });
      mlResult = response.data;
    } catch (mlError) {
      const detail = mlError.code === "ECONNREFUSED"
        ? "ML service is not running. Run: cd ml-service && python app.py"
        : mlError.response?.data?.error || mlError.message;
      return res.status(503).json({ success: false, error: "ML service unavailable", detail });
    }

    const scanDurationMs = Date.now() - startTime;

    // Save to MongoDB (non-blocking — don't fail if DB is down)
    let savedRecord = null;
    try {
      savedRecord = await ScanHistory.create({
        url: cleanURL,
        prediction: mlResult.prediction,
        riskScore: mlResult.risk_score,
        riskPercentage: mlResult.risk_percentage,
        threatLevel: mlResult.threat_level,
        featuresDetected: mlResult.features_detected || [],
        featureValues: mlResult.feature_values || {},
        confidence: mlResult.confidence,
        scanDurationMs,
      });
    } catch (dbErr) {
      console.warn("[DB] Save skipped:", dbErr.message);
    }

    // Return wrapped result that frontend expects
    return res.json({
      success: true,
      data: {
        id: savedRecord?._id || null,
        url: cleanURL,
        prediction: mlResult.prediction,
        riskScore: mlResult.risk_score,
        riskPercentage: mlResult.risk_percentage,
        threatLevel: mlResult.threat_level,
        featuresDetected: mlResult.features_detected || [],
        featureValues: mlResult.feature_values || {},
        confidence: mlResult.confidence,
        scanDurationMs,
        scannedAt: new Date().toISOString(),
      },
    });
  } catch (err) {
    console.error("[SCAN ERROR]", err.message);
    return res.status(500).json({ success: false, error: "Internal server error", detail: err.message });
  }
});

// ── Scan History ──────────────────────────────────────────────────────────────
router.get("/history", async (req, res) => {
  try {
    const page  = Math.max(1, parseInt(req.query.page)  || 1);
    const limit = Math.min(100, parseInt(req.query.limit) || 20);
    const skip  = (page - 1) * limit;
    const filter = {};
    if (req.query.prediction) filter.prediction = req.query.prediction;

    const [records, total] = await Promise.all([
      ScanHistory.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).lean(),
      ScanHistory.countDocuments(filter),
    ]);

    return res.json({
      success: true,
      data: records,
      pagination: { page, limit, total, pages: Math.ceil(total / limit) },
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

// ── Dashboard Stats ───────────────────────────────────────────────────────────
router.get("/dashboard", async (req, res) => {
  try {
    const stats = await ScanHistory.getDashboardStats();
    return res.json({ success: true, data: stats });
  } catch (err) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

// ── Delete Record ─────────────────────────────────────────────────────────────
router.delete("/history/:id", async (req, res) => {
  try {
    const record = await ScanHistory.findByIdAndDelete(req.params.id);
    if (!record) return res.status(404).json({ success: false, error: "Record not found" });
    return res.json({ success: true, message: "Record deleted" });
  } catch (err) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

// ── Health Check ──────────────────────────────────────────────────────────────
router.get("/health", (req, res) => {
  res.json({ status: "ok", service: "Phishing Detector API", version: "1.0.0" });
});

module.exports = router;