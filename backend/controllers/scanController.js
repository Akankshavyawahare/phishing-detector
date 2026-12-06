/**
 * Scan Controller
 * ===============
 * Handles URL scanning: calls Flask ML API, saves to MongoDB, returns result.
 */

const axios = require("axios");
const ScanHistory = require("../models/ScanHistory");

const ML_API_URL = process.env.ML_API_URL || "http://localhost:5001";

/**
 * POST /api/scan
 * Main URL scanning endpoint.
 */
const scanURL = async (req, res) => {
  const startTime = Date.now();

  try {
    const { url } = req.body;

    // ── Input Validation ────────────────────────────────────────────────────
    if (!url || typeof url !== "string" || url.trim() === "") {
      return res.status(400).json({
        success: false,
        error: "URL is required",
      });
    }

    const cleanURL = url.trim();

    if (cleanURL.length > 2048) {
      return res.status(400).json({
        success: false,
        error: "URL too long (max 2048 characters)",
      });
    }

    // Basic URL pattern check
    const urlPattern = /^(https?:\/\/)?[\w\-]+(\.[\w\-]+)+([\w\-.,@?^=%&:/~+#]*)?$/i;
    if (!urlPattern.test(cleanURL)) {
      return res.status(400).json({
        success: false,
        error: "Invalid URL format",
      });
    }

    // ── Call Flask ML API ───────────────────────────────────────────────────
    let mlResult;
    try {
      const mlResponse = await axios.post(
        `${ML_API_URL}/predict`,
        { url: cleanURL },
        { timeout: 15000 } // 15 second timeout
      );
      mlResult = mlResponse.data;
    } catch (mlError) {
      const errMsg =
        mlError.code === "ECONNREFUSED"
          ? "ML service is not running. Start with: cd ml-service && python app.py"
          : mlError.response?.data?.error || mlError.message;

      return res.status(503).json({
        success: false,
        error: "ML prediction service unavailable",
        detail: errMsg,
      });
    }

    const scanDurationMs = Date.now() - startTime;

    // ── Save to MongoDB ─────────────────────────────────────────────────────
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
        ipAddress: req.ip || null,
        userAgent: req.headers["user-agent"] || null,
        scanDurationMs,
      });
    } catch (dbError) {
      // Log but don't fail — return result even if DB save fails
      console.error("[DB] Save failed:", dbError.message);
    }

    // ── Response ────────────────────────────────────────────────────────────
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
  } catch (error) {
    console.error("[SCAN ERROR]", error.message);
    return res.status(500).json({
      success: false,
      error: "Internal server error",
      detail: error.message,
    });
  }
};

/**
 * GET /api/history
 * Returns recent scan history.
 */
const getHistory = async (req, res) => {
  try {
    const page  = Math.max(1, parseInt(req.query.page) || 1);
    const limit = Math.min(100, parseInt(req.query.limit) || 20);
    const skip  = (page - 1) * limit;

    const filter = {};
    if (req.query.prediction) filter.prediction = req.query.prediction;
    if (req.query.threatLevel) filter.threatLevel = req.query.threatLevel;

    const [records, total] = await Promise.all([
      ScanHistory.find(filter)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limit)
        .lean(),
      ScanHistory.countDocuments(filter),
    ]);

    return res.json({
      success: true,
      data: records,
      pagination: {
        page,
        limit,
        total,
        pages: Math.ceil(total / limit),
      },
    });
  } catch (error) {
    return res.status(500).json({ success: false, error: error.message });
  }
};

/**
 * GET /api/dashboard
 * Returns analytics summary for dashboard.
 */
const getDashboardStats = async (req, res) => {
  try {
    const stats = await ScanHistory.getDashboardStats();
    return res.json({ success: true, data: stats });
  } catch (error) {
    return res.status(500).json({ success: false, error: error.message });
  }
};

/**
 * DELETE /api/history/:id
 * Delete a single scan record.
 */
const deleteRecord = async (req, res) => {
  try {
    const record = await ScanHistory.findByIdAndDelete(req.params.id);
    if (!record) {
      return res.status(404).json({ success: false, error: "Record not found" });
    }
    return res.json({ success: true, message: "Record deleted" });
  } catch (error) {
    return res.status(500).json({ success: false, error: error.message });
  }
};

module.exports = { scanURL, getHistory, getDashboardStats, deleteRecord };
