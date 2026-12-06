/**
 * ScanHistory Model
 * =================
 * Mongoose schema for storing URL scan results in MongoDB.
 */

const mongoose = require("mongoose");

const scanHistorySchema = new mongoose.Schema(
  {
    url: {
      type: String,
      required: true,
      trim: true,
      maxlength: 2048,
    },
    prediction: {
      type: String,
      required: true,
      enum: ["phishing", "suspicious", "legitimate"],
    },
    riskScore: {
      type: Number,
      required: true,
      min: 0,
      max: 1,
    },
    riskPercentage: {
      type: Number,
      required: true,
      min: 0,
      max: 100,
    },
    threatLevel: {
      type: String,
      required: true,
      enum: ["HIGH RISK", "SUSPICIOUS", "SAFE"],
    },
    featuresDetected: {
      type: [String],
      default: [],
    },
    featureValues: {
      type: mongoose.Schema.Types.Mixed,
      default: {},
    },
    confidence: {
      type: Number,
      min: 0,
      max: 1,
    },
    ipAddress: {
      type: String,
      default: null,
    },
    userAgent: {
      type: String,
      default: null,
    },
    scanDurationMs: {
      type: Number,
      default: null,
    },
  },
  {
    timestamps: true, // Adds createdAt and updatedAt automatically
    collection: "scan_history",
  }
);

// Index for faster queries on common fields
scanHistorySchema.index({ prediction: 1 });
scanHistorySchema.index({ threatLevel: 1 });
scanHistorySchema.index({ createdAt: -1 });
scanHistorySchema.index({ url: "text" });

// Virtual: formatted date
scanHistorySchema.virtual("formattedDate").get(function () {
  return this.createdAt
    ? this.createdAt.toLocaleString("en-IN", { timeZone: "Asia/Kolkata" })
    : null;
});

// Static: get dashboard stats
scanHistorySchema.statics.getDashboardStats = async function () {
  const [totals, daily, riskTrend] = await Promise.all([
    // Total counts by prediction type
    this.aggregate([
      { $group: { _id: "$prediction", count: { $sum: 1 } } },
    ]),

    // Daily scans for last 7 days
    this.aggregate([
      {
        $match: {
          createdAt: { $gte: new Date(Date.now() - 7 * 24 * 60 * 60 * 1000) },
        },
      },
      {
        $group: {
          _id: {
            $dateToString: { format: "%Y-%m-%d", date: "$createdAt" },
          },
          count: { $sum: 1 },
          avgRisk: { $avg: "$riskScore" },
        },
      },
      { $sort: { _id: 1 } },
    ]),

    // Risk score trend (last 20 scans)
    this.find({}, { riskScore: 1, url: 1, prediction: 1, createdAt: 1 })
      .sort({ createdAt: -1 })
      .limit(20)
      .lean(),
  ]);

  // Build summary counts
  const counts = { phishing: 0, suspicious: 0, legitimate: 0 };
  totals.forEach((t) => (counts[t._id] = t.count));
  const total = Object.values(counts).reduce((a, b) => a + b, 0);

  return { total, counts, daily, riskTrend };
};

module.exports = mongoose.model("ScanHistory", scanHistorySchema);
