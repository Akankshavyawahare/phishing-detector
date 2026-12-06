/**
 * Phishing Detection System — Node.js Backend
 * ============================================
 * Express server: bridges frontend ↔ Flask ML API ↔ MongoDB
 *
 * Run: node server.js
 */

require("dotenv").config();
const express = require("express");
const cors    = require("cors");
const morgan  = require("morgan");
const path    = require("path");
const connectDB = require("./config/db");
const apiRoutes = require("./routes/api");

const app  = express();
const PORT = process.env.PORT || 3000;

// ── Connect Database ──────────────────────────────────────────────────────────
connectDB();

// ── Middleware ────────────────────────────────────────────────────────────────
app.use(cors({ origin: "*" }));
app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(morgan("dev"));

// ── Serve Static Frontend Files ───────────────────────────────────────────────
app.use(express.static(path.join(__dirname, "../frontend")));

// ── API Routes ────────────────────────────────────────────────────────────────
app.use("/api", apiRoutes);

// ── Frontend Fallback Routes ──────────────────────────────────────────────────
app.get("/", (req, res) =>
  res.sendFile(path.join(__dirname, "../frontend/index.html"))
);
app.get("/scanner", (req, res) =>
  res.sendFile(path.join(__dirname, "../frontend/scanner.html"))
);
app.get("/dashboard", (req, res) =>
  res.sendFile(path.join(__dirname, "../frontend/dashboard.html"))
);

// ── 404 Handler ───────────────────────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).json({ error: "Endpoint not found" });
});

// ── Global Error Handler ──────────────────────────────────────────────────────
app.use((err, req, res, next) => {
  console.error("[ERROR]", err.stack);
  res.status(500).json({ error: "Internal server error", detail: err.message });
});

// ── Start Server ──────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log("\n" + "=".repeat(55));
  console.log("  AI Phishing Detection System — Backend Server");
  console.log("=".repeat(55));
  console.log(`  Frontend : http://localhost:${PORT}`);
  console.log(`  API Base : http://localhost:${PORT}/api`);
  console.log(`  ML API   : ${process.env.ML_API_URL || "http://localhost:5001"}`);
  console.log("=".repeat(55) + "\n");
});

module.exports = app;
