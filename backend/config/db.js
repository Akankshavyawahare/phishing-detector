/**
 * MongoDB Connection Configuration
 * ==================================
 */

const mongoose = require("mongoose");

const connectDB = async () => {
  try {
    const mongoURI =
      process.env.MONGO_URI ||
      process.env.MONGODB_URI ||
      "mongodb://127.0.0.1:27017/phishing-detector";

    const conn = await mongoose.connect(mongoURI);

    console.log(`[DB] MongoDB connected: ${conn.connection.host}`);
    console.log(`[DB] Database: ${conn.connection.name}`);
  } catch (error) {
    console.error(`[DB ERROR] ${error.message}`);
    process.exit(1);
  }
};

mongoose.connection.on("disconnected", () => {
  console.warn("[DB] MongoDB disconnected");
});

mongoose.connection.on("error", (err) => {
  console.error(`[DB] Error: ${err.message}`);
});

module.exports = connectDB;