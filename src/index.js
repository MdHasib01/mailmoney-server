import http from "node:http";
import express from "express";
import cors from "cors";
import mongoose from "mongoose";
import { config } from "./config.js";
import { Otp, Submission } from "./models.js";
import { encrypt, decrypt, safeEqual } from "./crypto.js";
import { initWs } from "./ws.js";
import { startWatchers, watcherStatus, toPublicOtp } from "./mailWatcher.js";

const app = express();
app.set("trust proxy", 1);
app.use(cors({ origin: config.clientOrigins }));
app.use(express.json({ limit: "10kb" }));

const recoveryEmails = config.accounts.map((a) => a.email);

// ---------- Public ----------

app.get("/api/health", (_req, res) => res.json({ ok: true }));

app.get("/api/config", (_req, res) => {
  res.json({
    recoveryPhone: config.recoveryPhone,
    otpVisibleMinutes: config.otpVisibleMinutes,
    inboxes: recoveryEmails.map((email) => ({
      email,
      status: watcherStatus.get(email) || { state: "connecting" },
    })),
  });
});

app.get("/api/otps", async (_req, res) => {
  const since = new Date(Date.now() - config.otpVisibleMinutes * 60_000);
  const docs = await Otp.find({ receivedAt: { $gte: since } })
    .sort({ receivedAt: -1 })
    .limit(100)
    .lean();
  res.json(docs.map(toPublicOtp));
});

// Tiny in-memory rate limit for the submission form
const hits = new Map();
function rateLimit(req, res, next) {
  const key = req.ip;
  const now = Date.now();
  const list = (hits.get(key) || []).filter((t) => now - t < 10 * 60_000);
  if (list.length >= 10) return res.status(429).json({ error: "অনেক বেশি চেষ্টা। কিছুক্ষণ পর আবার চেষ্টা করুন।" });
  list.push(now);
  hits.set(key, list);
  next();
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

app.post("/api/submissions", rateLimit, async (req, res) => {
  const { name = "", email = "", password = "", recoveryEmail = "" } = req.body || {};
  if (!EMAIL_RE.test(String(email).trim())) return res.status(400).json({ error: "সঠিক ইমেইল দিন" });
  if (typeof password !== "string" || password.length < 6 || password.length > 200)
    return res.status(400).json({ error: "পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে" });
  if (recoveryEmail && !recoveryEmails.includes(String(recoveryEmail).toLowerCase()))
    return res.status(400).json({ error: "রিকভারি ইমেইল তালিকা থেকে বেছে নিন" });

  await Submission.create({
    name: String(name).slice(0, 100).trim(),
    email: String(email).trim(),
    passwordEnc: encrypt(password),
    recoveryEmail: String(recoveryEmail).toLowerCase(),
    ip: req.ip,
  });
  res.status(201).json({ ok: true });
});

// ---------- Admin (x-admin-token header) ----------

function requireAdmin(req, res, next) {
  const token = req.get("x-admin-token") || "";
  if (!safeEqual(token, config.adminToken)) return res.status(401).json({ error: "Unauthorized" });
  next();
}

app.get("/api/admin/submissions", requireAdmin, async (_req, res) => {
  const docs = await Submission.find().sort({ createdAt: -1 }).limit(500).lean();
  res.json(
    docs.map((d) => {
      let password = "";
      try {
        password = decrypt(d.passwordEnc);
      } catch {
        password = "(cannot decrypt — ENCRYPTION_KEY changed?)";
      }
      return {
        id: String(d._id),
        name: d.name,
        email: d.email,
        password,
        recoveryEmail: d.recoveryEmail,
        createdAt: d.createdAt,
      };
    })
  );
});

app.delete("/api/admin/submissions/:id", requireAdmin, async (req, res) => {
  await Submission.deleteOne({ _id: req.params.id });
  res.json({ ok: true });
});

app.get("/api/admin/otps", requireAdmin, async (_req, res) => {
  const docs = await Otp.find().sort({ receivedAt: -1 }).limit(500).lean();
  res.json(docs.map(toPublicOtp));
});

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "Server error" });
});

// ---------- Boot ----------

await mongoose.connect(config.mongoUri);
console.log("MongoDB connected");

const server = http.createServer(app);
initWs(server);
server.listen(config.port, () => {
  console.log(`API + WebSocket on http://localhost:${config.port}  (ws path: /ws)`);
  startWatchers();
});
