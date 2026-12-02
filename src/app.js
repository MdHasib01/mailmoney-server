import express from "express";
import cors from "cors";
import mongoose from "mongoose";
import { config } from "./config.js";
import { Otp, Submission, User } from "./models.js";
import { encrypt, decrypt, safeEqual } from "./crypto.js";
import { watcherStatus, toPublicOtp } from "./mailWatcher.js";
import { EMAIL_RE, normalizeEmail, hashPassword, verifyPassword, createSession, logout, requireUser, publicUser, rateLimiter } from "./auth.js";
import { POINTS_PER_SUBMISSION, publicSubmission, submissionTotals } from "./submissions.js";

export const app = express();
app.set("trust proxy", 1);
app.use(cors({ origin: config.clientOrigins, credentials: true }));
app.use(express.json({ limit: "10kb" }));
app.use((req, res, next) => {
  res.setHeader("Cache-Control", "no-store");
  if (!["GET", "HEAD", "OPTIONS"].includes(req.method) && req.get("origin") && !config.clientOrigins.includes(req.get("origin"))) {
    return res.status(403).json({ error: "Origin not allowed" });
  }
  next();
});

const authLimit = rateLimiter(30, 15 * 60_000);
app.post("/api/auth/signup", authLimit, async (req, res) => {
  const { name, password } = req.body || {};
  const email = normalizeEmail(req.body?.email);
  if (typeof name !== "string" || !name.trim() || name.trim().length > 100 || !EMAIL_RE.test(email) || email.length > 254)
    return res.status(400).json({ error: "সঠিক নাম ও ইমেইল দিন" });
  if (typeof password !== "string" || password.length < 8 || password.length > 200)
    return res.status(400).json({ error: "পাসওয়ার্ড ৮ থেকে ২০০ অক্ষরের হতে হবে" });
  const user = await User.create({ name: name.trim(), email, passwordHash: await hashPassword(password), role: "user" });
  await createSession(req, res, user._id);
  res.status(201).json({ user: await publicUser(user) });
});

const dummyHash = await hashPassword("unused-login-placeholder");
app.post("/api/auth/login", authLimit, async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const password = req.body?.password;
  if (!EMAIL_RE.test(email) || email.length > 254 || typeof password !== "string" || password.length > 200)
    return res.status(400).json({ error: "সঠিক ইমেইল ও পাসওয়ার্ড দিন" });
  const user = await User.findOne({ email }).select("+passwordHash");
  const valid = await verifyPassword(password, user?.passwordHash || dummyHash);
  if (!user || !valid) return res.status(401).json({ error: "ইমেইল বা পাসওয়ার্ড সঠিক নয়" });
  await createSession(req, res, user._id);
  res.json({ user: await publicUser(user) });
});
app.post("/api/auth/logout", logout);
app.get("/api/auth/me", requireUser, async (req, res) => res.json({ user: await publicUser(req.user) }));
app.get("/api/me/submissions", requireUser, async (req, res) => {
  const docs = await Submission.find({ userId: req.user._id }).sort({ createdAt: -1 }).select("userId email recoveryEmail pointsAwarded status approvedAt createdAt").lean();
  res.json(docs.map(publicSubmission));
});

const recoveryEmails = config.accounts.map((a) => a.email);

// ---------- Public ----------

app.get("/api/health", (_req, res) => res.json({ ok: true }));

// ---------- Signed-in recovery workspace ----------

app.get("/api/config", requireUser, (_req, res) => {
  res.json({
    recoveryPhone: config.recoveryPhone,
    otpVisibleMinutes: config.otpVisibleMinutes,
    inboxes: recoveryEmails.map((email) => ({
      email,
      status: watcherStatus.get(email) || { state: "connecting" },
    })),
  });
});

app.get("/api/otps", requireUser, async (_req, res) => {
  const since = new Date(Date.now() - config.otpVisibleMinutes * 60_000);
  const docs = await Otp.find({ receivedAt: { $gte: since } })
    .sort({ receivedAt: -1 })
    .limit(100)
    .lean();
  res.json(docs.map(toPublicOtp));
});

app.post("/api/submissions", requireUser, rateLimiter(10, 10 * 60_000), async (req, res) => {
  const { password = "" } = req.body || {};
  const email = normalizeEmail(req.body?.email);
  const recoveryEmail = normalizeEmail(req.body?.recoveryEmail);
  if (!EMAIL_RE.test(email) || email.length > 254) return res.status(400).json({ error: "সঠিক ইমেইল দিন" });
  if (typeof password !== "string" || password.length < 6 || password.length > 200)
    return res.status(400).json({ error: "পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে" });
  if ((req.body?.recoveryEmail != null && typeof req.body.recoveryEmail !== "string") || (recoveryEmail && !recoveryEmails.includes(recoveryEmail)))
    return res.status(400).json({ error: "রিকভারি ইমেইল তালিকা থেকে বেছে নিন" });

  const submission = await Submission.create({
    userId: req.user._id,
    pointsAwarded: 0,
    status: "pending",
    name: req.user.name,
    email,
    passwordEnc: encrypt(password),
    recoveryEmail,
    ip: req.ip,
  });
  res.status(201).json({ ok: true, pointsAwarded: 0, pendingPoints: POINTS_PER_SUBMISSION, submission: publicSubmission(submission), user: await publicUser(req.user) });
});

// ---------- Admin (admin session, or legacy x-admin-token for API compatibility) ----------

async function requireAdmin(req, res, next) {
  const token = req.get("x-admin-token") || "";
  if (token && safeEqual(token, config.adminToken)) return next();
  return requireUser(req, res, () => {
    if (req.user.role !== "admin") return res.status(403).json({ error: "শুধুমাত্র অ্যাডমিনের অনুমতি আছে" });
    next();
  });
}

app.get("/api/admin/users", requireAdmin, async (_req, res) => {
  const users = await User.aggregate([
    { $sort: { createdAt: -1 } },
    { $lookup: { from: Submission.collection.name, let: { userId: "$_id" }, pipeline: [
      { $match: { $expr: { $eq: ["$userId", "$$userId"] } } },
      submissionTotals,
    ], as: "stats" } },
    { $project: { name: 1, email: 1, role: 1, createdAt: 1, points: { $ifNull: [{ $arrayElemAt: ["$stats.points", 0] }, 0] }, pendingPoints: { $ifNull: [{ $arrayElemAt: ["$stats.pendingPoints", 0] }, 0] }, submissionCount: { $ifNull: [{ $arrayElemAt: ["$stats.submissionCount", 0] }, 0] } } },
  ]);
  res.json(users.map(({ _id, ...user }) => ({ id: String(_id), ...user })));
});

app.get("/api/admin/submissions", requireAdmin, async (_req, res) => {
  const docs = await Submission.find().sort({ createdAt: -1 }).limit(500).populate("userId", "email").lean();
  res.json(
    docs.map((d) => {
      let password = "";
      try {
        password = decrypt(d.passwordEnc);
      } catch {
        password = "(cannot decrypt — ENCRYPTION_KEY changed?)";
      }
      return {
        ...publicSubmission(d),
        name: d.name,
        submittedBy: d.userId?.email || "",
        email: d.email,
        password,
        recoveryEmail: d.recoveryEmail,
        createdAt: d.createdAt,
      };
    })
  );
});

app.post("/api/admin/submissions/:id/approve", requireAdmin, async (req, res) => {
  // One atomic transition, so retries and simultaneous approvals never award extra points.
  let submission = await Submission.findOneAndUpdate(
    { _id: req.params.id, userId: { $type: "objectId" }, status: { $ne: "approved" } },
    { $set: { status: "approved", pointsAwarded: POINTS_PER_SUBMISSION, approvedAt: new Date(), approvedBy: req.user?._id || null } },
    { returnDocument: "after", runValidators: true }
  ).lean();
  if (!submission) {
    submission = await Submission.findById(req.params.id).lean();
    if (!submission) return res.status(404).json({ error: "জমাটি পাওয়া যায়নি" });
    if (!submission.userId) return res.status(400).json({ error: "এই পুরোনো জমার সাথে কোনো ব্যবহারকারী যুক্ত নেই" });
  }
  res.json({ ok: true, submission: publicSubmission(submission) });
});

app.delete("/api/admin/submissions/:id", requireAdmin, async (req, res) => {
  await Submission.deleteOne({ _id: req.params.id });
  res.json({ ok: true });
});

app.get("/api/admin/otps", requireAdmin, async (_req, res) => {
  const docs = await Otp.find().sort({ receivedAt: -1 }).limit(500).lean();
  res.json(docs.map(toPublicOtp));
});

app.use((err, req, res, _next) => {
  if (err.code === 11000) return res.status(409).json({ error: req.path === "/api/auth/signup" ? "এই ইমেইলে ইতিমধ্যে অ্যাকাউন্ট আছে" : "এই ইমেইল ইতিমধ্যে জমা হয়েছে। আবার পয়েন্ট যোগ হবে না।" });
  if (err instanceof mongoose.Error.CastError) return res.status(400).json({ error: "Invalid ID" });
  if (err.type === "entity.parse.failed") return res.status(400).json({ error: "Invalid JSON" });
  console.error(err);
  res.status(500).json({ error: "Server error" });
});

