import express from "express";
import cors from "cors";
import mongoose from "mongoose";
import { config } from "./config.js";
import { Otp, Submission, User, Redemption } from "./models.js";
import { encrypt, decrypt, safeEqual } from "./crypto.js";
import { watcherStatus, toPublicOtp } from "./mailWatcher.js";
import { EMAIL_RE, normalizeEmail, hashPassword, verifyPassword, createSession, logout, requireUser, publicUser, rateLimiter } from "./auth.js";
import { POINTS_PER_SUBMISSION, REJECTION_REASON_MAX, publicSubmission, submissionTotals } from "./submissions.js";
import { earnedPoints, lockWallet, publicRedemption, redeemPoints, requestError, reviewRedemption } from "./redemptions.js";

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
  const docs = await Submission.find({ userId: req.user._id }).sort({ createdAt: -1 }).select("userId email recoveryEmail pointsAwarded status approvedAt rejectionReason rejectedAt createdAt").lean();
  res.json(docs.map(publicSubmission));
});

app.get("/api/me/redemptions", requireUser, async (req, res) => {
  const docs = await Redemption.find({ userId: req.user._id }).sort({ createdAt: -1 }).lean();
  res.json(docs.map(publicRedemption));
});
app.post("/api/me/redemptions", requireUser, rateLimiter(20, 10 * 60_000), async (req, res) => {
  const redemption = await redeemPoints(req.user._id, req.body?.points, req.body?.note ?? "", req.body?.paymentMethod, req.body?.accountNumber);
  res.status(201).json({ redemption, user: await publicUser(req.user) });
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

  const fields = {
    userId: req.user._id,
    pointsAwarded: 0,
    status: "pending",
    name: req.user.name,
    email,
    passwordEnc: encrypt(password),
    recoveryEmail,
    ip: req.ip,
  };
  // A disapproved entry (e.g. wrong password) can be fixed by its owner: it goes back to review.
  const submission =
    (await Submission.findOneAndUpdate(
      { userId: req.user._id, email, status: "rejected" },
      { $set: { ...fields, approvedAt: null, approvedBy: null, rejectionReason: "", rejectedAt: null, rejectedBy: null } },
      { returnDocument: "after" }
    )) || (await Submission.create(fields));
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
    { $project: { name: 1, email: 1, role: 1, createdAt: 1, earnedPoints: { $ifNull: [{ $arrayElemAt: ["$stats.points", 0] }, 0] }, redeemedPoints: { $ifNull: ["$redeemedPoints", 0] }, points: { $subtract: [{ $ifNull: [{ $arrayElemAt: ["$stats.points", 0] }, 0] }, { $ifNull: ["$redeemedPoints", 0] }] }, pendingPoints: { $ifNull: [{ $arrayElemAt: ["$stats.pendingPoints", 0] }, 0] }, submissionCount: { $ifNull: [{ $arrayElemAt: ["$stats.submissionCount", 0] }, 0] } } },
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
  const submission = await mongoose.connection.transaction(async (session) => {
    const doc = await Submission.findById(req.params.id).session(session);
    if (!doc) throw requestError(404, "জমাটি পাওয়া যায়নি");
    if (!doc.userId) throw requestError(400, "এই পুরোনো জমার সাথে কোনো ব্যবহারকারী যুক্ত নেই");
    await lockWallet(doc.userId, session);
    if (doc.status !== "approved") {
      doc.status = "approved";
      doc.pointsAwarded = POINTS_PER_SUBMISSION;
      doc.approvedAt = new Date();
      doc.approvedBy = req.user?._id || null;
      doc.rejectionReason = "";
      doc.rejectedAt = null;
      doc.rejectedBy = null;
      await doc.save({ session });
    }
    return doc;
  });
  res.json({ ok: true, submission: publicSubmission(submission) });
});

app.post("/api/admin/submissions/:id/reject", requireAdmin, async (req, res) => {
  const reason = req.body?.reason ?? "";
  if (typeof reason !== "string" || reason.trim().length > REJECTION_REASON_MAX)
    throw requestError(400, "কারণ সর্বোচ্চ ৩০০ অক্ষরের হতে পারে");
  const submission = await mongoose.connection.transaction(async (session) => {
    const doc = await Submission.findById(req.params.id).session(session);
    if (!doc) throw requestError(404, "জমাটি পাওয়া যায়নি");
    if (!doc.userId) throw requestError(400, "এই পুরোনো জমার সাথে কোনো ব্যবহারকারী যুক্ত নেই");
    const user = await lockWallet(doc.userId, session);
    if (doc.status === "approved" && (await earnedPoints(doc.userId, session)) - doc.pointsAwarded < (user?.redeemedPoints || 0))
      throw requestError(409, "এই জমার টাকা উত্তোলন করা হয়েছে। বাতিল করলে ব্যালেন্স ঋণাত্মক হবে।");
    doc.status = "rejected";
    doc.pointsAwarded = 0;
    doc.approvedAt = null;
    doc.approvedBy = null;
    doc.rejectionReason = reason.trim();
    doc.rejectedAt = new Date();
    doc.rejectedBy = req.user?._id || null;
    await doc.save({ session });
    return doc;
  });
  res.json({ ok: true, submission: publicSubmission(submission) });
});

app.delete("/api/admin/submissions/:id", requireAdmin, async (req, res) => {
  await mongoose.connection.transaction(async (session) => {
    const doc = await Submission.findById(req.params.id).session(session);
    if (!doc) return;
    if (doc.userId) {
      const user = await lockWallet(doc.userId, session);
      if (doc.status === "approved" && (await earnedPoints(doc.userId, session)) - doc.pointsAwarded < (user?.redeemedPoints || 0))
        throw requestError(409, "এই জমার টাকা উত্তোলন করা হয়েছে। মুছে ফেললে ব্যালেন্স ঋণাত্মক হবে।");
    }
    await doc.deleteOne({ session });
  });
  res.json({ ok: true });
});

app.get("/api/admin/otps", requireAdmin, async (_req, res) => {
  const docs = await Otp.find().sort({ receivedAt: -1 }).limit(500).lean();
  res.json(docs.map(toPublicOtp));
});

app.get("/api/admin/redemptions", requireAdmin, async (_req, res) => {
  const docs = await Redemption.find().sort({ createdAt: -1 }).populate("userId", "name email").lean();
  res.json(docs.map((doc) => ({ ...publicRedemption(doc), name: doc.userId?.name || "", email: doc.userId?.email || "" })));
});
app.post("/api/admin/redemptions/:id/review", requireAdmin, async (req, res) => {
  const redemption = await reviewRedemption(req.params.id, req.body?.status, req.user?._id);
  res.json({ redemption });
});

app.use((err, req, res, _next) => {
  if (err.code === 11000) return res.status(409).json({ error: req.path === "/api/auth/signup" ? "এই ইমেইলে ইতিমধ্যে অ্যাকাউন্ট আছে" : "এই ইমেইল ইতিমধ্যে জমা হয়েছে। আবার টাকা যোগ হবে না।" });
  if (err instanceof mongoose.Error.CastError) return res.status(400).json({ error: "Invalid ID" });
  if (err.type === "entity.parse.failed") return res.status(400).json({ error: "Invalid JSON" });
  if (err.status && err.status >= 400 && err.status < 500) return res.status(err.status).json({ error: err.message });
  console.error(err);
  res.status(500).json({ error: "Server error" });
});

