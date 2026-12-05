import { randomInt } from "node:crypto";
import express from "express";
import cors from "cors";
import mongoose from "mongoose";
import { config } from "./config.js";
import { Otp, Submission, User, Redemption } from "./models.js";
import { encrypt, decrypt, safeEqual } from "./crypto.js";
import { watcherStatus, toPublicOtp } from "./mailWatcher.js";
import { EMAIL_RE, normalizeEmail, hashPassword, verifyPassword, createSession, logout, requireUser, publicUser, rateLimiter } from "./auth.js";
import { POINTS_PER_SUBMISSION, REFERRAL_POINTS, REJECTION_REASON_MAX, publicSubmission, referralTotals, submissionTotals } from "./submissions.js";
import { assertCanRevoke, lockWallet, publicRedemption, redeemPoints, requestError, reviewRedemption } from "./redemptions.js";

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

// ---------- Referrals ----------

const REFERRAL_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const REFERRAL_CODE_RE = /^[A-Z0-9]{6,12}$/;
const normalizeReferralCode = (value) => (typeof value === "string" ? value.trim().toUpperCase() : "");

async function findReferrer(code) {
  const normalized = normalizeReferralCode(code);
  if (!REFERRAL_CODE_RE.test(normalized)) return null;
  return User.findOne({ referralCode: normalized }).select("name").lean();
}

// Public: lets the signup page show who invited the visitor (first name only).
app.get("/api/referrals/:code", rateLimiter(60, 10 * 60_000), async (req, res) => {
  const referrer = await findReferrer(req.params.code);
  if (!referrer) return res.status(404).json({ error: "রেফারেল লিংকটি সঠিক নয়" });
  res.json({ name: referrer.name.split(/\s+/)[0] });
});
app.post("/api/auth/signup", authLimit, async (req, res) => {
  const { name, password } = req.body || {};
  const email = normalizeEmail(req.body?.email);
  if (typeof name !== "string" || !name.trim() || name.trim().length > 100 || !EMAIL_RE.test(email) || email.length > 254)
    return res.status(400).json({ error: "সঠিক নাম ও ইমেইল দিন" });
  if (typeof password !== "string" || password.length < 8 || password.length > 200)
    return res.status(400).json({ error: "পাসওয়ার্ড ৮ থেকে ২০০ অক্ষরের হতে হবে" });
  const referrer = await findReferrer(req.body?.referralCode);
  const user = await User.create({ name: name.trim(), email, passwordHash: await hashPassword(password), role: "user", referredBy: referrer?._id || null });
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

async function referralSummary(user) {
  const [[stats], people, activity] = await Promise.all([
    Submission.aggregate([{ $match: { referrerId: user._id } }, referralTotals]),
    User.aggregate([
      { $match: { referredBy: user._id } },
      { $sort: { createdAt: -1 } },
      { $limit: 500 },
      { $lookup: { from: Submission.collection.name, let: { id: "$_id" }, pipeline: [
        { $match: { $expr: { $and: [{ $eq: ["$userId", "$$id"] }, { $eq: ["$referrerId", user._id] }] } } },
        referralTotals,
      ], as: "stats" } },
      { $project: { name: 1, createdAt: 1, stats: { $arrayElemAt: ["$stats", 0] } } },
    ]),
    Submission.find({ referrerId: user._id }).sort({ createdAt: -1 }).limit(200).populate("userId", "name").select("userId status referralPoints approvedAt rejectedAt createdAt").lean(),
  ]);
  return {
    code: user.referralCode || null,
    rewardPerApproval: REFERRAL_POINTS,
    stats: {
      referredUsers: await User.countDocuments({ referredBy: user._id }),
      earnedPoints: stats?.points || 0,
      pendingPoints: stats?.pendingPoints || 0,
      approvedCount: stats?.approvedCount || 0,
      pendingCount: stats?.pendingCount || 0,
      rejectedCount: stats?.rejectedCount || 0,
    },
    people: people.map((p) => ({
      id: String(p._id), name: p.name, joinedAt: p.createdAt,
      approvedCount: p.stats?.approvedCount || 0, pendingCount: p.stats?.pendingCount || 0, earnedPoints: p.stats?.points || 0,
    })),
    // The referrer sees who submitted and the status, never the submitted account itself.
    activity: activity.map((d) => {
      const { status } = publicSubmission(d);
      return {
        id: String(d._id), name: d.userId?.name || "—", status,
        points: status === "approved" ? d.referralPoints || 0 : status === "pending" ? REFERRAL_POINTS : 0,
        createdAt: d.createdAt, decidedAt: status === "approved" ? d.approvedAt : status === "rejected" ? d.rejectedAt : null,
      };
    }),
  };
}

app.get("/api/me/referral", requireUser, async (req, res) => res.json(await referralSummary(req.user)));
app.post("/api/me/referral", requireUser, rateLimiter(10, 10 * 60_000), async (req, res) => {
  let user = await User.findById(req.user._id);
  for (let attempt = 0; !user.referralCode && attempt < 5; attempt++) {
    const code = Array.from({ length: 8 }, () => REFERRAL_ALPHABET[randomInt(REFERRAL_ALPHABET.length)]).join("");
    try {
      user = (await User.findOneAndUpdate({ _id: user._id, referralCode: { $exists: false } }, { $set: { referralCode: code } }, { returnDocument: "after" })) || (await User.findById(user._id));
    } catch (err) {
      if (err.code !== 11000) throw err; // code collision: try another
    }
  }
  if (!user.referralCode) throw requestError(500, "রেফারেল কোড তৈরি করা যায়নি");
  res.status(201).json(await referralSummary(user));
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
    referrerId: req.user.referredBy || null,
    referralPoints: 0,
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
  const first = (field) => ({ $ifNull: [{ $arrayElemAt: [field, 0] }, 0] });
  const users = await User.aggregate([
    { $sort: { createdAt: -1 } },
    { $lookup: { from: Submission.collection.name, let: { userId: "$_id" }, pipeline: [
      { $match: { $expr: { $eq: ["$userId", "$$userId"] } } },
      submissionTotals,
    ], as: "stats" } },
    { $lookup: { from: Submission.collection.name, let: { userId: "$_id" }, pipeline: [
      { $match: { $expr: { $eq: ["$referrerId", "$$userId"] } } },
      referralTotals,
    ], as: "referral" } },
    { $addFields: { earnedPoints: { $add: [first("$stats.points"), first("$referral.points")] } } },
    { $project: { name: 1, email: 1, role: 1, createdAt: 1, earnedPoints: 1, redeemedPoints: { $ifNull: ["$redeemedPoints", 0] },
      points: { $subtract: ["$earnedPoints", { $ifNull: ["$redeemedPoints", 0] }] },
      pendingPoints: { $add: [first("$stats.pendingPoints"), first("$referral.pendingPoints")] },
      submissionCount: first("$stats.submissionCount"),
      referralPoints: first("$referral.points"), referralPendingPoints: first("$referral.pendingPoints") } },
  ]);
  res.json(users.map(({ _id, ...user }) => ({ id: String(_id), ...user })));
});

app.get("/api/admin/referrals", requireAdmin, async (_req, res) => {
  const first = (field) => ({ $ifNull: [{ $arrayElemAt: [field, 0] }, 0] });
  const rows = await User.aggregate([
    { $lookup: { from: User.collection.name, localField: "_id", foreignField: "referredBy", as: "invited", pipeline: [{ $project: { _id: 1 } }] } },
    { $match: { $or: [{ referralCode: { $type: "string" } }, { "invited.0": { $exists: true } }] } },
    { $lookup: { from: Submission.collection.name, let: { userId: "$_id" }, pipeline: [
      { $match: { $expr: { $eq: ["$referrerId", "$$userId"] } } },
      referralTotals,
    ], as: "referral" } },
    { $project: { name: 1, email: 1, referralCode: 1, createdAt: 1, referredUsers: { $size: "$invited" },
      earnedPoints: first("$referral.points"), pendingPoints: first("$referral.pendingPoints"),
      approvedCount: first("$referral.approvedCount"), pendingCount: first("$referral.pendingCount"), rejectedCount: first("$referral.rejectedCount") } },
    { $sort: { earnedPoints: -1, referredUsers: -1, createdAt: -1 } },
  ]);
  res.json(rows.map(({ _id, ...row }) => ({ id: String(_id), code: row.referralCode || "", ...row, referralCode: undefined })));
});

app.get("/api/admin/submissions", requireAdmin, async (_req, res) => {
  const docs = await Submission.find().sort({ createdAt: -1 }).limit(500).populate("userId", "email").populate("referrerId", "name email").lean();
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
        referrer: d.referrerId ? { name: d.referrerId.name || "", email: d.referrerId.email || "" } : null,
        referralPoints: d.status === "approved" ? d.referralPoints || 0 : 0,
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
    if (doc.referrerId) await lockWallet(doc.referrerId, session);
    if (doc.status !== "approved") {
      doc.status = "approved";
      doc.pointsAwarded = POINTS_PER_SUBMISSION;
      doc.referralPoints = doc.referrerId ? REFERRAL_POINTS : 0;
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
    if (doc.status === "approved") {
      await assertCanRevoke(doc.userId, doc.pointsAwarded, session, "এই জমার টাকা উত্তোলন করা হয়েছে। প্রত্যাখ্যান করলে ব্যালেন্স ঋণাত্মক হবে।");
      await assertCanRevoke(doc.referrerId, doc.referralPoints, session, "রেফারারের এই টাকা উত্তোলন করা হয়েছে। প্রত্যাখ্যান করলে তার ব্যালেন্স ঋণাত্মক হবে।");
    }
    doc.status = "rejected";
    doc.pointsAwarded = 0;
    doc.referralPoints = 0;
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
    if (doc.status === "approved") {
      await assertCanRevoke(doc.userId, doc.pointsAwarded, session, "এই জমার টাকা উত্তোলন করা হয়েছে। মুছে ফেললে ব্যালেন্স ঋণাত্মক হবে।");
      await assertCanRevoke(doc.referrerId, doc.referralPoints, session, "রেফারারের এই টাকা উত্তোলন করা হয়েছে। মুছে ফেললে তার ব্যালেন্স ঋণাত্মক হবে।");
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

