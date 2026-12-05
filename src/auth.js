import { randomBytes, scrypt as scryptCallback, timingSafeEqual, createHash } from "node:crypto";
import { promisify } from "node:util";
import { Session, User, Submission } from "./models.js";
import { config } from "./config.js";
import { referralTotals, submissionTotals } from "./submissions.js";

const scrypt = promisify(scryptCallback);
const COOKIE = "mailmoney_session";
const SESSION_MS = 7 * 24 * 60 * 60_000;
export const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
export const normalizeEmail = (value) => typeof value === "string" ? value.trim().toLowerCase() : "";
export const tokenHash = (value) => createHash("sha256").update(value).digest("hex");

export async function hashPassword(password) {
  const salt = randomBytes(16).toString("hex");
  const hash = await scrypt(password, salt, 64);
  return `${salt}:${hash.toString("hex")}`;
}

export async function verifyPassword(password, stored) {
  const [salt, hex] = stored.split(":");
  const expected = Buffer.from(hex, "hex");
  const actual = await scrypt(password, salt, 64);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

function cookie(value, maxAge) {
  return `${COOKIE}=${value}; HttpOnly; Path=/; SameSite=${config.cookieSameSite}; Max-Age=${maxAge}${config.cookieSecure ? "; Secure" : ""}`;
}

function requestToken(req) {
  return (req.headers.cookie || "").split(";").map((s) => s.trim()).find((s) => s.startsWith(`${COOKIE}=`))?.slice(COOKIE.length + 1) || "";
}

export async function createSession(req, res, userId) {
  await Session.deleteOne({ tokenHash: tokenHash(requestToken(req)) });
  const token = randomBytes(32).toString("hex");
  await Session.create({ tokenHash: tokenHash(token), userId, expiresAt: new Date(Date.now() + SESSION_MS) });
  res.setHeader("Set-Cookie", cookie(token, SESSION_MS / 1000));
}

export async function logout(req, res) {
  await Session.deleteOne({ tokenHash: tokenHash(requestToken(req)) });
  res.setHeader("Set-Cookie", cookie("", 0));
  res.json({ ok: true });
}

export async function getAuthenticatedSession(req) {
  const token = requestToken(req);
  if (!/^[a-f0-9]{64}$/.test(token)) return null;
  const session = await Session.findOne({ tokenHash: tokenHash(token), expiresAt: { $gt: new Date() } }).lean();
  const user = session && await User.findById(session.userId).lean();
  return user ? { session, user } : null;
}

export async function requireUser(req, res, next) {
  const authenticated = await getAuthenticatedSession(req);
  if (!authenticated) return res.status(401).json({ error: "প্রথমে লগইন করুন" });
  req.user = authenticated.user;
  next();
}

export async function publicUser(user) {
  // Read the current wallet; request authentication may predate a redemption.
  const wallet = await User.findById(user._id).select("redeemedPoints").lean();
  const [[stats], [referral]] = await Promise.all([
    Submission.aggregate([{ $match: { userId: user._id } }, submissionTotals]),
    Submission.aggregate([{ $match: { referrerId: user._id } }, referralTotals]),
  ]);
  const earned = (stats?.points || 0) + (referral?.points || 0);
  return { id: String(user._id), name: user.name, email: user.email, role: user.role,
    createdAt: user.createdAt, points: earned - (wallet?.redeemedPoints || 0), earnedPoints: earned,
    redeemedPoints: wallet?.redeemedPoints || 0, pendingPoints: (stats?.pendingPoints || 0) + (referral?.pendingPoints || 0),
    submissionCount: stats?.submissionCount || 0, referralPoints: referral?.points || 0, referralPendingPoints: referral?.pendingPoints || 0 };
}

export function rateLimiter(max, windowMs) {
  const hits = new Map();
  return (req, res, next) => {
    const now = Date.now();
    for (const [key, entry] of hits) if (entry.resetAt <= now) hits.delete(key);
    const key = req.user ? String(req.user._id) : req.ip;
    const entry = hits.get(key) || { count: 0, resetAt: now + windowMs };
    hits.set(key, entry);
    if (++entry.count > max) return res.status(429).json({ error: "অনেক বেশি চেষ্টা। কিছুক্ষণ পর আবার চেষ্টা করুন।" });
    next();
  };
}
