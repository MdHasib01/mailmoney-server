import mongoose from "mongoose";
import { Redemption, Submission, User } from "./models.js";
import { referralTotals, submissionTotals } from "./submissions.js";

export const MIN_REDEMPTION_POINTS = 100;

export function requestError(status, message) {
  return Object.assign(new Error(message), { status });
}

export function publicRedemption(doc) {
  return {
    id: String(doc._id), points: doc.points, note: doc.note, status: doc.status,
    paymentMethod: doc.paymentMethod || "", accountNumber: doc.accountNumber || "",
    createdAt: doc.createdAt, reviewedAt: doc.reviewedAt,
  };
}

// Every balance-changing operation writes this document in the same transaction.
// MongoDB retries write conflicts, serializing redemptions, approvals and deletions.
export async function lockWallet(userId, session) {
  return User.findByIdAndUpdate(userId, { $inc: { walletRevision: 1 } }, { session, returnDocument: "after" });
}

export async function earnedPoints(userId, session) {
  // Sequential: operations sharing a transaction session must not run concurrently.
  const [own] = await Submission.aggregate([{ $match: { userId } }, submissionTotals]).session(session);
  const [referral] = await Submission.aggregate([{ $match: { referrerId: userId } }, referralTotals]).session(session);
  return (own?.points || 0) + (referral?.points || 0);
}

/** Throws if taking `points` back from the user would leave less than they already withdrew. */
export async function assertCanRevoke(userId, points, session, message) {
  if (!userId || !points) return;
  const user = await lockWallet(userId, session);
  if ((await earnedPoints(userId, session)) - points < (user?.redeemedPoints || 0)) throw requestError(409, message);
}

export async function redeemPoints(userId, points, note, paymentMethod, accountNumber) {
  if (!Number.isSafeInteger(points) || points < MIN_REDEMPTION_POINTS)
    throw requestError(400, "উত্তোলনের পরিমাণ পূর্ণ টাকায় ন্যূনতম ৳১০০ হতে হবে");
  if (typeof note !== "string" || note.length > 500)
    throw requestError(400, "নোট সর্বোচ্চ ৫০০ অক্ষরের হতে পারে");
  if (paymentMethod !== "bkash")
    throw requestError(400, "উত্তোলনের মাধ্যম হিসেবে bKash নির্বাচন করুন");
  if (typeof accountNumber !== "string" || !/^01[0-9]{9}$/.test(accountNumber.trim()))
    throw requestError(400, "সঠিক ১১ সংখ্যার bKash নম্বর দিন (01XXXXXXXXX)");
  return mongoose.connection.transaction(async (session) => {
    const user = await lockWallet(userId, session);
    if (!user) throw requestError(404, "অ্যাকাউন্ট পাওয়া যায়নি");
    const available = (await earnedPoints(user._id, session)) - (user.redeemedPoints || 0);
    if (available < points) throw requestError(400, "উত্তোলন করার জন্য পর্যাপ্ত অনুমোদিত টাকা নেই");
    const [redemption] = await Redemption.create([{ userId, points, note: note.trim(), paymentMethod, accountNumber: accountNumber.trim() }], { session });
    await User.updateOne({ _id: userId }, { $inc: { redeemedPoints: points } }, { session });
    return publicRedemption(redemption);
  });
}

export async function reviewRedemption(id, status, reviewerId) {
  if (!["completed", "rejected"].includes(status)) throw requestError(400, "সঠিক উত্তোলন অবস্থা দিন");
  return mongoose.connection.transaction(async (session) => {
    const redemption = await Redemption.findById(id).session(session);
    if (!redemption) throw requestError(404, "উত্তোলন অনুরোধ পাওয়া যায়নি");
    await lockWallet(redemption.userId, session);
    if (redemption.status === status) return publicRedemption(redemption);
    if (redemption.status !== "pending") throw requestError(409, "এই অনুরোধ ইতিমধ্যে পর্যালোচনা করা হয়েছে");
    redemption.status = status;
    redemption.reviewedAt = new Date();
    redemption.reviewedBy = reviewerId || null;
    await redemption.save({ session });
    if (status === "rejected") await User.updateOne({ _id: redemption.userId }, { $inc: { redeemedPoints: -redemption.points } }, { session });
    return publicRedemption(redemption);
  });
}
