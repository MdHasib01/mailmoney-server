import mongoose from "mongoose";
import { Redemption, Submission, User } from "./models.js";
import { submissionTotals } from "./submissions.js";

export const MIN_REDEMPTION_POINTS = 100;

export function requestError(status, message) {
  return Object.assign(new Error(message), { status });
}

export function publicRedemption(doc) {
  return {
    id: String(doc._id), points: doc.points, note: doc.note, status: doc.status,
    createdAt: doc.createdAt, reviewedAt: doc.reviewedAt,
  };
}

// Every balance-changing operation writes this document in the same transaction.
// MongoDB retries write conflicts, serializing redemptions, approvals and deletions.
export async function lockWallet(userId, session) {
  return User.findByIdAndUpdate(userId, { $inc: { walletRevision: 1 } }, { session, returnDocument: "after" });
}

export async function earnedPoints(userId, session) {
  const [stats] = await Submission.aggregate([{ $match: { userId } }, submissionTotals]).session(session);
  return stats?.points || 0;
}

export async function redeemPoints(userId, points, note) {
  if (!Number.isSafeInteger(points) || points < MIN_REDEMPTION_POINTS)
    throw requestError(400, "কমপক্ষে ১০০ পূর্ণ পয়েন্ট রিডিম করতে হবে");
  if (typeof note !== "string" || note.length > 500)
    throw requestError(400, "নোট সর্বোচ্চ ৫০০ অক্ষরের হতে পারে");
  return mongoose.connection.transaction(async (session) => {
    const user = await lockWallet(userId, session);
    if (!user) throw requestError(404, "অ্যাকাউন্ট পাওয়া যায়নি");
    const available = (await earnedPoints(user._id, session)) - (user.redeemedPoints || 0);
    if (available < points) throw requestError(400, "রিডিম করার জন্য পর্যাপ্ত অনুমোদিত পয়েন্ট নেই");
    const [redemption] = await Redemption.create([{ userId, points, note: note.trim() }], { session });
    await User.updateOne({ _id: userId }, { $inc: { redeemedPoints: points } }, { session });
    return publicRedemption(redemption);
  });
}

export async function reviewRedemption(id, status, reviewerId) {
  if (!["completed", "rejected"].includes(status)) throw requestError(400, "সঠিক রিডিম অবস্থা দিন");
  return mongoose.connection.transaction(async (session) => {
    const redemption = await Redemption.findById(id).session(session);
    if (!redemption) throw requestError(404, "রিডিম অনুরোধ পাওয়া যায়নি");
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
