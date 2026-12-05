import mongoose from "mongoose";

const otpSchema = new mongoose.Schema(
  {
    // Which of YOUR recovery inboxes received it
    recoveryEmail: { type: String, required: true, index: true },
    code: { type: String, required: true },
    // The employee account that is adding the recovery email (parsed from the mail body)
    forAccount: { type: String, default: "" },
    subject: { type: String, default: "" },
    messageId: { type: String, required: true, unique: true },
    receivedAt: { type: Date, required: true, index: true },
  },
  { timestamps: true }
);

const submissionSchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", index: true },
    pointsAwarded: { type: Number, default: 0 },
    status: { type: String, enum: ["pending", "approved", "rejected"], default: "pending" },
    approvedAt: { type: Date, default: null },
    approvedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User", default: null },
    // Optional reason shown to the submitter when an admin disapproves the entry
    rejectionReason: { type: String, default: "", maxlength: 300 },
    rejectedAt: { type: Date, default: null },
    rejectedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User", default: null },
    // Who referred the submitter (copied at submit time) and what they earned on approval
    referrerId: { type: mongoose.Schema.Types.ObjectId, ref: "User", default: null, index: true },
    referralPoints: { type: Number, default: 0 },
    name: { type: String, default: "" },
    email: { type: String, required: true, lowercase: true, trim: true, index: true },
    // AES-256-GCM encrypted, never returned by public endpoints
    passwordEnc: { type: String, required: true },
    recoveryEmail: { type: String, default: "" },
    ip: { type: String, default: "" },
  },
  { timestamps: true }
);

// Legacy submissions have no owner and remain untouched. New accounts can only be credited once.
submissionSchema.index({ email: 1 }, { name: "credited_email_unique", unique: true, partialFilterExpression: { userId: { $type: "objectId" } } });

const userSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 100 },
  email: { type: String, required: true, lowercase: true, trim: true, unique: true },
  passwordHash: { type: String, required: true, select: false },
  role: { type: String, enum: ["user", "admin"], default: "user" },
  redeemedPoints: { type: Number, default: 0, min: 0 },
  walletRevision: { type: Number, default: 0 },
  // Personal referral code (created on demand) and the user whose link they signed up with
  referralCode: { type: String, unique: true, sparse: true },
  referredBy: { type: mongoose.Schema.Types.ObjectId, ref: "User", default: null, index: true },
}, { timestamps: true });

const redemptionSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
  points: { type: Number, required: true, min: 100 },
  paymentMethod: { type: String, enum: ["", "bkash"], default: "" },
  accountNumber: { type: String, default: "", maxlength: 11 },
  note: { type: String, default: "", maxlength: 500 },
  status: { type: String, enum: ["pending", "completed", "rejected"], default: "pending" },
  reviewedAt: { type: Date, default: null },
  reviewedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User", default: null },
}, { timestamps: true });

const sessionSchema = new mongoose.Schema({
  tokenHash: { type: String, required: true, unique: true },
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
  expiresAt: { type: Date, required: true, expires: 0 },
});

export const Otp = mongoose.model("Otp", otpSchema);
export const Submission = mongoose.model("Submission", submissionSchema);
export const User = mongoose.model("User", userSchema);
export const Session = mongoose.model("Session", sessionSchema);
export const Redemption = mongoose.model("Redemption", redemptionSchema);
