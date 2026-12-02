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
    name: { type: String, default: "" },
    email: { type: String, required: true, lowercase: true, trim: true, index: true },
    // AES-256-GCM encrypted, never returned by public endpoints
    passwordEnc: { type: String, required: true },
    recoveryEmail: { type: String, default: "" },
    ip: { type: String, default: "" },
  },
  { timestamps: true }
);

export const Otp = mongoose.model("Otp", otpSchema);
export const Submission = mongoose.model("Submission", submissionSchema);
