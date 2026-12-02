import { config } from "./config.js";

/**
 * Google's "add recovery email" mail looks roughly like:
 *   From: Google <noreply@google.com>
 *   Subject: Email verification code: 123456   (or "Your Google verification code")
 *   Body: "...to verify that you own this email address as the recovery email
 *          for employee@gmail.com ... 123456 ..."
 *
 * We only accept mail from allowed Google senders that mention a
 * verification/recovery context, so your other OTP mails are never exposed.
 */
const CONTEXT_RE = /(verification code|verify|recovery|পুনরুদ্ধার|যাচাই)/i;
const CODE_RE = /(?<![\d-])(\d{6})(?![\d-])/;
const GMAIL_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi;

export function isAllowedSender(fromAddress) {
  const addr = String(fromAddress || "").toLowerCase();
  if (!addr) return false;
  if (config.allowedSenders.includes(addr)) return true;
  // Accept any Google accounts/security address (where real recovery codes come from),
  // but NOT the bare google.com domain used by job/promo mail (notify-noreply@google.com).
  const domain = addr.split("@")[1] || "";
  return domain === "accounts.google.com" || domain.endsWith(".accounts.google.com");
}

export function extractOtp({ subject = "", text = "", recoveryEmail }) {
  const haystack = `${subject}\n${text}`;
  if (!CONTEXT_RE.test(haystack)) return null;

  // Prefer a code in the subject, then the body
  const m = subject.match(CODE_RE) || text.match(CODE_RE);
  if (!m) return null;

  // The employee account is the first address in the body that isn't ours or Google's
  const ignore = new Set([recoveryEmail.toLowerCase(), ...config.allowedSenders]);
  const forAccount =
    (text.match(GMAIL_RE) || [])
      .map((e) => e.toLowerCase())
      .find((e) => !ignore.has(e) && !e.endsWith("@google.com")) || "";

  return { code: m[1], forAccount };
}
