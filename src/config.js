function required(name) {
  const v = process.env[name];
  if (!v) throw new Error(`Missing required env var: ${name}`);
  return v;
}

/**
 * GMAIL_ACCOUNTS format (comma separated):
 *   email1@gmail.com:app password one,email2@gmail.com:apppasswordtwo
 * App passwords may contain spaces — they are stripped.
 */
function parseAccounts(raw) {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((pair) => {
      const idx = pair.indexOf(":");
      if (idx === -1) throw new Error(`Bad GMAIL_ACCOUNTS entry: ${pair}`);
      return {
        email: pair.slice(0, idx).trim().toLowerCase(),
        appPassword: pair.slice(idx + 1).replace(/\s+/g, ""),
      };
    });
}

const encryptionKey = required("ENCRYPTION_KEY");
if (!/^[0-9a-f]{64}$/i.test(encryptionKey)) {
  throw new Error("ENCRYPTION_KEY must be 64 hex chars (run: npm run gen-key)");
}

export const config = {
  port: Number(process.env.PORT || 4000),
  mongoUri: required("MONGODB_URI"),
  clientOrigins: (process.env.CLIENT_ORIGIN || "http://localhost:3000")
    .split(",")
    .map((s) => s.trim()),
  adminToken: required("ADMIN_TOKEN"),
  cookieSecure: process.env.COOKIE_SECURE === "true" || process.env.NODE_ENV === "production",
  cookieSameSite: process.env.COOKIE_SAME_SITE === "none" ? "None" : "Lax",
  encryptionKey: Buffer.from(encryptionKey, "hex"),
  recoveryPhone: process.env.RECOVERY_PHONE || "",
  accounts: parseAccounts(required("GMAIL_ACCOUNTS")),
  // Only OTPs younger than this are shown on the public page
  otpVisibleMinutes: Number(process.env.OTP_VISIBLE_MINUTES || 30),
  // Mail is only parsed if it comes from one of these senders (protects your other mail).
  // Any address @accounts.google.com is also accepted (see otpParser.isAllowedSender).
  // OTP_TEST_SENDERS adds temporary extra addresses for testing — delete that env line to remove them.
  allowedSenders: [
    ...(
      process.env.OTP_ALLOWED_SENDERS ||
      "noreply@google.com,no-reply@accounts.google.com,accounts-noreply@google.com"
    ).split(","),
    ...(process.env.OTP_TEST_SENDERS || "").split(","),
  ]
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean),
  // Set DEBUG_MAIL=1 to log every fetched mail and why it was kept/skipped
  debugMail: !!process.env.DEBUG_MAIL,
};
