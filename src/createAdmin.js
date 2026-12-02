import { randomBytes } from "node:crypto";
import { writeFile, unlink } from "node:fs/promises";
import mongoose from "mongoose";
import { config } from "./config.js";
import { User } from "./models.js";
import { EMAIL_RE, normalizeEmail, hashPassword } from "./auth.js";

const email = normalizeEmail(process.argv[2] || "admin@mailmoney.local");
const credentialsFile = new URL("../admin-credentials.local.txt", import.meta.url);
let wroteFile = false;
let created = false;
try {
  if (!EMAIL_RE.test(email)) throw new Error("Invalid admin email");
  await mongoose.connect(config.mongoUri, { serverSelectionTimeoutMS: 10000 });
  await User.init();
  const existing = await User.findOne({ email });
  if (existing) {
    if (existing.role !== "admin") throw new Error("This email belongs to a regular user. Choose another admin email.");
    console.log(`Admin already exists: ${email}. Its password has not been changed.`);
  } else {
    const password = randomBytes(24).toString("base64url");
    await writeFile(credentialsFile, `Admin email: ${email}\nAdmin password: ${password}\nLogin: /login, then open /admin\n`, { flag: "wx", mode: 0o600 });
    wroteFile = true;
    await User.create({ name: "Administrator", email, role: "admin", passwordHash: await hashPassword(password) });
    created = true;
    console.log(`Created admin: ${email}. Credentials saved in server/admin-credentials.local.txt (gitignored).`);
  }
} catch (err) {
  if (wroteFile && !created) await unlink(credentialsFile);
  console.error(err.name === "MongoServerSelectionError" ? "Could not connect to MongoDB. Check the server environment and network access." : err.code === "EEXIST" ? "The local credentials file already exists. Move it aside before creating another admin." : err.message);
  process.exitCode = 1;
} finally {
  await mongoose.disconnect();
}
