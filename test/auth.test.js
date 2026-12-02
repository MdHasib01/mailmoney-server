import test from "node:test";
import assert from "node:assert/strict";
import mongoose from "mongoose";
import { once } from "node:events";
import { app } from "../src/app.js";
import { config } from "../src/config.js";
import { User, Submission, Session } from "../src/models.js";
import { hashPassword, verifyPassword, tokenHash } from "../src/auth.js";
import { encrypt } from "../src/crypto.js";

test("password hashes use independent salts and verify correctly", async () => {
  const a = await hashPassword("test-password");
  const b = await hashPassword("test-password");
  assert.notEqual(a, b);
  assert.equal(await verifyPassword("test-password", a), true);
  assert.equal(await verifyPassword("wrong-password", a), false);
});

test("authentication, submission ownership, points and admin permissions", async () => {
  const testDb = `email_otp_test_${Date.now()}_${process.pid}`;
  let server;
  try {
    await mongoose.connect(config.mongoUri, { dbName: testDb, serverSelectionTimeoutMS: 10000 });
    await Promise.all([User.init(), Submission.init(), Session.init()]);
    server = app.listen(0, "127.0.0.1");
    await once(server, "listening");
    const base = `http://127.0.0.1:${server.address().port}`;
    async function request(path, { method = "GET", body, cookie, origin } = {}) {
      const res = await fetch(base + path, { method, headers: {
        ...(body ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}), ...(origin ? { origin } : {}),
      }, body: body ? JSON.stringify(body) : undefined });
      return { status: res.status, data: await res.json(), cookie: res.headers.get("set-cookie")?.split(";")[0], rawCookie: res.headers.get("set-cookie") };
    }
    const signup = (email, extra = {}) => request("/api/auth/signup", { method: "POST", body: { name: "Test Employee", email, password: "test-password-123", ...extra } });
    const login = (email, password = "test-password-123") => request("/api/auth/login", { method: "POST", body: { email, password } });
    const submission = (cookie, email, extra = {}) => request("/api/submissions", { method: "POST", cookie, body: { email, password: "company-password", ...extra } });

    assert.equal((await submission(undefined, "account@example.com")).status, 401);
    assert.equal((await signup("invalid")).status, 400);
    const first = await signup(" Worker@Example.com ", { role: "admin", points: 9999 });
    assert.equal(first.status, 201);
    assert.equal(first.data.user.role, "user");
    assert.equal(first.data.user.email, "worker@example.com");
    assert.equal(first.data.user.points, 0);
    assert.match(first.rawCookie, /HttpOnly/);
    assert.equal("passwordHash" in first.data.user, false);
    assert.equal((await signup("worker@example.com")).status, 409);
    assert.equal((await login("worker@example.com", "wrong-password")).status, 401);
    const loggedIn = await login("worker@example.com");
    assert.equal(loggedIn.status, 200);
    assert.equal((await request("/api/auth/me", { cookie: first.cookie })).status, 200);
    const cookie = loggedIn.cookie;
    const session = await Session.findOne({ tokenHash: tokenHash(cookie.split("=")[1]) }).lean();
    assert.ok(session);
    assert.notEqual(session.tokenHash, cookie.split("=")[1]);

    assert.equal((await submission(cookie, "bad-email")).status, 400);
    assert.equal((await submission(cookie, "account@example.com", { recoveryEmail: "not-configured@example.com" })).status, 400);
    const races = await Promise.all([submission(cookie, " Account@Example.com ", { pointsAwarded: 1000 }), submission(cookie, "account@example.com")]);
    assert.deepEqual(races.map((r) => r.status).sort(), [201, 409]);
    assert.equal((await request("/api/auth/me", { cookie })).data.user.points, 25);
    assert.equal((await submission(cookie, "second@example.com")).status, 201);
    const history = await request("/api/me/submissions", { cookie });
    assert.equal(history.data.length, 2);
    assert.equal(history.data[0].pointsAwarded, 25);
    assert.equal("passwordEnc" in history.data[0], false);
    assert.equal("password" in history.data[0], false);
    assert.equal((await request("/api/auth/me", { cookie })).data.user.points, 50);

    const other = await signup("other@example.com");
    assert.deepEqual((await request("/api/me/submissions", { cookie: other.cookie })).data, []);
    assert.equal((await submission(other.cookie, "account@example.com")).status, 409);
    assert.equal((await request("/api/admin/users", { cookie: other.cookie })).status, 403);
    assert.equal((await request("/api/admin/submissions", { cookie: other.cookie })).status, 403);
    assert.equal((await request(`/api/admin/submissions/${history.data[0].id}`, { method: "DELETE", cookie: other.cookie })).status, 403);
    assert.equal((await request("/api/auth/logout", { method: "POST", cookie, origin: "https://untrusted.example" })).status, 403);

    await User.create({ name: "Test Admin", email: "admin@example.com", passwordHash: await hashPassword("test-password-123"), role: "admin" });
    const admin = await login("admin@example.com");
    const users = await request("/api/admin/users", { cookie: admin.cookie });
    assert.equal(users.status, 200);
    assert.equal(users.data.length, 3);
    assert.equal(users.data.find((u) => u.id === first.data.user.id).points, 50);
    assert.equal(users.data.some((u) => "passwordHash" in u), false);
    await Submission.create({ name: "Legacy", email: "legacy@example.com", passwordEnc: encrypt("legacy-password") });
    const all = await request("/api/admin/submissions", { cookie: admin.cookie });
    assert.equal(all.data.length, 3);
    assert.equal(all.data.find((r) => r.email === "legacy@example.com").password, "legacy-password");
    assert.equal((await request("/api/me/submissions", { cookie })).data.length, 2);
    assert.equal((await request(`/api/admin/submissions/${history.data[0].id}`, { method: "DELETE", cookie: admin.cookie })).status, 200);
    assert.equal((await request("/api/auth/me", { cookie })).data.user.points, 25);
    assert.equal((await request("/api/auth/logout", { method: "POST", cookie })).status, 200);
    assert.equal((await request("/api/auth/me", { cookie })).status, 401);
    await Session.updateMany({ userId: other.data.user.id }, { expiresAt: new Date(0) });
    assert.equal((await request("/api/auth/me", { cookie: other.cookie })).status, 401);
  } finally {
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    // Never drop the configured app database: only this uniquely named test database.
    if (mongoose.connection.name === testDb) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
  }
});
