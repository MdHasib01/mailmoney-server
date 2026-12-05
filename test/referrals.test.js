import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import mongoose from "mongoose";
import { app } from "../src/app.js";
import { config } from "../src/config.js";
import { Redemption, Session, Submission, User } from "../src/models.js";
import { hashPassword } from "../src/auth.js";

test("referral links credit the referrer per approved submission", async () => {
  const testDb = `otp_referral_test_${Date.now()}_${process.pid}`;
  let server;
  try {
    await mongoose.connect(config.mongoUri, { dbName: testDb, serverSelectionTimeoutMS: 10000 });
    await Promise.all([User.init(), Submission.init(), Session.init(), Redemption.init()]);
    server = app.listen(0, "127.0.0.1");
    await once(server, "listening");
    const base = `http://127.0.0.1:${server.address().port}`;
    async function request(path, { method = "GET", cookie, body } = {}) {
      const response = await fetch(base + path, { method, headers: {
        ...(cookie ? { cookie } : {}), ...(body ? { "content-type": "application/json" } : {}),
      }, body: body ? JSON.stringify(body) : undefined });
      return { status: response.status, data: await response.json(), cookie: response.headers.get("set-cookie")?.split(";")[0] };
    }
    const signup = (email, extra = {}) => request("/api/auth/signup", { method: "POST", body: { name: "Ref Tester", email, password: "test-password-123", ...extra } });
    const me = async (cookie) => (await request("/api/auth/me", { cookie })).data.user;

    const referrer = await signup("referrer@example.com", { name: "Rahim Uddin" });
    assert.equal((await request("/api/me/referral")).status, 401);
    const before = await request("/api/me/referral", { cookie: referrer.cookie });
    assert.equal(before.data.code, null);
    const created = await request("/api/me/referral", { method: "POST", cookie: referrer.cookie });
    assert.equal(created.status, 201);
    const code = created.data.code;
    assert.match(code, /^[A-Z0-9]{8}$/);
    assert.equal((await request("/api/me/referral", { method: "POST", cookie: referrer.cookie })).data.code, code, "code is stable");

    assert.equal((await request(`/api/referrals/${code.toLowerCase()}`)).data.name, "Rahim");
    assert.equal((await request("/api/referrals/NOPE1234")).status, 404);

    const friend = await signup("friend@example.com", { name: "Karim", referralCode: code.toLowerCase() });
    const stranger = await signup("stranger@example.com", { referralCode: "BADCODE1" });
    assert.equal(stranger.status, 201, "an unknown code does not block signup");
    assert.equal((await User.findOne({ email: "friend@example.com" })).referredBy.toString(), referrer.data.user.id);
    assert.equal((await User.findOne({ email: "stranger@example.com" })).referredBy, null);

    const submit = (email) => request("/api/submissions", { method: "POST", cookie: friend.cookie, body: { email, password: "account-password" } });
    const ids = [];
    for (let i = 0; i < 3; i++) ids.push((await submit(`friend-${i}@example.com`)).data.submission.id);
    assert.equal((await submit("own@example.com")).status, 201);
    await request("/api/submissions", { method: "POST", cookie: stranger.cookie, body: { email: "nobody@example.com", password: "account-password" } });

    let summary = (await request("/api/me/referral", { cookie: referrer.cookie })).data;
    assert.equal(summary.stats.referredUsers, 1);
    assert.equal(summary.stats.pendingPoints, 20);
    assert.equal(summary.stats.pendingCount, 4);
    assert.equal(summary.activity.length, 4);
    assert.equal(summary.activity[0].name, "Karim");
    assert.equal("email" in summary.activity[0], false, "referrer never sees submitted accounts");
    assert.equal((await me(referrer.cookie)).referralPendingPoints, 20);

    await User.create({ name: "Ref Admin", email: "ref-admin@example.com", role: "admin", passwordHash: await hashPassword("test-password-123") });
    const admin = await request("/api/auth/login", { method: "POST", body: { email: "ref-admin@example.com", password: "test-password-123" } });
    for (const id of ids) assert.equal((await request(`/api/admin/submissions/${id}/approve`, { method: "POST", cookie: admin.cookie })).status, 200);
    // Approving twice must not pay twice
    await request(`/api/admin/submissions/${ids[0]}/approve`, { method: "POST", cookie: admin.cookie });

    assert.equal((await me(friend.cookie)).points, 60);
    const referrerUser = await me(referrer.cookie);
    assert.equal(referrerUser.points, 15);
    assert.equal(referrerUser.referralPoints, 15);
    assert.equal(referrerUser.pendingPoints, 5);
    summary = (await request("/api/me/referral", { cookie: referrer.cookie })).data;
    assert.equal(summary.stats.earnedPoints, 15);
    assert.equal(summary.stats.approvedCount, 3);
    assert.equal(summary.people[0].earnedPoints, 15);

    const rejected = await request(`/api/admin/submissions/${ids[2]}/reject`, { method: "POST", cookie: admin.cookie, body: { reason: "ভুল পাসওয়ার্ড" } });
    assert.equal(rejected.status, 200);
    assert.equal((await me(referrer.cookie)).points, 10);

    const adminRows = (await request("/api/admin/submissions", { cookie: admin.cookie })).data;
    assert.equal(adminRows.find((r) => r.id === ids[0]).referrer.email, "referrer@example.com");
    assert.equal(adminRows.find((r) => r.id === ids[0]).referralPoints, 5);
    const referrals = (await request("/api/admin/referrals", { cookie: admin.cookie })).data;
    assert.equal(referrals.length, 1);
    assert.equal(referrals[0].code, code);
    assert.equal(referrals[0].referredUsers, 1);
    assert.equal(referrals[0].earnedPoints, 10);
    assert.equal((await request("/api/admin/referrals", { cookie: friend.cookie })).status, 403);
    const adminUsers = (await request("/api/admin/users", { cookie: admin.cookie })).data;
    assert.equal(adminUsers.find((u) => u.email === "referrer@example.com").points, 10);

    // Once the referrer withdraws referral money, that entry can no longer be revoked.
    await User.updateOne({ email: "referrer@example.com" }, { $set: { redeemedPoints: 10 } });
    assert.equal((await request(`/api/admin/submissions/${ids[0]}`, { method: "DELETE", cookie: admin.cookie })).status, 409);
    assert.equal((await request(`/api/admin/submissions/${ids[1]}/reject`, { method: "POST", cookie: admin.cookie, body: {} })).status, 409);
  } finally {
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    try {
      if (mongoose.connection.name === testDb) await mongoose.connection.dropDatabase();
    } finally { await mongoose.disconnect(); }
  }
});
