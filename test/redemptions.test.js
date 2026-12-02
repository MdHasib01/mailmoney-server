import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import mongoose from "mongoose";
import { app } from "../src/app.js";
import { config } from "../src/config.js";
import { Redemption, Session, Submission, User } from "../src/models.js";
import { hashPassword } from "../src/auth.js";
import { encrypt } from "../src/crypto.js";
import { redeemPoints } from "../src/redemptions.js";

test("redemptions enforce minimum, ownership, atomic balances, refunds and admin review", async () => {
  const testDb = `otp_redeem_test_${Date.now()}_${process.pid}`;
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
    const signup = (email) => request("/api/auth/signup", { method: "POST", body: { name: "Wallet Tester", email, password: "test-password-123" } });
    const employee = await signup("wallet@example.com");
    const other = await signup("private@example.com");
    const cookie = employee.cookie;
    const redeem = (points, extra = {}) => request("/api/me/redemptions", { method: "POST", cookie, body: { points, paymentMethod: "bkash", accountNumber: "01712345678", ...extra } });
    const balance = async () => (await request("/api/auth/me", { cookie })).data.user;
    assert.equal((await request("/api/me/redemptions")).status, 401);
    assert.equal((await request("/api/me/redemptions", { method: "POST", body: { points: 100 } })).status, 401);
    for (const amount of [0, -100, 99, 100.5, "100", null, Number.MAX_SAFE_INTEGER + 1]) {
      assert.equal((await redeem(amount)).status, 400);
    }
    assert.equal((await redeem(100, { note: { invalid: true } })).status, 400);
    assert.equal((await redeem(100, { note: "x".repeat(501) })).status, 400);
    const owner = new mongoose.Types.ObjectId(employee.data.user.id);
    const submissions = await Submission.create(Array.from({ length: 4 }, (_, index) => ({
      userId: owner, email: `wallet-${index}@example.com`, passwordEnc: encrypt("fixture-password"), status: "pending",
    })));
    assert.equal((await balance()).pendingPoints, 100);
    assert.equal((await redeem(100)).status, 400, "pending points cannot be redeemed");
    await User.create({ name: "Wallet Admin", email: "wallet-admin@example.com", role: "admin", passwordHash: await hashPassword("test-password-123") });
    const admin = await request("/api/auth/login", { method: "POST", body: { email: "wallet-admin@example.com", password: "test-password-123" } });
    for (const submission of submissions) {
      assert.equal((await request(`/api/admin/submissions/${submission._id}/approve`, { method: "POST", cookie: admin.cookie })).status, 200);
    }
    assert.equal((await balance()).points, 100);
    for (const extra of [
      { paymentMethod: undefined }, { paymentMethod: "bank" },
      { accountNumber: undefined }, { accountNumber: 1712345678 },
      { accountNumber: "0171234567" }, { accountNumber: "017123456789" },
      { accountNumber: "02712345678" }, { accountNumber: "0171234567x" },
    ]) {
      const details = { paymentMethod: "bkash", accountNumber: "01712345678", ...extra };
      await assert.rejects(() => redeemPoints(owner, 100, "", details.paymentMethod, details.accountNumber), { status: 400 });
    }
    assert.equal((await redeem(100, { paymentMethod: "bank" })).status, 400);
    assert.equal((await redeem(100, { accountNumber: "0171234567x" })).status, 400);
    assert.equal((await balance()).points, 100, "invalid payout details must not reserve money");
    const races = await Promise.all([redeem(100, { note: "  private note  ", status: "completed" }), redeem(100, { note: "  private note  " })]);
    assert.deepEqual(races.map((result) => result.status).sort(), [201, 400]);
    const result = races.find((entry) => entry.status === 201);
    const id = result.data.redemption.id;
    assert.equal(result.data.redemption.status, "pending");
    assert.equal(result.data.redemption.note, "private note");
    assert.equal(result.data.redemption.paymentMethod, "bkash");
    assert.equal(result.data.redemption.accountNumber, "01712345678");
    assert.equal(result.data.user.points, 0);
    assert.equal(result.data.user.redeemedPoints, 100);
    assert.equal((await balance()).earnedPoints, 100);
    assert.equal((await redeem(100)).status, 400);
    assert.equal(await Redemption.countDocuments({ userId: owner }), 1);
    assert.deepEqual((await request("/api/me/redemptions", { cookie: other.cookie })).data, []);
    const privateHistory = (await request("/api/me/redemptions", { cookie })).data;
    assert.equal(privateHistory.length, 1);
    assert.equal(privateHistory[0].accountNumber, "01712345678");
    assert.equal((await request("/api/admin/redemptions", { cookie })).status, 403);
    const review = (status, sessionCookie = admin.cookie, redemptionId = id) => request(`/api/admin/redemptions/${redemptionId}/review`, { method: "POST", cookie: sessionCookie, body: { status } });
    assert.equal((await review("rejected", other.cookie)).status, 403);
    assert.equal((await review("invalid")).status, 400);
    assert.equal((await review("rejected", admin.cookie, "invalid")).status, 400);
    assert.equal((await review("rejected", admin.cookie, new mongoose.Types.ObjectId())).status, 404);
    assert.equal((await request(`/api/admin/submissions/${submissions[0]._id}`, { method: "DELETE", cookie: admin.cookie })).status, 409);
    const refunds = await Promise.all([review("rejected"), review("rejected")]);
    assert.ok(refunds.every((entry) => entry.status === 200));
    assert.equal((await balance()).points, 100, "duplicate rejection refunds only once");
    assert.equal((await balance()).redeemedPoints, 0);
    const second = await redeem(100);
    assert.equal(second.status, 201, "exactly 100 points can be redeemed");
    const completed = await Promise.all([
      review("completed", admin.cookie, second.data.redemption.id),
      review("completed", admin.cookie, second.data.redemption.id),
    ]);
    assert.ok(completed.every((entry) => entry.status === 200));
    assert.equal((await review("rejected", admin.cookie, second.data.redemption.id)).status, 409);
    assert.equal((await balance()).points, 0);
    const adminUsers = (await request("/api/admin/users", { cookie: admin.cookie })).data;
    assert.equal(adminUsers.find((user) => user.id === employee.data.user.id).points, 0);
    const adminHistory = await request("/api/admin/redemptions", { cookie: admin.cookie });
    assert.equal(adminHistory.data.length, 2);
    assert.equal(adminHistory.data[0].email, "wallet@example.com");
    assert.equal(adminHistory.data[0].paymentMethod, "bkash");
    assert.equal(adminHistory.data[0].accountNumber, "01712345678");
    assert.equal("passwordHash" in adminHistory.data[0], false);
    // Deleting an approved submission and spending its points must serialize too.
    const otherOwner = new mongoose.Types.ObjectId(other.data.user.id);
    const otherSubmissions = await Submission.create(Array.from({ length: 5 }, (_, index) => ({
      userId: otherOwner, email: `delete-race-${index}@example.com`, passwordEnc: encrypt("fixture-password"),
      status: "approved", pointsAwarded: 25,
    })));
    const [spend, deletion] = await Promise.all([
      request("/api/me/redemptions", { method: "POST", cookie: other.cookie, body: { points: 125, paymentMethod: "bkash", accountNumber: "01812345678" } }),
      request(`/api/admin/submissions/${otherSubmissions[0]._id}`, { method: "DELETE", cookie: admin.cookie }),
    ]);
    assert.ok((spend.status === 201 && deletion.status === 409) || (spend.status === 400 && deletion.status === 200));
    const otherBalance = (await request("/api/auth/me", { cookie: other.cookie })).data.user;
    assert.ok(otherBalance.points >= 0);
    assert.equal(otherBalance.points, spend.status === 201 ? 0 : 100);
  } finally {
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    try {
      if (mongoose.connection.name === testDb) await mongoose.connection.dropDatabase();
    } finally { await mongoose.disconnect(); }
  }
});
