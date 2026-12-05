import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import mongoose from "mongoose";
import { app } from "../src/app.js";
import { config } from "../src/config.js";
import { Redemption, Session, Submission, User } from "../src/models.js";
import { hashPassword } from "../src/auth.js";

test("admin can disapprove submissions with an optional reason, and owners can resubmit", async () => {
  const testDb = `otp_reject_test_${Date.now()}_${process.pid}`;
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
    const employee = await request("/api/auth/signup", { method: "POST", body: { name: "Reject Tester", email: "reject@example.com", password: "test-password-123" } });
    const other = await request("/api/auth/signup", { method: "POST", body: { name: "Other", email: "reject-other@example.com", password: "test-password-123" } });
    await User.create({ name: "Reject Admin", email: "reject-admin@example.com", role: "admin", passwordHash: await hashPassword("test-password-123") });
    const admin = await request("/api/auth/login", { method: "POST", body: { email: "reject-admin@example.com", password: "test-password-123" } });
    const me = async () => (await request("/api/auth/me", { cookie: employee.cookie })).data.user;
    const submit = (cookie, password = "first-password") => request("/api/submissions", { method: "POST", cookie, body: { email: "worker@example.com", password } });
    const reject = (id, body, cookie = admin.cookie) => request(`/api/admin/submissions/${id}/reject`, { method: "POST", cookie, body });

    const first = await submit(employee.cookie);
    assert.equal(first.status, 201);
    const id = first.data.submission.id;
    assert.equal((await me()).pendingPoints, 20);

    assert.equal((await reject(id, { reason: "x" }, employee.cookie)).status, 403, "only admins may reject");
    assert.equal((await reject(id, { reason: "x".repeat(301) })).status, 400);
    assert.equal((await reject(id, { reason: { bad: true } })).status, 400);

    // No reason is allowed
    const plain = await reject(id, {});
    assert.equal(plain.status, 200);
    assert.equal(plain.data.submission.status, "rejected");
    assert.equal(plain.data.submission.rejectionReason, "");
    assert.equal((await me()).pendingPoints, 0, "rejected entries are not pending");

    // Approved -> rejected removes the credit, with a reason
    assert.equal((await request(`/api/admin/submissions/${id}/approve`, { method: "POST", cookie: admin.cookie })).status, 200);
    assert.equal((await me()).points, 20);
    const reasoned = await reject(id, { reason: "  ভুল পাসওয়ার্ড  " });
    assert.equal(reasoned.data.submission.rejectionReason, "ভুল পাসওয়ার্ড");
    assert.equal((await me()).points, 0);
    const mine = (await request("/api/me/submissions", { cookie: employee.cookie })).data;
    assert.equal(mine[0].status, "rejected");
    assert.equal(mine[0].rejectionReason, "ভুল পাসওয়ার্ড");

    // Another user still cannot claim the same email; the owner can resubmit and it returns to review
    assert.equal((await submit(other.cookie)).status, 409);
    const again = await submit(employee.cookie, "fixed-password");
    assert.equal(again.status, 201);
    assert.equal(again.data.submission.id, id);
    assert.equal(again.data.submission.status, "pending");
    assert.equal(again.data.submission.rejectionReason, "");
    assert.equal((await me()).pendingPoints, 20);
    assert.equal(await Submission.countDocuments({ email: "worker@example.com" }), 1);
    const adminRow = (await request("/api/admin/submissions", { cookie: admin.cookie })).data.find((row) => row.id === id);
    assert.equal(adminRow.password, "fixed-password");

    // Rejecting an approved entry whose money was withdrawn would make the balance negative
    for (let index = 0; index < 5; index++) {
      const created = await request("/api/submissions", { method: "POST", cookie: employee.cookie, body: { email: `paid-${index}@example.com`, password: "paid-password" } });
      await request(`/api/admin/submissions/${created.data.submission.id}/approve`, { method: "POST", cookie: admin.cookie });
    }
    assert.equal((await request("/api/me/redemptions", { method: "POST", cookie: employee.cookie, body: { points: 100, paymentMethod: "bkash", accountNumber: "01712345678" } })).status, 201);
    const paid = await Submission.findOne({ email: "paid-0@example.com" });
    assert.equal((await reject(paid._id, { reason: "মেইল ডিক্লাইন হয়েছে" })).status, 409);
  } finally {
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    try {
      if (mongoose.connection.name === testDb) await mongoose.connection.dropDatabase();
    } finally { await mongoose.disconnect(); }
  }
});
