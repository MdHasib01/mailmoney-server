import test from "node:test";
import assert from "node:assert/strict";
import mongoose from "mongoose";
import { once } from "node:events";
import WebSocket from "ws";
import { app } from "../src/app.js";
import { config } from "../src/config.js";
import { User, Submission, Session } from "../src/models.js";
import { hashPassword, verifyPassword, tokenHash } from "../src/auth.js";
import { encrypt } from "../src/crypto.js";
import { initWs, broadcast } from "../src/ws.js";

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
  let wss;
  const sockets = new Set();
  try {
    await mongoose.connect(config.mongoUri, { dbName: testDb, serverSelectionTimeoutMS: 10000 });
    await Promise.all([User.init(), Submission.init(), Session.init()]);
    server = app.listen(0, "127.0.0.1");
    wss = initWs(server);
    await once(server, "listening");
    const base = `http://127.0.0.1:${server.address().port}`;
    function connectSocket(cookie, origin = config.clientOrigins[0]) {
      return new Promise((resolve, reject) => {
        const socket = new WebSocket(base.replace(/^http/, "ws") + "/ws", {
          headers: { origin, ...(cookie ? { cookie } : {}) },
          handshakeTimeout: 5000,
        });
        sockets.add(socket);
        socket.on("error", reject);
        socket.once("open", () => resolve({ status: 101, socket }));
        socket.once("unexpected-response", (_req, res) => {
          res.resume();
          resolve({ status: res.statusCode });
          socket.terminate();
        });
      });
    }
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
    assert.equal((await request("/api/config")).status, 401);
    assert.equal((await request("/api/otps")).status, 401);
    assert.equal((await request("/api/me/submissions")).status, 401);
    assert.equal((await connectSocket()).status, 401);
    assert.equal((await connectSocket("mailmoney_session=invalid")).status, 401);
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
    const recovery = await request("/api/config", { cookie });
    assert.equal(recovery.status, 200);
    assert.ok(Array.isArray(recovery.data.inboxes));
    assert.equal((await request("/api/otps", { cookie })).status, 200);
    assert.equal((await connectSocket(cookie, "https://untrusted.example")).status, 403);
    const connected = await connectSocket(cookie);
    assert.equal(connected.status, 101);
    const liveSocket = connected.socket;
    // Ignore connection greetings and wait for an OTP payload.
    const liveMessages = [];
    liveSocket.on("message", (raw) => liveMessages.push(JSON.parse(raw)));
    const nextOtp = new Promise((resolve) => {
      const onMessage = (raw) => {
        const message = JSON.parse(raw);
        if (message.type === "otp") {
          liveSocket.off("message", onMessage);
          resolve(message);
        }
      };
      liveSocket.on("message", onMessage);
    });
    await broadcast("otp", { id: "test-otp", code: "123456" });
    assert.equal((await nextOtp).payload.code, "123456");

    assert.equal((await submission(cookie, "bad-email")).status, 400);
    assert.equal((await submission(cookie, "account@example.com", { recoveryEmail: "not-configured@example.com" })).status, 400);
    const races = await Promise.all([submission(cookie, " Account@Example.com ", { pointsAwarded: 1000, status: "approved", approvedAt: new Date().toISOString() }), submission(cookie, "account@example.com")]);
    assert.deepEqual(races.map((r) => r.status).sort(), [201, 409]);
    assert.equal(races.find((r) => r.status === 201).data.submission.status, "pending");
    assert.equal(races.find((r) => r.status === 201).data.pointsAwarded, 0);
    assert.equal((await request("/api/auth/me", { cookie })).data.user.points, 0);
    assert.equal((await request("/api/auth/me", { cookie })).data.user.pendingPoints, 20);
    assert.equal((await submission(cookie, "second@example.com")).status, 201);
    const history = await request("/api/me/submissions", { cookie });
    assert.equal(history.data.length, 2);
    assert.equal(history.data[0].pointsAwarded, 0);
    assert.equal(history.data[0].pendingPoints, 20);
    assert.equal(history.data[0].status, "pending");
    assert.equal("passwordEnc" in history.data[0], false);
    assert.equal("password" in history.data[0], false);
    assert.equal((await request("/api/auth/me", { cookie })).data.user.points, 0);
    assert.equal((await request("/api/auth/me", { cookie })).data.user.pendingPoints, 40);

    const other = await signup("other@example.com");
    assert.deepEqual((await request("/api/me/submissions", { cookie: other.cookie })).data, []);
    assert.equal((await submission(other.cookie, "account@example.com")).status, 409);
    assert.equal((await request("/api/admin/users", { cookie: other.cookie })).status, 403);
    assert.equal((await request("/api/admin/submissions", { cookie: other.cookie })).status, 403);
    const approvalPath = `/api/admin/submissions/${history.data[0].id}/approve`;
    assert.equal((await request(approvalPath, { method: "POST" })).status, 401);
    assert.equal((await request(approvalPath, { method: "POST", cookie })).status, 403);
    assert.equal((await request(approvalPath, { method: "POST", cookie: other.cookie })).status, 403);
    assert.equal((await request(`/api/admin/submissions/${history.data[0].id}`, { method: "DELETE", cookie: other.cookie })).status, 403);
    assert.equal((await request("/api/auth/logout", { method: "POST", cookie, origin: "https://untrusted.example" })).status, 403);

    await User.create({ name: "Test Admin", email: "admin@example.com", passwordHash: await hashPassword("test-password-123"), role: "admin" });
    const admin = await login("admin@example.com");
    const users = await request("/api/admin/users", { cookie: admin.cookie });
    assert.equal(users.status, 200);
    assert.equal(users.data.length, 3);
    assert.equal(users.data.find((u) => u.id === first.data.user.id).points, 0);
    assert.equal(users.data.find((u) => u.id === first.data.user.id).pendingPoints, 40);
    assert.equal(users.data.some((u) => "passwordHash" in u), false);
    assert.equal((await request("/api/admin/submissions/invalid/approve", { method: "POST", cookie: admin.cookie })).status, 400);
    assert.equal((await request(`/api/admin/submissions/${new mongoose.Types.ObjectId()}/approve`, { method: "POST", cookie: admin.cookie })).status, 404);
    const approvals = await Promise.all([
      request(approvalPath, { method: "POST", cookie: admin.cookie }),
      request(approvalPath, { method: "POST", cookie: admin.cookie }),
    ]);
    assert.ok(approvals.every((r) => r.status === 200 && r.data.submission.pointsAwarded === 20));
    const approvedDoc = await Submission.findById(history.data[0].id).lean();
    assert.equal(String(approvedDoc.approvedBy), admin.data.user.id);
    assert.ok(approvedDoc.approvedAt);
    assert.equal((await request("/api/auth/me", { cookie })).data.user.points, 20);
    assert.equal((await request("/api/auth/me", { cookie })).data.user.pendingPoints, 20);
    const approvedHistory = await request("/api/me/submissions", { cookie });
    assert.equal(approvedHistory.data.find((row) => row.id === history.data[0].id).status, "approved");
    await request(approvalPath, { method: "POST", cookie: admin.cookie });
    assert.equal((await Submission.findById(history.data[0].id).lean()).approvedAt.toISOString(), approvedDoc.approvedAt.toISOString());
    assert.equal((await request("/api/auth/me", { cookie })).data.user.points, 20);
    await request(`/api/admin/submissions/${history.data[1].id}/approve`, { method: "POST", cookie: admin.cookie });
    assert.equal((await request("/api/auth/me", { cookie })).data.user.points, 40);
    assert.equal((await request("/api/auth/me", { cookie })).data.user.pendingPoints, 0);
    const updatedUsers = await request("/api/admin/users", { cookie: admin.cookie });
    assert.equal(updatedUsers.data.find((u) => u.id === first.data.user.id).points, 40);
    assert.equal(updatedUsers.data.find((u) => u.id === first.data.user.id).pendingPoints, 0);

    // A previously credited entry without an approval must also wait for review.
    const oldEntry = await Submission.collection.insertOne({ userId: new mongoose.Types.ObjectId(first.data.user.id), name: "Old", email: "old@example.com", passwordEnc: encrypt("old-password"), pointsAwarded: 25, createdAt: new Date() });
    assert.equal((await request("/api/auth/me", { cookie })).data.user.points, 40);
    assert.equal((await request("/api/auth/me", { cookie })).data.user.pendingPoints, 20);
    const oldHistory = (await request("/api/me/submissions", { cookie })).data.find((row) => row.email === "old@example.com");
    assert.equal(oldHistory.status, "pending");
    assert.equal(oldHistory.pointsAwarded, 0);
    await request(`/api/admin/submissions/${oldEntry.insertedId}`, { method: "DELETE", cookie: admin.cookie });
    await Submission.create({ name: "Legacy", email: "legacy@example.com", passwordEnc: encrypt("legacy-password") });
    const all = await request("/api/admin/submissions", { cookie: admin.cookie });
    assert.equal(all.data.length, 3);
    assert.equal(all.data.find((r) => r.email === "legacy@example.com").password, "legacy-password");
    assert.equal((await request(`/api/admin/submissions/${all.data.find((r) => r.email === "legacy@example.com").id}/approve`, { method: "POST", cookie: admin.cookie })).status, 400);
    assert.equal((await request("/api/me/submissions", { cookie })).data.length, 2);
    assert.equal((await request(`/api/admin/submissions/${history.data[0].id}`, { method: "DELETE", cookie: admin.cookie })).status, 200);
    assert.equal((await request("/api/auth/me", { cookie })).data.user.points, 20);
    assert.equal((await request("/api/auth/logout", { method: "POST", cookie })).status, 200);
    assert.equal((await request("/api/auth/me", { cookie })).status, 401);
    assert.equal((await request("/api/config", { cookie })).status, 401);
    assert.equal((await request("/api/otps", { cookie })).status, 401);
    assert.equal((await request("/api/me/submissions", { cookie })).status, 401);
    assert.equal((await connectSocket(cookie)).status, 401);
    const closed = once(liveSocket, "close");
    await broadcast("otp", { id: "after-logout", code: "654321" });
    assert.equal((await closed)[0], 1008);
    assert.equal(liveMessages.some((message) => message.payload?.id === "after-logout"), false);
    await Session.updateMany({ userId: other.data.user.id }, { expiresAt: new Date(0) });
    assert.equal((await request("/api/auth/me", { cookie: other.cookie })).status, 401);
    assert.equal((await request("/api/config", { cookie: other.cookie })).status, 401);
    assert.equal((await request("/api/otps", { cookie: other.cookie })).status, 401);
    assert.equal((await connectSocket(other.cookie)).status, 401);
  } finally {
    for (const socket of sockets) socket.terminate();
    if (wss) {
      for (const socket of wss.clients) socket.terminate();
      await new Promise((resolve) => wss.close(resolve));
    }
    if (server) { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
    // Never drop the configured app database: only this uniquely named test database.
    if (mongoose.connection.name === testDb) await mongoose.connection.dropDatabase();
    await mongoose.disconnect();
  }
});
