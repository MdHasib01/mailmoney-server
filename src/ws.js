import { WebSocketServer } from "ws";
import { getAuthenticatedSession } from "./auth.js";
import { config } from "./config.js";

let wss;

export function initWs(server) {
  wss = new WebSocketServer({
    server,
    path: "/ws",
    verifyClient: ({ req, origin }, done) => {
      if (origin && !config.clientOrigins.includes(origin)) return done(false, 403, "Forbidden");
      getAuthenticatedSession(req).then(
        (authenticated) => {
          if (!authenticated) return done(false, 401, "Unauthorized");
          req.sessionExpiresAt = authenticated.session.expiresAt;
          done(true);
        },
        () => done(false, 503, "Service unavailable")
      );
    },
  });

  wss.on("connection", (socket, req) => {
    socket.sessionRequest = req;
    socket.isAlive = true;
    socket.on("pong", () => (socket.isAlive = true));
    socket.send(JSON.stringify({ type: "hello", at: new Date().toISOString() }));
  });

  // Drop dead connections
  const interval = setInterval(() => {
    for (const socket of wss.clients) {
      if (!socket.isAlive || socket.sessionRequest.sessionExpiresAt <= new Date()) {
        socket.terminate();
        continue;
      }
      socket.isAlive = false;
      socket.ping();
    }
  }, 30_000);
  wss.on("close", () => clearInterval(interval));
  return wss;
}

export async function broadcast(type, payload) {
  if (!wss) return;
  const msg = JSON.stringify({ type, payload });
  await Promise.all(Array.from(wss.clients, async (socket) => {
    if (socket.readyState !== socket.OPEN) return;
    try {
      // Check again before sending so logout or session expiry stops live data.
      const authenticated = await getAuthenticatedSession(socket.sessionRequest);
      if (!authenticated) return socket.close(1008, "Login required");
      if (socket.readyState === socket.OPEN) socket.send(msg);
    } catch {
      socket.close(1011, "Session check failed");
    }
  }));
}
