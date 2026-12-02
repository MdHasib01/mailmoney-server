import { WebSocketServer } from "ws";

let wss;

export function initWs(server) {
  wss = new WebSocketServer({ server, path: "/ws" });

  wss.on("connection", (socket) => {
    socket.isAlive = true;
    socket.on("pong", () => (socket.isAlive = true));
    socket.send(JSON.stringify({ type: "hello", at: new Date().toISOString() }));
  });

  // Drop dead connections
  const interval = setInterval(() => {
    for (const socket of wss.clients) {
      if (!socket.isAlive) {
        socket.terminate();
        continue;
      }
      socket.isAlive = false;
      socket.ping();
    }
  }, 30_000);
  wss.on("close", () => clearInterval(interval));
}

export function broadcast(type, payload) {
  if (!wss) return;
  const msg = JSON.stringify({ type, payload });
  for (const socket of wss.clients) {
    if (socket.readyState === socket.OPEN) socket.send(msg);
  }
}
