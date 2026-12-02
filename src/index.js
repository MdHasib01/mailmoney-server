import http from "node:http";
import mongoose from "mongoose";
import { config } from "./config.js";
import { app } from "./app.js";
import { User, Session, Submission, Redemption } from "./models.js";
import { initWs } from "./ws.js";
import { startWatchers } from "./mailWatcher.js";

await mongoose.connect(config.mongoUri);
await Promise.all([User.init(), Session.init(), Submission.init(), Redemption.init()]);
console.log("MongoDB connected");
const server = http.createServer(app);
initWs(server);
server.listen(config.port, () => {
  console.log(`API + WebSocket on http://localhost:${config.port}  (ws path: /ws)`);
  startWatchers();
});
