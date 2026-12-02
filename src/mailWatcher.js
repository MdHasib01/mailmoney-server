import { ImapFlow } from "imapflow";
import { simpleParser } from "mailparser";
import { config } from "./config.js";
import { Otp } from "./models.js";
import { broadcast } from "./ws.js";
import { extractOtp, isAllowedSender } from "./otpParser.js";

/** Public status per inbox, shown on the landing page */
export const watcherStatus = new Map(); // email -> { state, lastSync, error }

function setStatus(email, patch) {
  const next = { ...(watcherStatus.get(email) || {}), ...patch };
  watcherStatus.set(email, next);
  broadcast("status", { email, ...next });
}

export function toPublicOtp(doc) {
  return {
    id: String(doc._id),
    recoveryEmail: doc.recoveryEmail,
    code: doc.code,
    forAccount: doc.forAccount,
    receivedAt: doc.receivedAt,
  };
}

class InboxWatcher {
  constructor(account) {
    this.account = account;
    this.lastUid = 0;
    this.syncing = null;
    this.retryMs = 5_000;
    this.pollTimer = null;
  }

  async start() {
    setStatus(this.account.email, { state: "connecting", error: null });
    this.client = new ImapFlow({
      host: "imap.gmail.com",
      port: 993,
      secure: true,
      auth: { user: this.account.email, pass: this.account.appPassword },
      logger: false,
    });

    this.client.on("error", (err) => {
      console.error(`[imap ${this.account.email}] error:`, err.message);
    });
    this.client.on("close", () => this.scheduleReconnect("connection closed"));
    // Fired (via IDLE) the moment a new mail arrives
    this.client.on("exists", () => this.sync());

    try {
      await this.client.connect();
      await this.client.mailboxOpen("INBOX");
      this.retryMs = 5_000;
      setStatus(this.account.email, { state: "live", error: null });
      console.log(`[imap ${this.account.email}] connected, watching INBOX`);
      await this.sync();
      // Safety-net poll in case IDLE silently drops
      clearInterval(this.pollTimer);
      this.pollTimer = setInterval(() => this.sync(), 60_000);
    } catch (err) {
      this.scheduleReconnect(err.responseText || err.message);
    }
  }

  scheduleReconnect(reason) {
    if (this.reconnecting) return;
    this.reconnecting = true;
    clearInterval(this.pollTimer);
    setStatus(this.account.email, { state: "offline", error: reason });
    console.warn(`[imap ${this.account.email}] ${reason}; retrying in ${this.retryMs / 1000}s`);
    setTimeout(() => {
      this.reconnecting = false;
      const old = this.client;
      if (old) {
        old.removeAllListeners();
        old.on("error", () => {}); // swallow late errors from the dead connection
        try {
          old.close();
        } catch {}
      }
      this.start();
    }, this.retryMs);
    this.retryMs = Math.min(this.retryMs * 2, 5 * 60_000);
  }

  /** Serialised: never run two syncs at once */
  sync() {
    if (this.syncing) return this.syncing;
    this.syncing = this._sync()
      .catch((err) => console.error(`[imap ${this.account.email}] sync failed:`, err.message))
      .finally(() => (this.syncing = null));
    return this.syncing;
  }

  async _sync() {
    if (!this.client?.usable) return;
    const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
    // Fetch all recent mail and let the parser decide — the sender check and the
    // verification/code gates live in one place (otpParser), so nothing is filtered here.
    const uids = (await this.client.search({ since }, { uid: true })) || [];
    const fresh = uids.filter((u) => u > this.lastUid);
    if (fresh.length) {
      for await (const msg of this.client.fetch(fresh, { uid: true, source: true }, { uid: true })) {
        this.lastUid = Math.max(this.lastUid, msg.uid);
        await this.handleMessage(msg);
      }
    }
    setStatus(this.account.email, { state: "live", lastSync: new Date().toISOString(), error: null });
  }

  async handleMessage(msg) {
    const mail = await simpleParser(msg.source);
    const from = mail.from?.value?.[0]?.address;
    const subject = mail.subject || "";

    if (!isAllowedSender(from)) {
      if (config.debugMail) console.log(`[skip:sender] ${this.account.email} <- ${from} | ${subject}`);
      return;
    }

    const found = extractOtp({ subject, text: mail.text || "", recoveryEmail: this.account.email });
    if (!found) {
      if (config.debugMail) console.log(`[skip:no-code] ${this.account.email} <- ${from} | ${subject}`);
      return;
    }

    const messageId = mail.messageId || `${this.account.email}:${msg.uid}`;
    const res = await Otp.updateOne(
      { messageId },
      {
        $setOnInsert: {
          recoveryEmail: this.account.email,
          code: found.code,
          forAccount: found.forAccount,
          subject: mail.subject || "",
          messageId,
          receivedAt: mail.date || new Date(),
        },
      },
      { upsert: true }
    );

    if (res.upsertedCount) {
      const doc = await Otp.findOne({ messageId }).lean();
      console.log(`[otp] ${this.account.email} <- ${found.code} (for ${found.forAccount || "?"})`);
      broadcast("otp", toPublicOtp(doc));
    }
  }
}

export function startWatchers() {
  for (const account of config.accounts) {
    new InboxWatcher(account).start();
  }
}
