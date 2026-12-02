// One-off diagnostic: list recent messages in each configured inbox so we can
// see exactly what Google's recovery mail looks like (sender, subject, snippet).
// Run:  node --env-file=.env src/peek.js
import { ImapFlow } from "imapflow";
import { simpleParser } from "mailparser";
import { config } from "./config.js";

const BOXES = ["INBOX", "[Gmail]/Spam"];

for (const account of config.accounts) {
  console.log(`\n================ ${account.email} ================`);
  const client = new ImapFlow({
    host: "imap.gmail.com",
    port: 993,
    secure: true,
    auth: { user: account.email, pass: account.appPassword },
    logger: false,
  });
  try {
    await client.connect();
    for (const box of BOXES) {
      let lock;
      try {
        lock = await client.getMailboxLock(box);
      } catch {
        console.log(`  (cannot open ${box})`);
        continue;
      }
      try {
        const since = new Date(Date.now() - 3 * 24 * 60 * 60 * 1000);
        const uids = (await client.search({ since }, { uid: true })) || [];
        const last = uids.slice(-20);
        console.log(`\n  --- ${box}: ${last.length} message(s) in last 3 days ---`);
        if (!last.length) continue;
        for await (const msg of client.fetch(last, { uid: true, envelope: true, source: true }, { uid: true })) {
          const mail = await simpleParser(msg.source);
          const from = mail.from?.value?.[0]?.address || "?";
          const subj = (mail.subject || "(no subject)").slice(0, 80);
          const isGoogle = /google\.com/i.test(from);
          const mark = isGoogle ? ">> GOOGLE " : "          ";
          console.log(`${mark}[${mail.date?.toISOString() || "?"}] ${from}`);
          console.log(`            subj: ${subj}`);
          if (isGoogle) {
            const snippet = (mail.text || "").replace(/\s+/g, " ").trim().slice(0, 240);
            console.log(`            body: ${snippet}`);
          }
        }
      } finally {
        lock.release();
      }
    }
  } catch (err) {
    console.log(`  ERROR: ${err.responseText || err.message}`);
  } finally {
    await client.logout().catch(() => {});
  }
}
process.exit(0);
