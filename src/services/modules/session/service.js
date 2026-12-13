// Session service: listener accept + chat + end. Postgres-backed, polling in Phase 1 (no sockets yet).
// Redis (common/live) = presence heartbeat + queue removal. PG = truth.
const config = require("../../config");
const db = require("../../common/db");
const live = require("../../common/live");

function fail(status, message) {
  const e = new Error(message);
  e.status = status;
  throw e;
}

async function heartbeat(listener_id) {
  return live.heartbeat(listener_id);
}

async function accept({ case_id, listener_id = "listener-1", channel = "chat" }) {
  const client = await db.pool.connect();
  try {
    await client.query("BEGIN");
    const { rows } = await client.query("SELECT * FROM cases WHERE id = $1 FOR UPDATE", [case_id]);
    const c = rows[0];
    if (!c) fail(404, "case not found");
    if (c.risk === "high") fail(409, "high-risk: use SOS flow, not queue accept");
    await client.query("UPDATE cases SET status='in_talk' WHERE id=$1", [case_id]);
    const s = await client.query(
      "INSERT INTO sessions (case_id, listener_id, channel) VALUES ($1,$2,$3) RETURNING id",
      [case_id, listener_id, channel]
    );
    await client.query("UPDATE cases SET session_id=$2 WHERE id=$1", [case_id, s.rows[0].id]);
    await client.query("COMMIT");
    // PG committed: now route through Redis (heartbeat + leave queue). Log-and-continue
    // on Redis failure so a live-layer blip never fails an accepted chat.
    try {
      await live.heartbeat(listener_id);
      await live.queueRemove(case_id);
    } catch (e) {
      console.error("[redis] accept live update failed:", e.message);
    }
    return {
      session_id: s.rows[0].id, alias: c.nickname, lang: c.lang, risk: c.risk,
      wrap_at_min: config.sessionWrapMin, close_at_min: config.sessionMaxMin,
    };
  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}

async function sendMessage(session_id, { sender, body }) {
  const s = await db.query("SELECT id FROM sessions WHERE id = $1", [session_id]);
  if (!s.rows[0]) fail(404, "session not found");
  if (!["seeker", "listener"].includes(sender)) fail(400, "sender must be seeker|listener");
  if (!body || !String(body).trim()) fail(400, "empty body");
  const { rows } = await db.query(
    `INSERT INTO messages (session_id, sender, body_encrypted)
     VALUES ($1,$2,$3)
     RETURNING id, sender, body_encrypted AS body, created_at, expires_at`,
    [session_id, sender, String(body).slice(0, 2000)]
  );
  return rows[0];
}

async function getMessages(session_id) {
  const { rows } = await db.query(
    `SELECT id, sender, body_encrypted AS body, created_at, expires_at FROM messages
     WHERE session_id = $1 AND expires_at > now() ORDER BY created_at`,
    [session_id]
  );
  return rows;
}

async function endSession(session_id, { helped_vote = null } = {}) {
  const s = await db.query("SELECT * FROM sessions WHERE id = $1", [session_id]);
  if (!s.rows[0]) fail(404, "session not found");
  const { rows } = await db.query(
    `UPDATE sessions SET ended_at = now(),
       duration_sec = FLOOR(EXTRACT(EPOCH FROM (now() - started_at))),
       helped_vote = COALESCE($2, helped_vote)
     WHERE id = $1 RETURNING duration_sec, helped_vote`,
    [session_id, helped_vote]
  );
  await db.query("UPDATE cases SET status='post_help' WHERE id = $1", [s.rows[0].case_id]);
  // Phase 1 post-help offers (optional, never forced): reminder / account / rebook — client shows cards.
  return {
    session_id, duration_sec: rows[0].duration_sec, helped_vote: rows[0].helped_vote,
    next: ["reminder_optional", "create_account_optional", "book_again_optional"],
  };
}

module.exports = { heartbeat, accept, sendMessage, getMessages, endSession };
