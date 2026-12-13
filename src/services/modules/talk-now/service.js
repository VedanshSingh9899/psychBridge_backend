// TalkNow service: join + status + triage.
// PG = truth (devices/cases). Redis (common/live) = routing (free window, queue, presence).
const config = require("../../config");
const db = require("../../common/db");
const live = require("../../common/live");
const { randomNickname } = require("../../common/store");

function isTalkHours(date = new Date()) {
  // Compare in IST (UTC+5:30)
  const ist = new Date(date.getTime() + (5.5 * 60 + date.getTimezoneOffset()) * 60000);
  const h = ist.getHours();
  return h >= config.talkHours.start && h < config.talkHours.end;
}

function nextSlotIso() {
  const now = new Date();
  const ist = new Date(now.getTime() + (5.5 * 60 + now.getTimezoneOffset()) * 60000);
  ist.setHours(config.talkHours.start, 0, 0, 0);
  if (ist <= now) ist.setDate(ist.getDate() + 1);
  return ist.toISOString();
}

function fail(status, message, extra = {}) {
  const e = new Error(message);
  e.status = status;
  Object.assign(e, extra);
  throw e;
}

function etaFor(position, online) {
  return position ? Math.max(1, Math.ceil((position * 9) / online)) : 0; // avg 9m handle
}

async function join({ device_uuid, nickname, lang = "hi", gender_pref = null }) {
  if (!device_uuid) fail(400, "device_uuid required");
  if (!["hi", "en"].includes(lang)) fail(400, "lang must be hi|en");
  if ((await live.queueLen()) >= config.queueCap) {
    fail(429, "queue full", { code: "QUEUE_FULL" });
  }
  // Reserve the free slot up front (SET NX EX 24h); released if PG fails below.
  await live.reserveFree(device_uuid, config.freeWindowSec);

  const client = await db.pool.connect();
  try {
    await client.query("BEGIN");
    let { rows } = await client.query("SELECT * FROM devices WHERE device_uuid = $1", [device_uuid]);
    let dev = rows[0];
    if (!dev) {
      const nick = nickname || randomNickname();
      ({ rows } = await client.query(
        "INSERT INTO devices (device_uuid, nickname, lang, gender_pref, last_free_at) VALUES ($1,$2,$3,$4,now()) RETURNING *",
        [device_uuid, nick, lang, gender_pref]
      ));
      dev = rows[0];
    } else {
      await client.query(
        "UPDATE devices SET nickname=$2, lang=$3, gender_pref=$4, last_free_at=now() WHERE device_uuid=$1",
        [device_uuid, nickname || dev.nickname, lang, gender_pref]
      );
    }
    const nick = nickname || dev.nickname || randomNickname();
    ({ rows } = await client.query(
      "INSERT INTO cases (anon_device_uuid, nickname, lang, gender_pref) VALUES ($1,$2,$3,$4) RETURNING id",
      [device_uuid, nick, lang, gender_pref]
    ));
    await client.query("COMMIT");
    const case_id = rows[0].id;
    await live.queuePush(case_id);
    const position = (await live.queueRank(case_id)) ?? 1;
    const online = (await live.onlineCount()) || 1; // show 1 in dev so UI feels alive
    return {
      case_id, nickname: nick, position,
      online_count: online, eta_min: etaFor(position, online),
      hours_open: isTalkHours(), next_slot: isTalkHours() ? null : nextSlotIso(),
    };
  } catch (e) {
    await client.query("ROLLBACK");
    await live.releaseFree(device_uuid);
    throw e;
  } finally {
    client.release();
  }
}

async function status(case_id) {
  const { rows } = await db.query("SELECT * FROM cases WHERE id = $1", [case_id]);
  const c = rows[0];
  if (!c) fail(404, "case not found");
  const online = (await live.onlineCount()) || 1;
  let position = 0;
  if (c.status === "queued" && c.risk !== "high") {
    position = await live.queueRankOrPush(c.id);
  }
  return {
    case_id: c.id, status: c.status, position,
    online_count: online, eta_min: etaFor(position, online),
    hours_open: isTalkHours(), next_slot: isTalkHours() ? null : nextSlotIso(),
    risk: c.risk, session_id: c.session_id,
    sos: [{ name: "Partner Helpline", phone: "1800-XXX-XXXX" }],
  };
}

// Triage: skippable, never blocks. high -> SOS path, leaves the queue.
async function triage({ case_id, unsafe_self = "skip" }) {
  const { rows } = await db.query("SELECT * FROM cases WHERE id = $1", [case_id]);
  const c = rows[0];
  if (!c) fail(404, "case not found");
  if (unsafe_self === "yes") {
    await db.query("UPDATE cases SET risk='high' WHERE id=$1", [case_id]);
    await live.queueRemove(case_id);
    return { action: "sos", helplines: [{ name: "Partner Helpline", phone: "1800-XXX-XXXX" }], auto_page: true };
  }
  if (unsafe_self === "no") {
    await db.query("UPDATE cases SET risk='low' WHERE id=$1", [case_id]);
  }
  return { action: "queue" };
}

module.exports = { join, status, triage, isTalkHours, nextSlotIso };
