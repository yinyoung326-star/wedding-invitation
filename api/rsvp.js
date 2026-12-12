/**
 * 모바일 청첩장 참석 의사(RSVP) API
 *
 *   GET    /api/rsvp  → { ok, entries: [...], summary: {...} }
 *   POST   /api/rsvp  → { side, attending, name, guests, meal, phone?, note? }
 *                       → { ok, entry, entries, summary }
 *   DELETE /api/rsvp  → { id } → { ok, entries, summary }
 *
 * 하객이 전달한 참석 의사는 Vercel Blob(비공개 저장소)의 rsvp/entries.json 한 곳에 모아 둡니다.
 * 방명록(guestbook.js)과 같은 방식으로, 저장 후 다시 읽어 실제 반영을 확인합니다.
 */

const crypto = require("node:crypto");
const { put, get } = require("@vercel/blob");

const ENTRY_PATH = "rsvp/entries.json";
const MAX_ENTRIES = 1000;
const NAME_MAX = 20;
const PHONE_MAX = 20;
const NOTE_MAX = 100;
const GUESTS_MAX = 10;
const SIDES = ["groom", "bride"];
const ATTENDING = ["yes", "no"];
const MEALS = ["yes", "no", "undecided"];
/* 예식장 와이파이처럼 여러 하객이 같은 IP를 쓰는 경우가 있어,
   아주 짧은 간격은 막지 않고 1분에 8건까지만 받습니다. */
const RATE_WINDOW_MS = 60 * 1000;
const RATE_MAX = 8;
const recentPosts = new Map();

function isRateLimited(ip) {
  const now = Date.now();
  const record = recentPosts.get(ip);
  if (!record || now - record.start >= RATE_WINDOW_MS) {
    if (recentPosts.size > 2000) recentPosts.clear();
    recentPosts.set(ip, { start: now, count: 1 });
    return false;
  }
  record.count += 1;
  return record.count > RATE_MAX;
}

function send(res, status, body) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.end(JSON.stringify(body));
}

function fail(res, status, message) {
  send(res, status, { ok: false, error: message });
}

/** 제어문자를 걷어내고 길이를 맞춘 뒤 저장할 문자열로 만듭니다. */
function cleanText(value, max, options) {
  const multiline = !!(options && options.multiline);
  if (typeof value !== "string") return "";
  let text = value.replace(/\r\n?/g, "\n");
  text = multiline
    ? text.replace(/[\u0000-\u0009\u000B-\u001F\u007F]/g, "")
    : text.replace(/[\u0000-\u001F\u007F]+/g, " ");
  if (multiline) text = text.replace(/\n{3,}/g, "\n\n");
  text = text.replace(/[ \t]{2,}/g, " ").trim();
  const chars = Array.from(text);
  if (chars.length > max) text = chars.slice(0, max).join("").trim();
  return text;
}

function toGuests(value) {
  if (typeof value === "number" && Number.isFinite(value)) return Math.trunc(value);
  if (typeof value === "string" && /^[0-9]{1,2}$/.test(value.trim())) return Number(value.trim());
  return NaN;
}

async function readBody(req) {
  if (req.body && typeof req.body === "object" && !Buffer.isBuffer(req.body)) return req.body;
  if (typeof req.body === "string") {
    try {
      return JSON.parse(req.body);
    } catch (err) {
      return {};
    }
  }
  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 20000) return {};
  }
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch (err) {
    return {};
  }
}

/** 저장된 참석 의사를 읽습니다. 없으면 빈 목록. */
async function readEntries() {
  const result = await get(ENTRY_PATH, { access: "private", useCache: false });
  if (!result || result.statusCode === 304 || !result.stream) return { entries: [] };

  let text = "";
  try {
    text = await new Response(result.stream).text();
  } catch (err) {
    const decoder = new TextDecoder();
    for await (const chunk of result.stream) {
      text += typeof chunk === "string" ? chunk : decoder.decode(chunk, { stream: true });
    }
    text += decoder.decode();
  }

  let entries = [];
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) entries = parsed;
    else if (parsed && Array.isArray(parsed.entries)) entries = parsed.entries;
  } catch (err) {
    entries = [];
  }
  return { entries: entries.filter((e) => e && typeof e.id === "string") };
}

async function writeEntries(entries) {
  return put(
    ENTRY_PATH,
    JSON.stringify({ updatedAt: new Date().toISOString(), entries }),
    {
      access: "private",
      addRandomSuffix: false,
      allowOverwrite: true,
      cacheControlMaxAge: 60,
      contentType: "application/json"
    }
  );
}

/**
 * 참석 의사를 읽어 mutator 로 고친 뒤 저장하고, 저장이 실제로 반영됐는지 다시 읽어 확인합니다.
 * mutator(entries) -> { next: 배열|null, result: 'ok'|'full'|'missing' }
 * isDone(저장 후 목록) -> 반영 여부
 */
async function updateEntries(mutator, isDone) {
  let fallback = null;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const { entries } = await readEntries();
    const outcome = mutator(entries.slice());
    if (!outcome || !outcome.next) return { entries, result: outcome ? outcome.result : "ok" };

    await writeEntries(outcome.next);
    fallback = { entries: outcome.next, result: outcome.result || "ok" };
    if (!isDone) return fallback;

    const after = await readEntries();
    if (isDone(after.entries)) return { entries: after.entries, result: fallback.result };
  }
  // 읽기가 잠시 늦게 따라오는 경우가 있어, 저장에 성공했으면 쓴 내용을 그대로 돌려줍니다.
  return fallback;
}

function publicEntry(entry) {
  return {
    id: entry.id,
    side: entry.side,
    attending: entry.attending,
    name: entry.name,
    guests: entry.guests,
    meal: entry.meal,
    phone: entry.phone || "",
    note: entry.note || "",
    createdAt: entry.createdAt
  };
}

function sortNewest(list) {
  return list
    .slice()
    .sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")));
}

/** 신랑·신부가 한눈에 보는 집계 */
function summarize(entries) {
  const summary = {
    total: entries.length,
    attendingCount: 0,
    notAttendingCount: 0,
    guests: 0,
    groomGuests: 0,
    brideGuests: 0,
    mealGuests: 0,
    mealUndecidedGuests: 0
  };
  entries.forEach((entry) => {
    if (entry.attending === "yes") {
      const count = Number.isFinite(entry.guests) ? entry.guests : 0;
      summary.attendingCount += 1;
      summary.guests += count;
      if (entry.side === "groom") summary.groomGuests += count;
      else summary.brideGuests += count;
      if (entry.meal === "yes") summary.mealGuests += count;
      else if (entry.meal === "undecided") summary.mealUndecidedGuests += count;
    } else {
      summary.notAttendingCount += 1;
    }
  });
  return summary;
}

function snapshot(entries) {
  const list = sortNewest(entries).map(publicEntry);
  return { entries: list, summary: summarize(list) };
}

module.exports = async function handler(req, res) {
  if (req.method === "OPTIONS") {
    res.statusCode = 204;
    res.setHeader("Allow", "GET, POST, DELETE, OPTIONS");
    res.end();
    return;
  }

  try {
    if (req.method === "GET") {
      const { entries } = await readEntries();
      send(res, 200, Object.assign({ ok: true }, snapshot(entries)));
      return;
    }

    if (req.method === "POST") {
      const body = await readBody(req);
      const side = typeof body.side === "string" ? body.side.trim() : "";
      const attending = typeof body.attending === "string" ? body.attending.trim() : "";
      const name = cleanText(body.name, NAME_MAX);
      const phone = cleanText(body.phone, PHONE_MAX);
      const note = cleanText(body.note, NOTE_MAX, { multiline: true });
      const mealInput = typeof body.meal === "string" ? body.meal.trim() : "";

      if (!SIDES.includes(side)) return fail(res, 400, "신랑측인지 신부측인지 골라 주세요.");
      if (!ATTENDING.includes(attending)) return fail(res, 400, "참석 여부를 골라 주세요.");
      if (!name) return fail(res, 400, "성함을 적어 주세요.");

      let guests = 0;
      if (attending === "yes") {
        guests = toGuests(body.guests);
        if (!Number.isInteger(guests) || guests < 1 || guests > GUESTS_MAX) {
          return fail(res, 400, "동행 인원은 본인 포함 1~10명으로 알려 주세요.");
        }
      }

      let meal = MEALS.includes(mealInput) ? mealInput : "undecided";
      if (attending === "no") meal = "no";

      const ip = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || "unknown";
      if (isRateLimited(ip)) {
        return fail(res, 429, "잠시 뒤에 다시 전해 주세요.");
      }

      const entry = {
        id: crypto.randomUUID(),
        side,
        attending,
        name,
        guests,
        meal,
        phone,
        note,
        createdAt: new Date().toISOString()
      };

      const { entries, result } = await updateEntries(
        (list) => {
          if (list.some((item) => item.id === entry.id)) return { next: list, result: "ok" };
          if (list.length >= MAX_ENTRIES) return { next: null, result: "full" };
          list.push(entry);
          return { next: list, result: "ok" };
        },
        (after) => after.some((item) => item.id === entry.id)
      );

      if (result === "full") return fail(res, 400, "참석 의사를 더 받을 수 없어요. 신랑·신부에게 알려 주세요.");

      send(res, 200, Object.assign({ ok: true, entry: publicEntry(entry) }, snapshot(entries)));
      return;
    }

    if (req.method === "DELETE") {
      const body = await readBody(req);
      const id = typeof body.id === "string" ? body.id.trim() : "";
      if (!id) return fail(res, 400, "지울 응답을 찾지 못했어요.");

      const { entries, result } = await updateEntries(
        (list) => {
          const index = list.findIndex((item) => item.id === id);
          if (index < 0) return { next: null, result: "missing" };
          list.splice(index, 1);
          return { next: list, result: "ok" };
        },
        (after) => !after.some((item) => item.id === id)
      );

      if (result === "missing") return fail(res, 404, "이미 지워진 응답이에요.");

      send(res, 200, Object.assign({ ok: true }, snapshot(entries)));
      return;
    }

    res.setHeader("Allow", "GET, POST, DELETE, OPTIONS");
    fail(res, 405, "허용되지 않은 요청이에요.");
  } catch (err) {
    console.error("[rsvp]", err);
    fail(res, 500, "잠시 문제가 생겼어요. 다시 시도해 주세요.");
  }
};
