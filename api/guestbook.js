/**
 * 모바일 청첩장 방명록 API
 *
 *   GET    /api/guestbook   → { ok, entries: [{ id, name, message, createdAt, hasPassword }], count }
 *   POST   /api/guestbook   → { name, message } → { ok, entry, entries, count }
 *   DELETE /api/guestbook   → { id, password } → { ok, entries, count }
 *
 * 하객이 남긴 글은 Vercel Blob(비공개 저장소)의 guestbook/entries.json 한 곳에 모아 둡니다.
 * 지금은 비밀번호 없이 글을 남깁니다. 예전에 4자리 비밀번호를 함께 받아 두었던 글이 있어,
 * 그런 글은 salt + scrypt 해시를 그대로 보관해 비밀번호로 지울 수 있게 호환을 유지합니다.
 * (POST 에 예전 클라이언트가 password 를 보내 오면 숫자 4자리일 때만 해시로 함께 저장합니다.)
 * 비밀번호 해시는 응답에는 절대 넣지 않고, hasPassword 불리언만 알려 줍니다.
 */

const crypto = require("node:crypto");
const { put, get } = require("@vercel/blob");

const ENTRY_PATH = "guestbook/entries.json";
const MAX_ENTRIES = 500;
const NAME_MAX = 20;
const MESSAGE_MAX = 300;
const PASSWORD_PATTERN = /^[0-9]{4}$/;
/* 예식장 와이파이처럼 여러 하객이 같은 IP를 쓰는 경우가 있어,
   아주 짧은 간격은 막지 않고 1분에 5개까지만 받습니다. */
const RATE_WINDOW_MS = 60 * 1000;
const RATE_MAX = 5;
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

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 32).toString("hex");
}

function isPasswordMatch(password, entry) {
  try {
    if (!entry || typeof entry.hash !== "string" || typeof entry.salt !== "string") return false;
    const candidate = Buffer.from(hashPassword(password, entry.salt), "hex");
    const expected = Buffer.from(entry.hash, "hex");
    return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
  } catch (err) {
    return false;
  }
}

function isAdminKey(key) {
  const configured = process.env.GUESTBOOK_ADMIN_KEY;
  if (!configured || typeof key !== "string" || !key) return false;
  const a = Buffer.from(key);
  const b = Buffer.from(configured);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function hasStoredPassword(entry) {
  return !!(
    entry &&
    typeof entry.hash === "string" &&
    entry.hash.length > 0 &&
    typeof entry.salt === "string" &&
    entry.salt.length > 0
  );
}

function publicEntry(entry) {
  return {
    id: entry.id,
    name: entry.name,
    message: entry.message,
    createdAt: entry.createdAt,
    hasPassword: hasStoredPassword(entry)
  };
}

function sortNewest(list) {
  return list
    .slice()
    .sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")));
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

/** 저장된 방명록을 읽습니다. 없으면 빈 목록. */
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
 * 방명록을 읽어 mutator 로 고친 뒤 저장하고, 저장이 실제로 반영됐는지 다시 읽어 확인합니다.
 * mutator(entries) -> { next: 배열|null, result: 'ok'|'full'|'missing'|'auth' }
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
      const list = sortNewest(entries).map(publicEntry);
      send(res, 200, { ok: true, entries: list, count: list.length });
      return;
    }

    if (req.method === "POST") {
      const body = await readBody(req);
      const name = cleanText(body.name, NAME_MAX);
      const message = cleanText(body.message, MESSAGE_MAX, { multiline: true });
      const password = typeof body.password === "string" ? body.password.trim() : "";

      if (!name) return fail(res, 400, "성함을 적어 주세요.");
      if (!message) return fail(res, 400, "축하 메시지를 적어 주세요.");

      const ip = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || "unknown";
      if (isRateLimited(ip)) {
        return fail(res, 429, "잠시 뒤에 다시 남겨 주세요.");
      }

      const entry = {
        id: crypto.randomUUID(),
        name,
        message,
        createdAt: new Date().toISOString()
      };
      /* 예전 화면에서 비밀번호 4자리를 함께 보내 온 경우에만 해시로 남겨 둡니다. */
      if (PASSWORD_PATTERN.test(password)) {
        const salt = crypto.randomBytes(8).toString("hex");
        entry.salt = salt;
        entry.hash = hashPassword(password, salt);
      }

      const { entries, result } = await updateEntries(
        (list) => {
          if (list.some((item) => item.id === entry.id)) return { next: list, result: "ok" };
          if (list.length >= MAX_ENTRIES) return { next: null, result: "full" };
          list.push(entry);
          return { next: list, result: "ok" };
        },
        (after) => after.some((item) => item.id === entry.id)
      );

      if (result === "full") return fail(res, 400, "방명록이 가득 찼어요. 신랑·신부에게 알려 주세요.");

      const list = sortNewest(entries).map(publicEntry);
      send(res, 200, { ok: true, entry: publicEntry(entry), entries: list, count: list.length });
      return;
    }

    if (req.method === "DELETE") {
      const body = await readBody(req);
      const id = typeof body.id === "string" ? body.id : "";
      const password = typeof body.password === "string" ? body.password.trim() : "";
      const adminOk = isAdminKey(body.adminKey);

      if (!id) return fail(res, 400, "지울 글을 찾지 못했어요.");

      const { entries, result } = await updateEntries(
        (list) => {
          const index = list.findIndex((item) => item.id === id);
          if (index < 0) return { next: null, result: "missing" };
          if (!adminOk) {
            if (!hasStoredPassword(list[index])) return { next: null, result: "nopass" };
            if (!isPasswordMatch(password, list[index])) return { next: null, result: "auth" };
          }
          list.splice(index, 1);
          return { next: list, result: "ok" };
        },
        (after) => !after.some((item) => item.id === id)
      );

      if (result === "nopass") return fail(res, 403, "비밀번호 없이 남긴 글은 지울 수 없어요. 신랑·신부에게 알려 주세요.");
      if (result === "auth") return fail(res, 403, "비밀번호가 맞지 않아요.");
      if (result === "missing") return fail(res, 404, "이미 지워진 글이에요.");

      const list = sortNewest(entries).map(publicEntry);
      send(res, 200, { ok: true, entries: list, count: list.length });
      return;
    }

    res.setHeader("Allow", "GET, POST, DELETE, OPTIONS");
    fail(res, 405, "허용되지 않은 요청이에요.");
  } catch (err) {
    console.error("[guestbook]", err);
    fail(res, 500, "잠시 문제가 생겼어요. 다시 시도해 주세요.");
  }
};
