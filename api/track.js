/**
 * 모바일 청첩장 익명 유입경로 집계 API
 *
 *   POST   /api/track            → 방문 1회를 익명으로 셉니다. 본문 { s: 링크 꼬리표, r: 리퍼러 호스트, d: 기기 }
 *   POST   /api/track?setup=1    → 조회 키를 처음 한 번 정합니다. 본문 { key } (16자 이상) — 해시만 저장
 *   GET    /api/track?key=...    → 집계 결과. 키가 맞을 때만
 *                                  (브라우저로 열면 보기용 HTML, 주소에 &format=json 을 붙이거나
 *                                   Accept: application/json 으로 부르면 JSON)
 *   DELETE /api/track?key=...    → 집계를 0으로 되돌립니다. 키가 맞을 때만 (조회 키는 그대로 유지)
 *
 * 저장: Vercel Blob(비공개)의 analytics/visits.json 한 파일
 *   {
 *     total,                        모든 방문(페이지뷰) 수
 *     untagged,                     ?from= 꼬리표 없이 들어온 방문 수
 *     sources: { "mysc": 3, ... },  ?from= / ?utm_source= 꼬리표별 방문 수
 *     referrers: { "direct": 5, "instagram.com": 2, ... },  들어온 곳(리퍼러 호스트)별 방문 수
 *     devices: { mobile, desktop, tablet, other },           기기 종류별 방문 수
 *     days: { "2026-12-29": 4, ... },                        날짜(한국 시간)별 방문 수
 *     keyHash,                      조회 키의 SHA-256 해시 (키 자체는 저장하지 않음, 한 번 정하면 바꿀 수 없음)
 *     updatedAt
 *   }
 *
 * 사생활 보호: IP 주소·쿠키·이름·연락처·user-agent 원문·전체 주소는 저장하지 않습니다.
 * 서버 메모리의 요청 횟수 제한에만 IP를 잠깐 쓰고 저장하지 않습니다.
 *
 * 조회 키: POST /api/track?setup=1 로 처음 한 번 정해 해시를 저장합니다.
 * (또는 환경변수 ANALYTICS_VIEW_KEY · GUESTBOOK_ADMIN_KEY 가 있으면 그 키도 허용합니다.)
 */

const crypto = require("node:crypto");
const { put, get } = require("@vercel/blob");

const STATS_PATH = "analytics/visits.json";
const MAX_TAG_LEN = 30;
const MAX_REF_LEN = 60;
const MAX_BUCKETS = 200;
const MAX_DAYS = 180;
const RATE_WINDOW_MS = 60 * 1000;
const RATE_MAX = 30;
const recentHits = new Map();
const BOT_PATTERN =
  /bot|crawler|spider|slurp|preview|facebookexternalhit|kakaotalk-scrap|slackbot|telegrambot|whatsapp|discordbot|embedly|vercel/i;
const DEVICE_CHOICES = ["mobile", "desktop", "tablet", "other"];
const KST_OFFSET_MS = 9 * 60 * 60 * 1000;

function emptyStats() {
  return {
    total: 0,
    untagged: 0,
    sources: {},
    referrers: {},
    devices: { mobile: 0, desktop: 0, tablet: 0, other: 0 },
    days: {},
    keyHash: null,
    updatedAt: null
  };
}

function cloneStats(stats) {
  return {
    total: stats.total,
    untagged: stats.untagged,
    sources: Object.assign({}, stats.sources),
    referrers: Object.assign({}, stats.referrers),
    devices: Object.assign({}, stats.devices),
    days: Object.assign({}, stats.days),
    keyHash: stats.keyHash || null,
    updatedAt: stats.updatedAt
  };
}

function toCount(value) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

function normalizeCountMap(value) {
  const out = {};
  if (!value || typeof value !== "object" || Array.isArray(value)) return out;
  for (const [key, raw] of Object.entries(value)) {
    if (typeof key !== "string" || !key) continue;
    const n = toCount(raw);
    if (n > 0) out[key.slice(0, 80)] = n;
  }
  return out;
}

function normalizeStats(parsed) {
  const base = emptyStats();
  if (!parsed || typeof parsed !== "object") return base;
  base.total = toCount(parsed.total);
  base.untagged = Math.min(toCount(parsed.untagged), base.total);
  base.sources = normalizeCountMap(parsed.sources);
  base.referrers = normalizeCountMap(parsed.referrers);
  base.days = normalizeCountMap(parsed.days);
  const devices = parsed.devices && typeof parsed.devices === "object" ? parsed.devices : {};
  for (const kind of DEVICE_CHOICES) base.devices[kind] = toCount(devices[kind]);
  base.keyHash = typeof parsed.keyHash === "string" && /^[0-9a-f]{64}$/.test(parsed.keyHash) ? parsed.keyHash : null;
  base.updatedAt = typeof parsed.updatedAt === "string" ? parsed.updatedAt : null;
  return base;
}

function todayKey() {
  return new Date(Date.now() + KST_OFFSET_MS).toISOString().slice(0, 10);
}

function send(res, status, body) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Robots-Tag", "noindex, nofollow");
  res.end(JSON.stringify(body));
}

function sendHtml(res, status, html) {
  res.statusCode = status;
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Robots-Tag", "noindex, nofollow");
  res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'");
  res.end(html);
}

function fail(res, status, message) {
  send(res, status, { ok: false, error: message });
}

function isRateLimited(ip) {
  const now = Date.now();
  const record = recentHits.get(ip);
  if (!record || now - record.start >= RATE_WINDOW_MS) {
    if (recentHits.size > 2000) recentHits.clear();
    recentHits.set(ip, { start: now, count: 1 });
    return false;
  }
  record.count += 1;
  return record.count > RATE_MAX;
}

function getQuery(req) {
  const params = new URLSearchParams();
  try {
    const url = new URL(req.url || "/", "https://local.invalid");
    for (const [k, v] of url.searchParams) params.append(k, v);
  } catch (err) {
    /* 아래 req.query 로 보완 */
  }
  if (req.query && typeof req.query === "object") {
    for (const [k, v] of Object.entries(req.query)) {
      if (params.has(k)) continue;
      if (Array.isArray(v)) v.forEach((item) => params.append(k, String(item)));
      else if (v !== undefined && v !== null) params.append(k, String(v));
    }
  }
  return params;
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
    if (raw.length > 4000) return {};
  }
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch (err) {
    return {};
  }
}

/** 링크 꼬리표(?from= / ?utm_source=)를 저장할 짧은 글자로 다듬습니다. */
function sanitizeTag(value) {
  if (typeof value !== "string") return "";
  let text = value.normalize("NFC").trim().toLowerCase();
  text = text.replace(/[^0-9a-z\uac00-\ud7a3._-]/g, "");
  const chars = Array.from(text);
  if (chars.length > MAX_TAG_LEN) text = chars.slice(0, MAX_TAG_LEN).join("");
  return text;
}

/** 리퍼러는 호스트 이름만 남깁니다. (예: https://www.instagram.com/... → instagram.com) */
function sanitizeReferrer(value) {
  if (typeof value !== "string") return "";
  let text = value.trim().toLowerCase();
  if (!text) return "";
  if (text.includes("://")) {
    try {
      text = new URL(text).hostname;
    } catch (err) {
      return "";
    }
  }
  text = text.split("/")[0].split(":")[0].split("?")[0].split("#")[0];
  text = text.replace(/^www\./, "");
  if (text.length > MAX_REF_LEN) text = text.slice(0, MAX_REF_LEN);
  if (!/^[0-9a-z\uac00-\ud7a3.-]+$/.test(text)) return "";
  if (text === "minseok-inyoung.vercel.app") return ""; /* 같은 청첩장 안에서 온 것은 직접 방문으로 */
  return text;
}

function deviceFromUA(ua) {
  if (/ipad|tablet|playbook|silk/i.test(ua)) return "tablet";
  if (/android/i.test(ua) && !/mobile/i.test(ua)) return "tablet";
  if (/mobi|iphone|ipod|android|windows phone/i.test(ua)) return "mobile";
  return "desktop";
}

function pickDevice(req, clientHint) {
  if (typeof clientHint === "string" && DEVICE_CHOICES.includes(clientHint)) return clientHint;
  return deviceFromUA(String(req.headers["user-agent"] || ""));
}

function bump(map, key, delta) {
  if (!key) return;
  const next = (toCount(map[key]) + delta);
  map[key] = next;
}

/** 항목이 너무 많아지지 않게 방문 수가 많은 것부터 MAX_BUCKETS 개만 남깁니다. */
function trimBuckets(map) {
  const keys = Object.keys(map);
  if (keys.length <= MAX_BUCKETS) return;
  const sorted = keys.sort((a, b) => map[b] - map[a] || a.localeCompare(b));
  for (const key of sorted.slice(MAX_BUCKETS)) delete map[key];
}

/** 날짜별 카운트는 최근 MAX_DAYS 일만 남깁니다. */
function trimDays(map) {
  const keys = Object.keys(map).sort();
  if (keys.length <= MAX_DAYS) return;
  for (const key of keys.slice(0, keys.length - MAX_DAYS)) delete map[key];
}

function isBlobMissing(err) {
  if (!err) return false;
  const status = err.statusCode || err.status || (err.response && err.response.status);
  if (status === 404) return true;
  const name = String(err.name || "");
  const code = String(err.code || "");
  const message = String(err.message || "");
  return /NotFound|BlobNotFound/i.test(name) || /not.?found/i.test(code) || /not.?found/i.test(message);
}

/** 저장된 익명 통계를 읽습니다. 파일이 없으면 빈 통계로 시작합니다. */
async function readStats() {
  let result = null;
  try {
    result = await get(STATS_PATH, { access: "private", useCache: false });
  } catch (err) {
    if (!isBlobMissing(err)) console.error("[track] read", err);
    return emptyStats();
  }
  if (!result || result.statusCode === 304 || !result.stream) return emptyStats();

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

  try {
    return normalizeStats(JSON.parse(text));
  } catch (err) {
    return emptyStats();
  }
}

async function writeStats(stats) {
  return put(STATS_PATH, JSON.stringify(stats), {
    access: "private",
    addRandomSuffix: false,
    allowOverwrite: true,
    cacheControlMaxAge: 60,
    contentType: "application/json"
  });
}

/**
 * 통계를 읽어 고친 뒤 저장하고, 저장이 실제로 반영됐는지 다시 읽어 확인합니다.
 * mutator(stats) -> 고친 stats (null 이면 그대로)
 * isDone(저장 후 stats, 기대한 total) -> 반영 여부
 */
async function updateStats(mutator, isDone) {
  let fallback = null;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const current = await readStats();
    const next = mutator(cloneStats(current));
    if (!next) return { stats: current };
    await writeStats(next);
    fallback = next;
    if (!isDone) return { stats: next };
    const after = await readStats();
    if (isDone(after, next.total)) return { stats: after };
  }
  return { stats: fallback };
}

function hashKey(key) {
  return crypto.createHash("sha256").update(String(key), "utf8").digest("hex");
}

function envKeyMatches(key) {
  const configured = process.env.ANALYTICS_VIEW_KEY || process.env.GUESTBOOK_ADMIN_KEY || "";
  if (typeof configured !== "string" || !configured.trim() || typeof key !== "string" || !key) return false;
  const a = Buffer.from(key);
  const b = Buffer.from(configured.trim());
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function keyMatches(key, expectedHash) {
  if (typeof key !== "string" || !key || typeof expectedHash !== "string" || !expectedHash) return false;
  const actual = hashKey(key);
  const a = Buffer.from(actual);
  const b = Buffer.from(expectedHash);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isViewKey(key, stats) {
  if (envKeyMatches(key)) return true;
  return !!(stats && keyMatches(key, stats.keyHash));
}

function sortCounts(map, limit) {
  const entries = Object.entries(map || {})
    .filter(([key, value]) => key && value > 0)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const out = {};
  for (const [key, value] of entries.slice(0, limit)) out[key] = value;
  return out;
}

function publicStats(stats) {
  const today = todayKey();
  const total = stats.total || 0;
  const untagged = Math.min(stats.untagged || 0, total);
  return {
    ok: true,
    updatedAt: stats.updatedAt || null,
    total,
    today: stats.days[today] || 0,
    tagged: total - untagged,
    untagged,
    sources: sortCounts(stats.sources, 50),
    referrers: sortCounts(stats.referrers, 30),
    devices: {
      mobile: stats.devices.mobile || 0,
      desktop: stats.devices.desktop || 0,
      tablet: stats.devices.tablet || 0,
      other: stats.devices.other || 0
    },
    days: stats.days
  };
}

function esc(value) {
  return String(value).replace(/[&<>"']/g, (ch) => {
    if (ch === "&") return "&amp;";
    if (ch === "<") return "&lt;";
    if (ch === ">") return "&gt;";
    if (ch === '"') return "&quot;";
    return "&#39;";
  });
}

function formatKst(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  const kst = new Date(d.getTime() + KST_OFFSET_MS);
  const pad = (n) => String(n).padStart(2, "0");
  return `${kst.getUTCFullYear()}.${pad(kst.getUTCMonth() + 1)}.${pad(kst.getUTCDate())} ${pad(kst.getUTCHours())}:${pad(kst.getUTCMinutes())}`;
}

function renderRows(entries, total, labelFn) {
  if (!entries.length) return '<p class="empty">아직 없음</p>';
  const max = entries[0][1] || 1;
  return (
    '<div class="rows">' +
    entries
      .map(([name, count]) => {
        const pct = Math.max(4, Math.round((count / max) * 100));
        const share = total > 0 ? Math.round((count / total) * 100) : 0;
        return (
          '<div class="row">' +
          `<div class="row-top"><span class="name">${esc(labelFn(name))}</span>` +
          `<span class="count">${count}건 <small>(${share}%)</small></span></div>` +
          `<div class="bar"><i style="width:${pct}%"></i></div>` +
          "</div>"
        );
      })
      .join("") +
    "</div>"
  );
}

function renderHtml(stats) {
  const pub = publicStats(stats);
  const sourceEntries = Object.entries(pub.sources);
  const referrerEntries = Object.entries(pub.referrers);
  const deviceEntries = Object.entries(pub.devices).filter(([, n]) => n > 0);
  const dayEntries = Object.entries(pub.days).sort((a, b) => b[0].localeCompare(a[0])).slice(0, 14);
  const deviceLabels = { mobile: "모바일", desktop: "데스크톱", tablet: "태블릿", other: "기타" };
  const refLabel = (name) => (name === "direct" ? "직접 방문 · 인앱에서 바로" : name);
  const dayLabel = (day) => day.replace(/^(\d{4})-(\d{2})-(\d{2})$/, "$1.$2.$3");

  return (
    "<!DOCTYPE html>" +
    '<html lang="ko"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">' +
    '<meta name="robots" content="noindex, nofollow">' +
    "<title>모청 익명 유입 통계</title>" +
    "<style>" +
    "*{box-sizing:border-box}" +
    "body{margin:0;padding:20px 16px 44px;background:#f6f1e7;color:#2b2723;font-family:-apple-system,BlinkMacSystemFont,'Apple SD Gothic Neo','Noto Serif KR',serif;line-height:1.5}" +
    ".wrap{max-width:520px;margin:0 auto}" +
    "h1{margin:4px 0 2px;font-size:19px;letter-spacing:.02em}" +
    ".sub{margin:0 0 18px;font-size:12px;color:#7b7266}" +
    ".cards{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:16px}" +
    ".card{background:#fffdf8;border:1px solid #e4dccb;border-radius:10px;padding:14px}" +
    ".card .k{font-size:11px;color:#8a7f70;letter-spacing:.06em}" +
    ".card .v{font-size:26px;font-weight:700;font-variant-numeric:tabular-nums}" +
    ".card .s{font-size:11px;color:#8a7f70}" +
    "section{background:#fffdf8;border:1px solid #e4dccb;border-radius:10px;padding:14px 14px 6px;margin-bottom:12px}" +
    "h2{margin:0 0 10px;font-size:13px;letter-spacing:.04em;color:#5b4a33}" +
    ".rows{display:flex;flex-direction:column;gap:9px;padding-bottom:8px}" +
    ".row-top{display:flex;justify-content:space-between;font-size:13px;gap:8px}" +
    ".name{word-break:break-all}" +
    ".count{white-space:nowrap;font-variant-numeric:tabular-nums;color:#5b4a33}" +
    ".count small{color:#9a8f80}" +
    ".bar{height:5px;background:#eee6d6;border-radius:3px;margin-top:4px;overflow:hidden}" +
    ".bar i{display:block;height:100%;background:#9c8458;border-radius:3px}" +
    ".empty{margin:0 0 8px;font-size:12px;color:#9a8f80}" +
    ".note{margin:16px 0 0;font-size:11px;color:#8a7f70;line-height:1.6}" +
    "a{color:#7a6442}" +
    "</style></head><body><div class=\"wrap\">" +
    "<h1>모청 익명 유입 통계</h1>" +
    `<p class="sub">최근 갱신 ${esc(formatKst(pub.updatedAt))} (한국 시간)</p>` +
    "<div class=\"cards\">" +
    `<div class="card"><div class="k">총 방문(페이지뷰)</div><div class="v">${pub.total}</div><div class="s">오늘 ${pub.today}건</div></div>` +
    `<div class="card"><div class="k">링크 꼬리표 유입</div><div class="v">${pub.tagged}</div><div class="s">꼬리표 없음 ${pub.untagged}건</div></div>` +
    "</div>" +
    `<section><h2>① 링크 꼬리표별 유입 (?from=…)</h2>${renderRows(sourceEntries, pub.total, (n) => "from=" + n)}</section>` +
    `<section><h2>② 들어온 곳 (리퍼러)</h2>${renderRows(referrerEntries, pub.total, refLabel)}</section>` +
    `<section><h2>③ 기기</h2>${renderRows(deviceEntries, pub.total, (n) => deviceLabels[n] || n)}</section>` +
    `<section><h2>④ 날짜별 방문 (최근 14일)</h2>${renderRows(dayEntries.map(([d, n]) => [d, n]), pub.total, dayLabel)}</section>` +
    '<p class="note">개인을 식별하는 정보(이름·연락처·IP 주소·쿠키)는 저장하지 않습니다. 방문 횟수, 링크 꼬리표, 리퍼러 호스트, 기기 종류, 날짜별 횟수만 익명으로 셉니다. JSON으로 보려면 주소 끝에 <code>&amp;format=json</code>을 붙여 주세요.</p>' +
    "</div></body></html>"
  );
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
      const query = getQuery(req);
      const format = String(query.get("format") || "").toLowerCase();
      const accept = String(req.headers.accept || "");
      const wantsHtml = format === "html" || (format !== "json" && /text\/html/i.test(accept));
      const stats = await readStats();
      if (!isViewKey(query.get("key") || "", stats)) {
        if (wantsHtml) {
          sendHtml(res, 403, "<!DOCTYPE html><html lang=\"ko\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>조회 키 필요</title></head><body style=\"font-family:-apple-system,'Apple SD Gothic Neo',sans-serif;padding:24px\"><p>조회 키가 필요해요. 통계 주소에 <code>?key=…</code>를 붙여 열어 주세요.</p></body></html>");
        } else {
          fail(res, 403, "조회 키가 필요해요.");
        }
        return;
      }
      if (wantsHtml) {
        sendHtml(res, 200, renderHtml(stats));
      } else {
        send(res, 200, publicStats(stats));
      }
      return;
    }

    if (req.method === "POST") {
      const query = getQuery(req);
      const parsedBody = await readBody(req);
      const body = parsedBody && typeof parsedBody === "object" && !Array.isArray(parsedBody) ? parsedBody : {};

      /* 조회 키를 처음 한 번 정합니다. (한 번 정해지면 같은 키로만 확인 가능) */
      if (query.get("setup") === "1") {
        const provided = typeof body.key === "string" ? body.key.trim() : "";
        if (provided.length < 16 || provided.length > 200) {
          fail(res, 400, "조회 키는 16자 이상이어야 해요.");
          return;
        }
        const current = await readStats();
        if (current.keyHash) {
          if (!keyMatches(provided, current.keyHash)) {
            fail(res, 403, "이미 다른 조회 키가 설정돼 있어요.");
            return;
          }
          send(res, 200, { ok: true, already: true });
          return;
        }
        const next = cloneStats(current);
        next.keyHash = hashKey(provided);
        next.updatedAt = new Date().toISOString();
        await writeStats(next);
        send(res, 200, { ok: true, configured: true });
        return;
      }

      const ua = String(req.headers["user-agent"] || "");
      /* 봇·미리보기 크롤러는 페이지 스크립트를 실행하지 않지만, 한 번 더 걸러 둡니다. */
      if (!ua || BOT_PATTERN.test(ua)) {
        send(res, 200, { ok: true, counted: false });
        return;
      }

      const ip = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || "unknown";
      if (isRateLimited(ip)) {
        fail(res, 429, "잠시 뒤에 다시 시도해 주세요.");
        return;
      }

      const tag = sanitizeTag(body.s);
      const referrer = sanitizeReferrer(body.r) || "direct";
      const device = pickDevice(req, body.d);
      const day = todayKey();

      const { stats } = await updateStats(
        (current) => {
          current.total += 1;
          if (tag) bump(current.sources, tag, 1);
          else current.untagged += 1;
          bump(current.referrers, referrer, 1);
          bump(current.devices, device, 1);
          bump(current.days, day, 1);
          trimBuckets(current.sources);
          trimBuckets(current.referrers);
          trimDays(current.days);
          current.updatedAt = new Date().toISOString();
          return current;
        },
        (after, expectedTotal) => after.total >= expectedTotal
      );

      send(res, 200, { ok: true, counted: true, total: stats.total });
      return;
    }

    if (req.method === "DELETE") {
      const query = getQuery(req);
      const current = await readStats();
      if (!isViewKey(query.get("key") || "", current)) {
        fail(res, 403, "조회 키가 필요해요.");
        return;
      }
      const fresh = emptyStats();
      fresh.keyHash = current.keyHash; /* 조회 키는 그대로 유지 */
      fresh.updatedAt = new Date().toISOString();
      await writeStats(fresh);
      send(res, 200, { ok: true, reset: true, stats: publicStats(fresh) });
      return;
    }

    res.setHeader("Allow", "GET, POST, DELETE, OPTIONS");
    fail(res, 405, "허용되지 않은 요청이에요.");
  } catch (err) {
    console.error("[track]", err);
    fail(res, 500, "잠시 문제가 생겼어요. 다시 시도해 주세요.");
  }
};
