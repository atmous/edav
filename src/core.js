// edav core: WebDAV over D1 with envelope encryption.
// Storage holds only: salt, wrapped vault_key, encrypted paths, encrypted blobs.
// Password -> HKDF(salt) -> KEK -> unwraps vault_key (memory only, per request).
const enc = new TextEncoder();
const dec = new TextDecoder();
// Size limits (env-configurable; D1 row limit is 2MB so max file is capped below it)
export const LIMITS = (env) => ({
  maxFile: Math.min(+env.MAX_FILE_BYTES || 25_000_000, env.BLOBS ? 25_000_000 : 100_000_000),
  minFile: +env.MIN_FILE_BYTES || 0,
  maxTotal: +env.MAX_TOTAL_BYTES || (env.BLOBS ? 900_000_000 : 400_000_000),
  maxFiles: +env.MAX_FILES || 10_000,
});

const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); };
const hex = (buf) => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const bytes = (v) => v instanceof Uint8Array ? v : new Uint8Array(v);
const xmlEsc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

async function sha256(data) { return crypto.subtle.digest("SHA-256", typeof data === "string" ? enc.encode(data) : data); }
async function hmacHex(keyBytes, msg) {
  const k = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", k, enc.encode(msg)));
}
async function hkdfKey(ikm, salt, info, usage = ["encrypt", "decrypt"]) {
  const base = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: enc.encode(info) },
    base, { name: "AES-GCM", length: 256 }, false, usage);
}
async function aesEnc(key, plaintext) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, plaintext);
  return { nonce, ct: new Uint8Array(ct) };
}
async function aesDec(key, nonce, ct) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes(nonce) }, key, bytes(ct)));
}

// ---------- vault ----------
async function createVault(db, username, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const vaultKey = crypto.getRandomValues(new Uint8Array(32));
  const kek = await hkdfKey(enc.encode(password), salt, "dav-vault/kek/v1:" + username);
  const { nonce, ct } = await aesEnc(kek, vaultKey);
  await db.prepare("INSERT INTO users (username, salt, wrapped_key, wrap_nonce, created_at) VALUES (?,?,?,?,?)")
    .bind(username, b64u(salt), b64u(ct), b64u(nonce), Date.now()).run();
}
async function unlock(db, username, password) {
  const row = await db.prepare("SELECT salt, wrapped_key, wrap_nonce FROM users WHERE username=?").bind(username).first();
  if (!row) return null;
  try {
    const kek = await hkdfKey(enc.encode(password), unb64u(row.salt), "dav-vault/kek/v1:" + username);
    return await aesDec(kek, unb64u(row.wrap_nonce), unb64u(row.wrapped_key));
  } catch { return null; } // GCM tag mismatch == wrong password; no password hash stored
}
const pathHash = (vk, path) => hmacHex(vk, "dav-vault/path:" + path);
async function encPath(vk, path) {
  const k = await hkdfKey(vk, new Uint8Array(0), "dav-vault/path-key");
  const { nonce, ct } = await aesEnc(k, enc.encode(path));
  return b64u(nonce) + "." + b64u(ct);
}
async function decPath(vk, stored) {
  const [n, c] = stored.split(".");
  const k = await hkdfKey(vk, new Uint8Array(0), "dav-vault/path-key");
  return dec.decode(await aesDec(k, unb64u(n), unb64u(c)));
}
async function blobIdOf(vk, content) { return hmacHex(vk, "dav-vault/blob:" + hex(await sha256(content))); }
async function encBlob(vk, blobId, content) {
  const k = await hkdfKey(vk, new Uint8Array(0), "dav-vault/blob-key:" + blobId);
  return aesEnc(k, content);
}
async function decBlob(vk, blobId, nonce, ct) {
  const k = await hkdfKey(vk, new Uint8Array(0), "dav-vault/blob-key:" + blobId);
  return aesDec(k, nonce, ct);
}

// ---------- entries ----------
async function getEntry(db, username, vk, path) {
  if (path === "/") return { path: "/", is_dir: 1, size: 0, mtime: 0 };
  const row = await db.prepare("SELECT * FROM entries WHERE username=? AND path_hash=? AND deleted_at IS NULL")
    .bind(username, await pathHash(vk, path)).first();
  return row ? { ...row, path } : null;
}
async function allEntries(db, username, vk) {
  const { results } = await db.prepare("SELECT * FROM entries WHERE username=? AND deleted_at IS NULL").bind(username).all();
  const out = [];
  for (const r of results) out.push({ ...r, path: await decPath(vk, r.path_enc) });
  return out;
}
const CHUNK = 1_800_000; // D1 row limit 2,000,000 bytes; stay under with overhead
// Blob bodies live in KV when bound (25MiB values, edge-cached reads);
// D1 keeps only the index. Without KV, bodies fall back to D1 rows (chunked).
async function storeBlob(env, user, vk, content) {
  const id = await blobIdOf(vk, content);
  if (env.BLOBS) {
    const key = `${user}:${id}`;
    if (!(await env.BLOBS.get(key, "arrayBuffer"))) {
      const { nonce, ct } = await encBlob(vk, id, content);
      const packed = new Uint8Array(12 + ct.length);
      packed.set(nonce); packed.set(ct, 12);
      await env.BLOBS.put(key, packed, { metadata: { t: Date.now(), size: content.length } });
    }
    return id;
  }
  const have = await env.DB.prepare("SELECT 1 AS x FROM blobs WHERE username=? AND blob_id=?").bind(user, id).first();
  if (!have) {
    const { nonce, ct } = await encBlob(vk, id, content);
    await env.DB.prepare("INSERT INTO blobs (username, blob_id, nonce, data, size) VALUES (?,?,?,?,?)")
      .bind(user, id, nonce, ct, content.length).run();
  }
  return id;
}
async function loadBlob(env, user, vk, id) {
  if (env.BLOBS) {
    const packed = await env.BLOBS.get(`${user}:${id}`, "arrayBuffer");
    if (packed) {
      const u8 = new Uint8Array(packed);
      return decBlob(vk, id, u8.slice(0, 12), u8.slice(12));
    }
    // fall through: legacy blobs written before KV was bound live in D1
  }
  const b = await env.DB.prepare("SELECT nonce, data FROM blobs WHERE username=? AND blob_id=?").bind(user, id).first();
  return b ? decBlob(vk, id, b.nonce, b.data) : null;
}
async function putEntry(db, username, vk, path, isDir, blobId, size, chunked = 0) {
  const ph = await pathHash(vk, path);
  await db.prepare(`INSERT INTO entries (username, path_hash, path_enc, is_dir, blob_id, size, mtime, deleted_at, chunked)
    VALUES (?,?,?,?,?,?,?,NULL,?)
    ON CONFLICT(username, path_hash) DO UPDATE SET path_enc=excluded.path_enc, is_dir=excluded.is_dir,
      blob_id=excluded.blob_id, size=excluded.size, mtime=excluded.mtime, deleted_at=NULL, chunked=excluded.chunked`)
    .bind(username, ph, await encPath(vk, path), isDir, blobId, size, Date.now(), chunked).run();
  return ph;
}
const parentOf = (p) => p.slice(0, p.lastIndexOf("/")) || "/";
const nameOf = (p) => p.slice(p.lastIndexOf("/") + 1);

// ---------- http helpers ----------
const resp = (body, status = 200, headers = {}) => new Response(body, { status, headers });
const unauthorized = () => resp("Unauthorized", 401, { "WWW-Authenticate": 'Basic realm="edav", charset="UTF-8"' });
function parseBasic(req) {
  const h = req.headers.get("Authorization") || "";
  if (!h.startsWith("Basic ")) return null;
  try {
    const s = dec.decode(Uint8Array.from(atob(h.slice(6)), c => c.charCodeAt(0)));
    const i = s.indexOf(":");
    return i < 0 ? null : { username: s.slice(0, i), password: s.slice(i + 1) };
  } catch { return null; }
}
function davPath(url) {
  let p = decodeURIComponent(url.pathname.replace(/^\/dav/, "") || "/");
  if (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
  if (p.split("/").includes("..")) return null;
  return p.startsWith("/") ? p : "/" + p;
}
function propXml(entry, quota) {
  const href = "/dav" + entry.path.split("/").map(encodeURIComponent).join("/") + (entry.is_dir && entry.path !== "/" ? "/" : "");
  const name = entry.path === "/" ? "" : nameOf(entry.path);
  const mtime = new Date(entry.mtime || 0).toUTCString();
  return `<D:response><D:href>${xmlEsc(href)}</D:href><D:propstat><D:prop>` +
    `<D:displayname>${xmlEsc(name)}</D:displayname>` +
    (entry.is_dir ? `<D:resourcetype><D:collection/></D:resourcetype>`
      : `<D:resourcetype/><D:getcontentlength>${entry.size}</D:getcontentlength><D:getetag>"${entry.blob_id}"</D:getetag>`) +
    `<D:getlastmodified>${mtime}</D:getlastmodified>` +
    (quota ? `<D:quota-used-bytes>${quota.used}</D:quota-used-bytes><D:quota-available-bytes>${quota.avail}</D:quota-available-bytes>` : "") +
    `</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`;
}
const multistatus = (items, quota) => resp(
  `<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">${items.map((e,i)=>propXml(e, i===0?quota:null)).join("")}</D:multistatus>`,
  207, { "Content-Type": "application/xml; charset=utf-8" });

// ---------- main ----------
export async function handle(req, env) {
  const db = env.DB;
  const url = new URL(req.url);
  if (url.protocol !== "https:" && url.hostname !== "localhost" && url.hostname !== "127.0.0.1")
    return resp("HTTPS required", 400);

  if (url.pathname === "/" && req.method === "GET")
    return resp("edav: WebDAV endpoint at /dav/ (Basic Auth). Storage holds ciphertext only.\n");

  if (url.pathname === "/api/bootstrap" && req.method === "POST") {
    const { username, password } = await req.json().catch(() => ({}));
    if (!username || !password || password.length < 16) return resp("username + password (>=16 chars) required", 400);
    const n = await db.prepare("SELECT COUNT(*) AS c FROM users").first();
    if (n.c > 0) return resp("already bootstrapped", 409);
    await createVault(db, username, password);
    return resp(JSON.stringify({ ok: true, username }), 201, { "Content-Type": "application/json" });
  }

  const auth = parseBasic(req);
  if (!auth) return unauthorized();
  const vk = await unlock(db, auth.username, auth.password);
  if (!vk) return unauthorized();
  const user = auth.username;

  if (url.pathname === "/api/password" && req.method === "POST") {
    const { newPassword } = await req.json().catch(() => ({}));
    if (!newPassword || newPassword.length < 16) return resp("newPassword >=16 chars required", 400);
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const kek = await hkdfKey(enc.encode(newPassword), salt, "dav-vault/kek/v1:" + user);
    const { nonce, ct } = await aesEnc(kek, vk); // rewrap only; files untouched
    await db.prepare("UPDATE users SET salt=?, wrapped_key=?, wrap_nonce=? WHERE username=?")
      .bind(b64u(salt), b64u(ct), b64u(nonce), user).run();
    return resp(JSON.stringify({ ok: true }), 200, { "Content-Type": "application/json" });
  }


  if (url.pathname === "/api/gc" && req.method === "POST") {
    // Mark-and-sweep: a blob survives if a live entry, a recently deleted
    // entry (trash), or one of the newest keepVersions versions references it.
    // Unreferenced blobs are deleted only past the grace period, so an
    // in-flight PUT (blob written, entry not yet) is never swept.
    const { dryRun = true, graceDays = 7, keepVersions = 10, trashDays = 30, stampUnknown = false } =
      await req.json().catch(() => ({}));
    const now = Date.now();
    const keep = new Set();
    const { results: ents } = await db.prepare(
      "SELECT blob_id, chunked, deleted_at FROM entries WHERE username=? AND blob_id IS NOT NULL").bind(user).all();
    for (const e of ents) {
      if (e.deleted_at && now - e.deleted_at > trashDays * 864e5) continue;
      keep.add(e.blob_id);
      if (e.chunked) { // mark chunks listed in the manifest too
        const m = await loadBlob(env, user, vk, e.blob_id).catch(() => null);
        if (m) for (const cid of JSON.parse(dec.decode(m)).chunks) keep.add(cid);
      }
    }
    const { results: vers } = await db.prepare(
      "SELECT path_hash, blob_id FROM versions WHERE username=? ORDER BY id DESC").bind(user).all();
    const perPath = new Map();
    for (const v of vers) {
      const n = perPath.get(v.path_hash) || 0;
      if (n < keepVersions) { keep.add(v.blob_id); perPath.set(v.path_hash, n + 1); }
    }
    let scanned = 0, candidates = 0, freedBytes = 0, unknownAge = 0;
    const sweep = async (id, size, t, del) => {
      scanned++;
      if (keep.has(id)) return;
      if (!t) { unknownAge++; return; } // pre-metadata blobs: never auto-delete
      if (now - t < graceDays * 864e5) return;
      candidates++; freedBytes += size || 0;
      if (!dryRun) await del();
    };
    if (env.BLOBS) {
      let cursor;
      do {
        const page = await env.BLOBS.list({ prefix: user + ":", cursor });
        for (const k of page.keys) {
          if (!k.metadata?.t && stampUnknown && !dryRun) {
            const v = await env.BLOBS.get(k.name, "arrayBuffer");
            if (v) await env.BLOBS.put(k.name, v, { metadata: { t: now, size: v.byteLength } });
            scanned++; unknownAge++;
            continue;
          }
          await sweep(k.name.slice(user.length + 1), k.metadata?.size, k.metadata?.t,
            () => env.BLOBS.delete(k.name));
        }
        cursor = page.list_complete ? null : page.cursor;
      } while (cursor);
    }
    const { results: d1blobs } = await db.prepare(
      "SELECT blob_id, size FROM blobs WHERE username=?").bind(user).all();
    for (const b of d1blobs)
      await sweep(b.blob_id, b.size, env.BLOBS ? null : now - (graceDays + 1) * 864e5,
        () => db.prepare("DELETE FROM blobs WHERE username=? AND blob_id=?").bind(user, b.blob_id).run());
    return resp(JSON.stringify({ ok: true, dryRun, scanned, referenced: keep.size,
      candidates, freedBytes, unknownAge }), 200, { "Content-Type": "application/json" });
  }

  if (!url.pathname.startsWith("/dav")) return resp("Not found", 404);
  const path = davPath(url);
  if (path === null) return resp("Bad path", 400);
  const method = req.method;

  if (method === "OPTIONS")
    return resp(null, 204, { DAV: "1, 2", Allow: "OPTIONS, PROPFIND, GET, HEAD, PUT, DELETE, MKCOL, MOVE, COPY, LOCK, UNLOCK, PROPPATCH" });

  if (method === "LOCK") {
    const token = "opaquelocktoken:" + crypto.randomUUID();
    return resp(`<?xml version="1.0"?><D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>` +
      `<D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth>` +
      `<D:timeout>Second-3600</D:timeout><D:locktoken><D:href>${token}</D:href></D:locktoken>` +
      `</D:activelock></D:lockdiscovery></D:prop>`, 200, { "Content-Type": "application/xml", "Lock-Token": `<${token}>` });
  }
  if (method === "UNLOCK") return resp(null, 204);
  if (method === "PROPPATCH") {
    const e = await getEntry(db, user, vk, path);
    return e ? multistatus([e]) : resp("Not found", 404);
  }

  if (method === "PROPFIND") {
    const e = await getEntry(db, user, vk, path);
    if (!e) return resp("Not found", 404);
    const items = [e];
    if (e.is_dir && (req.headers.get("Depth") || "1") !== "0") {
      const prefix = path === "/" ? "/" : path + "/";
      for (const c of await allEntries(db, user, vk))
        if (c.path.startsWith(prefix) && !c.path.slice(prefix.length).includes("/")) items.push(c);
    }
    let quota = null;
    if (path === "/") {
      const u = await db.prepare("SELECT COALESCE(SUM(size),0) AS total FROM entries WHERE username=? AND deleted_at IS NULL AND is_dir=0").bind(user).first();
      quota = { used: u.total, avail: Math.max(0, LIMITS(env).maxTotal - u.total) };
    }
    return multistatus(items, quota);
  }

  if (method === "GET" || method === "HEAD") {
    const e = await getEntry(db, user, vk, path);
    if (!e) return resp("Not found", 404);
    if (e.is_dir) return resp("Collection", 405);
    if (req.headers.get("If-None-Match") === `"${e.blob_id}"`) return resp(null, 304, { ETag: `"${e.blob_id}"` });
    let plain = await loadBlob(env, user, vk, e.blob_id);
    if (!plain) return resp("Blob missing", 500);
    if (e.chunked) { // plain is the manifest: JSON list of chunk blob ids
      const manifest = JSON.parse(dec.decode(plain));
      const parts = await Promise.all(manifest.chunks.map(cid => loadBlob(env, user, vk, cid)));
      if (parts.some(p => !p)) return resp("Chunk missing", 500);
      plain = new Uint8Array(manifest.size);
      let off = 0;
      for (const p of parts) { plain.set(p, off); off += p.length; }
    }
    const headers = { "Content-Type": "application/octet-stream", ETag: `"${e.blob_id}"`,
      "Last-Modified": new Date(e.mtime).toUTCString(), "Accept-Ranges": "bytes" };
    const range = req.headers.get("Range")?.match(/^bytes=(\d*)-(\d*)$/);
    if (range && method === "GET") {
      const start = range[1] ? +range[1] : Math.max(0, plain.length - (+range[2] || 0));
      const end = range[1] && range[2] ? Math.min(+range[2], plain.length - 1) : plain.length - 1;
      if (start > end) return resp("Range not satisfiable", 416);
      return resp(plain.slice(start, end + 1), 206,
        { ...headers, "Content-Range": `bytes ${start}-${end}/${plain.length}`, "Content-Length": String(end - start + 1) });
    }
    return resp(method === "HEAD" ? null : plain, 200, { ...headers, "Content-Length": String(plain.length) });
  }

  if (method === "PUT") {
    if (path === "/") return resp("Cannot PUT collection", 405);
    const parent = await getEntry(db, user, vk, parentOf(path));
    if (!parent || !parent.is_dir) return resp("Parent collection missing", 409);
    const existing = await getEntry(db, user, vk, path);
    if (existing?.is_dir) return resp("Is a collection", 405);
    const ifMatch = req.headers.get("If-Match");
    if (ifMatch && existing && ifMatch !== `"${existing.blob_id}"`) return resp("Precondition failed", 412);
    const lim = LIMITS(env);
    const declared = +req.headers.get("Content-Length");
    if (declared > lim.maxFile) return resp(`File too large (max ${lim.maxFile} bytes)`, 413);
    const content = new Uint8Array(await req.arrayBuffer());
    if (content.length > lim.maxFile) return resp(`File too large (max ${lim.maxFile} bytes)`, 413);
    if (content.length < lim.minFile) return resp(`File too small (min ${lim.minFile} bytes)`, 400);
    const usage = await db.prepare(
      "SELECT COALESCE(SUM(size),0) AS total, COUNT(*) AS n FROM entries WHERE username=? AND deleted_at IS NULL AND is_dir=0")
      .bind(user).first();
    const newTotal = usage.total - (existing?.size || 0) + content.length;
    if (newTotal > lim.maxTotal) return resp(`Quota exceeded (max total ${lim.maxTotal} bytes)`, 507);
    if (!existing && usage.n >= lim.maxFiles) return resp(`Too many files (max ${lim.maxFiles})`, 507);
    const blobId = await blobIdOf(vk, content); // whole-file id = ETag
    let chunked = 0;
    if (content.length > CHUNK && !env.BLOBS) {
      chunked = 1;
      const slices = [];
      for (let i = 0; i < content.length; i += CHUNK) slices.push(content.slice(i, i + CHUNK));
      const chunkIds = await Promise.all(slices.map(c => storeBlob(env, user, vk, c)));
      const manifest = enc.encode(JSON.stringify({ chunks: chunkIds, size: content.length }));
      const have = await db.prepare("SELECT 1 AS x FROM blobs WHERE username=? AND blob_id=?").bind(user, blobId).first();
      if (!have) {
        const { nonce, ct } = await encBlob(vk, blobId, manifest);
        await db.prepare("INSERT INTO blobs (username, blob_id, nonce, data, size) VALUES (?,?,?,?,?)")
          .bind(user, blobId, nonce, ct, manifest.length).run();
      }
    } else {
      await storeBlob(env, user, vk, content);
    }
    const ph = await putEntry(db, user, vk, path, 0, blobId, content.length, chunked);
    const prev = await db.prepare("SELECT version_hash FROM versions WHERE username=? AND path_hash=? ORDER BY id DESC LIMIT 1")
      .bind(user, ph).first();
    const mtime = Date.now();
    const vhash = hex(await sha256(`${prev?.version_hash || ""}|${blobId}|${mtime}|${ph}`));
    await db.prepare("INSERT INTO versions (username, path_hash, blob_id, size, mtime, prev_hash, version_hash) VALUES (?,?,?,?,?,?,?)")
      .bind(user, ph, blobId, content.length, mtime, prev?.version_hash || null, vhash).run();
    return resp(null, existing ? 204 : 201, { ETag: `"${blobId}"` });
  }

  if (method === "MKCOL") {
    if (await getEntry(db, user, vk, path)) return resp("Already exists", 405);
    const parent = await getEntry(db, user, vk, parentOf(path));
    if (!parent || !parent.is_dir) return resp("Parent collection missing", 409);
    await putEntry(db, user, vk, path, 1, null, 0);
    return resp(null, 201);
  }

  if (method === "DELETE") {
    const e = await getEntry(db, user, vk, path);
    if (!e || path === "/") return resp("Not found", 404);
    const now = Date.now();
    const targets = e.is_dir
      ? (await allEntries(db, user, vk)).filter(c => c.path === path || c.path.startsWith(path + "/"))
      : [e];
    for (const t of targets)
      await db.prepare("UPDATE entries SET deleted_at=? WHERE username=? AND path_hash=?")
        .bind(now, user, await pathHash(vk, t.path)).run(); // soft delete: trash, blobs kept
    return resp(null, 204);
  }

  if (method === "MOVE" || method === "COPY") {
    const dest = req.headers.get("Destination");
    if (!dest) return resp("Destination required", 400);
    const destPath = davPath(new URL(dest, url.origin));
    if (!destPath || destPath === "/" || destPath === path) return resp("Bad destination", 400);
    const src = await getEntry(db, user, vk, path);
    if (!src) return resp("Not found", 404);
    const parent = await getEntry(db, user, vk, parentOf(destPath));
    if (!parent || !parent.is_dir) return resp("Parent collection missing", 409);
    const existingDest = await getEntry(db, user, vk, destPath);
    if (existingDest && (req.headers.get("Overwrite") || "T").toUpperCase() === "F") return resp("Destination exists", 412);
    const moving = src.is_dir
      ? (await allEntries(db, user, vk)).filter(c => c.path === path || c.path.startsWith(path + "/"))
          .sort((a, b) => a.path.length - b.path.length)
      : [src];
    if (existingDest) { // overwrite: trash destination tree first
      const now = Date.now();
      const dt = existingDest.is_dir
        ? (await allEntries(db, user, vk)).filter(c => c.path === destPath || c.path.startsWith(destPath + "/"))
        : [existingDest];
      for (const t of dt)
        await db.prepare("UPDATE entries SET deleted_at=? WHERE username=? AND path_hash=?")
          .bind(now, user, await pathHash(vk, t.path)).run();
    }
    for (const item of moving) {
      const np = destPath + item.path.slice(path.length);
      await putEntry(db, user, vk, np, item.is_dir, item.blob_id, item.size, item.chunked || 0);
      if (method === "MOVE")
        await db.prepare("UPDATE entries SET deleted_at=? WHERE username=? AND path_hash=?")
          .bind(Date.now(), user, await pathHash(vk, item.path)).run();
    }
    return resp(null, existingDest ? 204 : 201);
  }

  return resp("Method not allowed", 405);
}
