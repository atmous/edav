import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import { handle } from "../src/core.js";

const raw = new DatabaseSync(":memory:");
raw.exec(readFileSync(new URL("../schema.sql", import.meta.url), "utf8"));
const DB = {
  prepare(sql) {
    const stmt = raw.prepare(sql);
    return {
      _args: [],
      bind(...a) { this._args = a.map(v => v instanceof Uint8Array ? Buffer.from(v) : v); return this; },
      async first() { return stmt.get(...this._args) ?? null; },
      async all() { return { results: stmt.all(...this._args) }; },
      async run() { stmt.run(...this._args); return { success: true }; },
    };
  },
};
const kvMap = new Map(); const kvMeta = new Map();
const env = { DB, BLOBS: {
  async get(k) { const v = kvMap.get(k); return v ? v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength) : null; },
  async put(k, v, o) { kvMap.set(k, new Uint8Array(v)); kvMeta.set(k, o?.metadata); },
  async list({ prefix }) { return { list_complete: true,
    keys: [...kvMap.keys()].filter(k => k.startsWith(prefix)).map(name => ({ name, metadata: kvMeta.get(name) })) }; },
  async delete(k) { kvMap.delete(k); kvMeta.delete(k); },
} };
const B = "https://localhost";
const auth = "Basic " + Buffer.from("alice:test-password-123456").toString("base64");
const req = (method, path, opts = {}) => handle(new Request(B + path, {
  method, headers: { Authorization: auth, ...(opts.headers || {}) }, body: opts.body,
}), env);
let fails = 0;
const check = (name, cond) => { console.log(cond ? "ok" : "FAIL", name); if (!cond) fails++; };

let r = await handle(new Request(B + "/api/bootstrap", { method: "POST", body: JSON.stringify({ username: "alice", password: "test-password-123456" }) }), env);
check("bootstrap 201", r.status === 201);
r = await handle(new Request(B + "/api/bootstrap", { method: "POST", body: JSON.stringify({ username: "x", password: "test-password-123456" }) }), env);
check("bootstrap closed 409", r.status === 409);
r = await handle(new Request(B + "/dav/", { method: "PROPFIND", headers: { Authorization: "Basic " + Buffer.from("alice:wrong-password-12345").toString("base64") } }), env);
check("wrong password 401", r.status === 401);

check("MKCOL", (await req("MKCOL", "/dav/configs")).status === 201);
check("PUT", (await req("PUT", "/dav/configs/v2ray.json", { body: '{"node":"secret"}' })).status === 201);
check("PUT same content dedup", (await req("PUT", "/dav/configs/copy.json", { body: '{"node":"secret"}' })).status === 201);
const blobCount = kvMap.size;
check("dedup: 1 blob for 2 files", blobCount === 1);
r = await req("GET", "/dav/configs/v2ray.json");
check("GET roundtrip", (await r.text()) === '{"node":"secret"}');
const etag = r.headers.get("ETag");
check("ETag present", !!etag);
check("If-None-Match 304", (await req("GET", "/dav/configs/v2ray.json", { headers: { "If-None-Match": etag } })).status === 304);
r = await req("PROPFIND", "/dav/configs/", { headers: { Depth: "1" } });
const xml = await r.text();
check("PROPFIND lists files", r.status === 207 && xml.includes("v2ray.json") && xml.includes("copy.json"));
check("MOVE", (await req("MOVE", "/dav/configs/copy.json", { headers: { Destination: B + "/dav/configs/moved.json" } })).status === 201);
check("moved GET", (await (await req("GET", "/dav/configs/moved.json")).text()) === '{"node":"secret"}');
check("COPY", (await req("COPY", "/dav/configs/moved.json", { headers: { Destination: B + "/dav/configs/copied.json" } })).status === 201);
check("PUT overwrite 204", (await req("PUT", "/dav/configs/v2ray.json", { body: '{"node":"v2"}' })).status === 204);
const versions = raw.prepare("SELECT COUNT(*) c FROM versions").get().c;
check("version history recorded", versions >= 3);
check("DELETE", (await req("DELETE", "/dav/configs/copied.json")).status === 204);
check("deleted GET 404", (await req("GET", "/dav/configs/copied.json")).status === 404);
check("LOCK", (await req("LOCK", "/dav/configs/v2ray.json")).status === 200);
check("OPTIONS DAV", (await req("OPTIONS", "/dav/")).headers.get("DAV") === "1, 2");
// storage must not contain plaintext path or content
const dump = JSON.stringify(raw.prepare("SELECT path_enc FROM entries").all()) +
  Buffer.from([...kvMap.values()][0]).toString("latin1");
check("no plaintext path/content at rest", !dump.includes("v2ray") && !dump.includes("secret"));
// password change: rewrap only
r = await req("POST", "/api/password", { body: JSON.stringify({ newPassword: "new-password-1234567" }) });
check("password change", r.status === 200);
const auth2 = "Basic " + Buffer.from("alice:new-password-1234567").toString("base64");
r = await handle(new Request(B + "/dav/configs/v2ray.json", { headers: { Authorization: auth2 } }), env);
check("GET with new password", (await r.text()) === '{"node":"v2"}');
// chunked large file (3.5MB random)
const big = new Uint8Array(3_500_000);
for (let i = 0; i < big.length; i += 65536) crypto.getRandomValues(big.subarray(i, i + 65536));
const req2 = (m, p, o = {}) => handle(new Request(B + p, { method: m, headers: { Authorization: auth2 }, body: o.body }), env);
check("PUT 3.5MB to KV", (await req2("PUT", "/dav/configs/big.bin", { body: big })).status === 201);
r = await req2("GET", "/dav/configs/big.bin");
const back = new Uint8Array(await r.arrayBuffer());
check("GET 3.5MB roundtrip", back.length === big.length && back.every((v, i) => v === big[i]));
// GC: orphan blob swept, referenced kept
kvMap.set("alice:orphan", new Uint8Array(10));
kvMeta.set("alice:orphan", { t: Date.now() - 30 * 864e5, size: 10 });
r = await handle(new Request(B + "/api/gc", { method: "POST", headers: { Authorization: auth2 },
  body: JSON.stringify({ dryRun: false, graceDays: 7, keepVersions: 10 }) }), env);
const gcRes = await r.json();
check("GC sweeps orphan only", gcRes.candidates === 1 && !kvMap.has("alice:orphan") && kvMap.size > 0);
// size limits via env
const envLim = { DB, MAX_FILE_BYTES: "10", MAX_TOTAL_BYTES: "25", MAX_FILES: "2" };
const reqLim = (method, path, opts = {}) => handle(new Request(B + path, {
  method, headers: { Authorization: auth2, ...(opts.headers || {}) }, body: opts.body }), envLim);
check("oversize PUT 413", (await reqLim("PUT", "/dav/configs/big.bin", { body: "x".repeat(11) })).status === 413);
console.log(fails ? `${fails} FAILURES` : "ALL PASS");
process.exit(fails ? 1 : 0);
