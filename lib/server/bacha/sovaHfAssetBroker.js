"use strict";

const { APPROVED_SOVA_CATALOG, resolveSovaCatalogEntry } = require("./modelCatalog");
const { ApiError } = require("./authCore");
const NAMES = new Set(["manifest.json", "manifest.json.sig", "SHA256SUMS", "provenance.json",
  "provenance.json.sig", "sova-int8.onnx", "tokenizer.json", "labels.json"]);
const CDN = new Set(["cdn-lfs.huggingface.co", "cdn-lfs.hf.co", "cdn-lfs-us-1.hf.co",
  "cdn-lfs-eu-1.hf.co", "cas-bridge.xethub.hf.co"]);
const INLINE_CAP = 2 * 1024 * 1024;

function isAllowedCdn(value) {
  try {
    const u = new URL(value);
    return u.protocol === "https:" && !u.username && !u.password && !u.port && CDN.has(u.hostname);
  } catch { return false; }
}

/** Called only after normal session and App Check validation in httpApi. No user text or
 * per-user Firestore writes. Only the currently eligible approved stable entry is deliverable.
 * The HF token never leaves the server. Large artifacts use short-lived CDN URLs rather than
 * routing model bytes through Vercel. Do not log these capability URLs. */
async function handleStableModelAsset(request, { catalog = APPROVED_SOVA_CATALOG, fetchImpl = fetch,
  token = process.env.SOVA_HF_READ_TOKEN } = {}) {
  const q = new URL(request.url).searchParams;
  const name = q.get("name");
  const generation = Number(q.get("generation"));
  if (!NAMES.has(name) || !Number.isSafeInteger(generation) || generation < 1)
    throw new ApiError(400, "invalid-argument", "Invalid model asset request.");
  const entry = resolveSovaCatalogEntry({ channel: "stable", appVersion: q.get("appVersion"),
    sdkVersion: q.get("sdkVersion"), catalog });
  if (!entry || entry.generation !== generation || !entry.hf_revision ||
      !/^[a-f0-9]{40}$/.test(entry.hf_revision))
    throw new ApiError(404, "not-found", "No approved compatible model asset.");
  if (!token) throw new ApiError(503, "unavailable", "Model delivery not configured.");
  const url = "https://huggingface.co/ultronstudio/SOVA/resolve/" + entry.hf_revision + "/" + name;
  let response;
  let current = url;
  for (let hop = 0; hop <= 3; hop++) {
    try {
      response = await fetchImpl(current, { headers: { Authorization: "Bearer " + token },
        redirect: "manual", cache: "no-store", signal: AbortSignal.timeout(20000) });
    } catch { throw new ApiError(503, "unavailable", "Model storage unavailable."); }
    if (![301, 302, 303, 307, 308].includes(response.status)) break;
    const target = response.headers.get("location");
    await response.body?.cancel();
    if (isAllowedCdn(target)) return { ok: true, downloadUrl: target };
    let next;
    try { next = new URL(target, current); } catch { throw new ApiError(503, "unavailable", "Invalid model storage redirect."); }
    // Normal HF git files redirect to a same-origin resolve-cache endpoint. The HF
    // credential may follow only the exact pinned repo/revision/file, never a CDN.
    const expected = "/api/resolve-cache/models/ultronstudio/SOVA/" + entry.hf_revision + "/" + name;
    if (next.origin !== "https://huggingface.co" || next.username || next.password ||
        next.pathname !== expected || hop === 3)
      throw new ApiError(503, "unavailable", "Unexpected model storage redirect.");
    current = next.href;
  }
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    throw new ApiError(503, "unavailable", "Model asset unavailable.");
  }
  // Small metadata may be returned inline by HF rather than through a CDN redirect.
  // Never proxy large model data through the server.
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > INLINE_CAP) throw new ApiError(503, "unavailable", "Model asset needs CDN delivery.");
      chunks.push(Buffer.from(value));
    }
  } finally { await reader.cancel().catch(() => {}); }
  if (!size) throw new ApiError(503, "unavailable", "Empty model asset.");
  return { ok: true, dataBase64: Buffer.concat(chunks).toString("base64") };
}

module.exports = { handleStableModelAsset, isAllowedCdn };
