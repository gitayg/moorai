// Background hashing for model provenance pinning (cli/model-pins.mjs). A load the PreToolUse hook could
// not hash within its budget (cli/model-pins-hook.mjs, HOOK_HASH_BUDGET_BYTES) is "unverified": asked or
// denied by mode, and queued here. A later hook event spawns the detached `moorai-hook.mjs modelpins`
// worker, and the daily posture run (cli/agent-posture.mjs) drains whatever is left; both hash the queued
// files off the hook path and write the sha256 to the hook's hash cache, so the next load of the same,
// unchanged file is decided from the cache.
//
// The queue: cli/model-pins-queue.mjs.
//
// What leaves the device: for a file that is not pinned, once per file content, threat #76 with reasonCode
// MODEL_NOT_APPROVED, the format, a size class, pinned false, verified, and the first 12 hex of its sha256.
// Never a path, a file name or a model name.
import { readFileSync, writeFileSync, mkdirSync, renameSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { FileSource } from "./byte-source.mjs";
import { detectFormat, sha256File, FILE_LIMITS } from "./model-files.mjs";
import { resolveModelPins, approvalOf, fileIdentity, rememberHashes, sizeClass, hashPrefix, MODEL_NOT_APPROVED } from "./model-pins.mjs";
import { systemConfig } from "./server-mode.mjs";
import { readQueue, writeQueue, QUEUE_FILE, QUEUE_TTL_MS } from "./model-pins-queue.mjs";

export const VERIFY_STATE = "model-pin-verify.json";
export const MAX_BYTES_PER_RUN = 32 * 1024 ** 3;
const STATE_CAP = 20_000;

function formatOf(path) {
  let src;
  try { src = new FileSource(path); return src.size ? detectFormat(path, src) : null; } catch { return null; } finally { if (src) try { src.close(); } catch { /* closed */ } }
}

function readAlerted(stateDir) {
  try { const o = JSON.parse(readFileSync(join(stateDir, VERIFY_STATE), "utf8")); return Array.isArray(o.alerted) ? o.alerted : []; } catch { return []; }
}

// Drains the queue. → { alerts, notes, commit(failed) }, or null when nothing is queued or pinning is off
// (an off pin mode drops the queue: there is nothing to verify against). write false: read-only, null.
export function pinVerifyPosture({ policy = null, stateDir = join(homedir(), ".moorai"), write = true, now = Date.now(), ts = new Date(now).toISOString(),
  maxBytes = MAX_BYTES_PER_RUN, hash = sha256File, admin } = {}) {
  if (!write) return null;
  const queue = readQueue(stateDir);
  if (!queue.length) return null;
  let adm = admin;
  if (adm === undefined) { try { adm = systemConfig(); } catch { adm = null; } }
  const pins = resolveModelPins(policy, { admin: adm, warn: () => {} });
  const keep = [], hashed = [], records = [];
  let budget = maxBytes;
  if (pins.mode !== "off") {
    for (const item of queue) {
      if (!item || typeof item.path !== "string" || now - item.ts >= QUEUE_TTL_MS) continue;
      const before = fileIdentity(item.path);
      if (!before || before.size > FILE_LIMITS.maxFileBytes) continue;
      if (before.size > budget) { keep.push(item); continue; }
      budget -= before.size;
      let sha;
      try { sha = hash(item.path); } catch { continue; }
      hashed.push({ before, path: item.path, sha256: sha });
      records.push({ sha256: sha, size: before.size, format: formatOf(item.path), approval: approvalOf(sha, pins) });
    }
  }
  const alerted = new Set(readAlerted(stateDir));
  const alerts = [];
  for (const r of records) {
    if (r.approval !== "not-approved") continue;
    const k = `pin:${r.sha256}`;
    if (alerted.has(k) || alerts.some((a) => a._k === k)) continue;
    const prefix = hashPrefix(r.sha256);
    alerts.push({
      _k: k, threatId: 76, reasonCode: MODEL_NOT_APPROVED, category: "Model file not approved", riskLevel: "Medium", stage: "inventory",
      tool: "load:model-pins", ts, contentHash: `model-pin:${prefix}`,
      modelFile: { format: r.format, verdict: "not-approved", sizeClass: sizeClass(r.size), pinned: false, verified: true, hashPrefix: prefix, mode: pins.mode, source: pins.source }
    });
  }
  for (const a of alerts) Object.defineProperty(a, "_k", { enumerable: false });

  const commit = (failed = []) => {
    const lost = new Set((Array.isArray(failed) ? failed : []).map((a) => a && a._k));
    const nextAlerted = [...new Set([...alerted, ...alerts.map((a) => a._k)])].filter((k) => !lost.has(k)).slice(-STATE_CAP);
    try {
      mkdirSync(stateDir, { recursive: true });
      const file = join(stateDir, VERIFY_STATE), tmp = `${file}.${process.pid}.tmp`;
      writeFileSync(tmp, JSON.stringify({ alerted: nextAlerted }), { mode: 0o600 });
      renameSync(tmp, file);
      rememberHashes(stateDir, hashed);
      // Re-read: the hook may have queued another load while this run hashed. Only the entries this run
      // finished (or dropped) leave the queue.
      const kept = new Set(keep.map((x) => `${x.path}|${x.ts}`));
      const done = new Set(queue.map((x) => `${x && x.path}|${x && x.ts}`).filter((k) => !kept.has(k)));
      writeQueue(stateDir, readQueue(stateDir).filter((x) => !done.has(`${x.path}|${x.ts}`)));
    } catch { /* a lost state file costs one re-hash and one repeated alert */ }
  };
  return { alerts, notes: { verified: records.length, pending: keep.length, queueFile: QUEUE_FILE }, commit };
}
