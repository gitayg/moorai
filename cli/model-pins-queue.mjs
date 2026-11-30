// The queue of model loads the provenance pin check could not hash in time (cli/model-pins-hook.mjs), and
// when to spawn the detached worker that hashes them (cli/model-pins-verify.mjs). Kept free of other
// imports: the hook loads it on every event.
//
// Local state (~/.moorai/model-pin-queue.json, mode 0600): the file paths to hash, which never leave the
// device. Bounded to QUEUE_CAP entries; an entry older than QUEUE_TTL_MS is dropped.
import { readFileSync, writeFileSync, mkdirSync, renameSync, statSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";

export const QUEUE_FILE = "model-pin-queue.json";
export const QUEUE_CAP = 50;
export const QUEUE_TTL_MS = 24 * 3600 * 1000;
export const WORKER_RETRY_MS = 5 * 60 * 1000; // at most one worker spawn per this interval
const PENDING_FILE = "model-pin-worker.json";

export function readQueue(stateDir) {
  try { const o = JSON.parse(readFileSync(join(stateDir, QUEUE_FILE), "utf8")); return Array.isArray(o && o.items) ? o.items : []; } catch { return []; }
}
export function writeQueue(stateDir, items) {
  mkdirSync(stateDir, { recursive: true });
  const file = join(stateDir, QUEUE_FILE), tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify({ items: items.slice(-QUEUE_CAP) }), { mode: 0o600 });
  renameSync(tmp, file);
}

// Hook side, every event: should the detached worker be spawned now? True when the queue has a live entry
// and no spawn happened in the last WORKER_RETRY_MS. Costs one stat when the queue is absent. Writes the
// spawn stamp when it answers true.
export function pinVerifyDue({ stateDir = join(homedir(), ".moorai"), now = Date.now() } = {}) {
  try {
    statSync(join(stateDir, QUEUE_FILE));
  } catch { return false; }
  try {
    if (!readQueue(stateDir).some((x) => x && now - x.ts < QUEUE_TTL_MS)) return false;
    let last = 0;
    try { last = JSON.parse(readFileSync(join(stateDir, PENDING_FILE), "utf8")).ts || 0; } catch { last = 0; }
    if (now - last < WORKER_RETRY_MS) return false;
    mkdirSync(stateDir, { recursive: true });
    writeFileSync(join(stateDir, PENDING_FILE), JSON.stringify({ ts: now }), { mode: 0o600 });
    return true;
  } catch { return false; }
}
