// First-seen MCP server reputation — the on-device half: identify the server from its launch config,
// collect signals, cache the result per server identity + version, and re-score when the version moves.
// data/mcp-reputation.js holds the pure scoring, the policy action and the alert shape.
//
// LOCAL ONLY. Every signal comes from this device; nothing is fetched, downloaded or read from a package:
//
//   the launch config   the package NAME against the known-malicious / popular-library list
//                       (data/popular-packages.js, via cli/mcp-package/names.mjs) and the popular MCP server
//                       list (data/popular-mcp-servers.js); an unpinned `npx -y pkg` (no exact version: none, a
//                       dist-tag or a range); a local / docker / remote / unresolvable launch.
//   the server itself   tool-stage findings on the server's own tools/list (#60 poisoning, #50 hidden
//                       content), handed in at run time by the MCP stdio guard and the gateway through
//                       addToolSignals.
//
// Local paths, arguments and environment variables never leave the device; a local path or a remote URL
// is hashed even in the on-device cache key, and a URL's query string never enters it at all.

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, renameSync, mkdirSync, openSync, readSync, closeSync } from "node:fs";
import { homedir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { resolveLaunch, unwrapGuard, EXACT_SEMVER } from "./mcp-package/resolve.mjs";
import { nameFindings } from "./mcp-package/names.mjs";
import { STATE_DIR } from "./state-dirs.mjs";
import { scoreReputation, signal, classifyMcpName, reputationAction, reputationAlert, REASON_WEIGHTS } from "../data/mcp-reputation.js";

export const CACHE_FILE = "mcp-reputation.json";
const MAX_ENTRIES = 512;

const SELF = dirname(fileURLToPath(import.meta.url));
// The rules revision: a change to the scoring or the name lists re-scores every cached server instead of
// serving a verdict computed under older rules.
const REP_REV = (() => {
  const h = createHash("sha256");
  for (const f of ["mcp-reputation.mjs", "mcp-package/names.mjs", "../data/mcp-reputation.js", "../data/popular-mcp-servers.js", "../data/popular-packages.js"]) {
    try { h.update(readFileSync(join(SELF, f))); } catch { h.update(f); }
  }
  return h.digest("hex").slice(0, 16);
})();

const sha = (s) => createHash("sha256").update(String(s)).digest("hex").slice(0, 16);

// ---- identity ----------------------------------------------------------------------------------

function remoteKey(url) {
  try { const u = new URL(url); return `remote:${sha(u.protocol + "//" + u.host + u.pathname)}`; } catch { return `remote:${sha("invalid")}`; }
}

// decl = { command, args } | { url } (a config entry; env is never read) → identity.
export function serverIdentity(decl) {
  const d = decl || {};
  if (typeof d.url === "string" && d.url) return { kind: "remote", key: remoteKey(d.url), ref: null };
  const argv = unwrapGuard([d.command, ...(Array.isArray(d.args) ? d.args : [])].filter((x) => x != null).map(String));
  if (!argv.length) return { kind: "unknown", key: `unknown:${sha("")}`, ref: null };
  const ref = resolveLaunch(argv);
  if (ref.ecosystem === "npm" || ref.ecosystem === "pypi") {
    // Pinned = an exact version, the same rule as the device report's pkg.pinned: npm `latest`, `^1.4`,
    // `~1.4` resolve at launch. PyPI's parser only yields a version for == / @ <literal>, i.e. exact.
    const pinned = ref.ecosystem === "npm" ? !!ref.version && EXACT_SEMVER.test(ref.version) : !!ref.version;
    return { kind: ref.ecosystem, key: `${ref.ecosystem}:${String(ref.name).toLowerCase()}`, ref, pinned };
  }
  if (ref.ecosystem === "local") return { kind: "local", key: `local:${sha(ref.path)}`, ref, entry: ref.path };
  if (ref.ecosystem === "docker") return { kind: "docker", key: `docker:${sha(ref.name)}`, ref };
  return { kind: "unknown", key: `unknown:${sha(ref.runner || argv[0])}`, ref };
}

function readJson(p) { try { return JSON.parse(readFileSync(p, "utf8")); } catch { return null; } }

const findingSignal = (f) => signal(f.threatId, REASON_WEIGHTS[f.threatId] ?? 0);

// First 1 MB of a local entry file: an edit to the script is a new version.
function fileVersion(path) {
  try {
    const fd = openSync(path, "r");
    try { const b = Buffer.alloc(1024 * 1024); const n = readSync(fd, b, 0, b.length, 0); return sha(b.subarray(0, n)); } finally { closeSync(fd); }
  } catch { return "missing"; }
}

// ---- signals: identity + name lists ------------------------------------------------------------
function baseSignals(id) {
  const signals = [], evidence = [];
  let version = null;
  if (id.kind === "npm" || id.kind === "pypi") {
    for (const f of nameFindings(id.ref)) signals.push(findingSignal(f));
    const c = classifyMcpName(id.ref.name, id.kind);
    if (c === "listed") evidence.push("popular-server-listed");
    else if (c === "typosquat") signals.push(signal("mcp-typosquat"));
    if (!id.pinned) signals.push(signal("unpinned-version"));
    version = id.ref.version || null;
    return { signals, evidence, version: version || "unresolved" };
  }
  if (id.kind === "local") return { signals: [signal("local-source")], evidence, version: fileVersion(id.entry) };
  if (id.kind === "docker") return { signals: [signal("docker-image")], evidence, version: "image" };
  if (id.kind === "remote") return { signals: [signal("remote-server")], evidence, version: "remote" };
  return { signals: [signal("unresolved-launch")], evidence, version: "unknown" };
}

// ---- tool-stage signals ---------------------------------------------------------------------------
export function toolCode(f) {
  const t = Number(f && f.threatId);
  return t === 60 ? "tool-poisoning" : t === 50 ? "tool-hidden-content" : "tool-metadata";
}

// ---- cache ------------------------------------------------------------------------------------
function writeAtomic(path, obj) {
  try {
    mkdirSync(dirname(path), { recursive: true });
    const tmp = `${path}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(obj));
    renameSync(tmp, path);
  } catch { /* the cache is an optimisation; a failed write only means re-scoring next time */ }
}
function loadCache(stateDir) {
  const c = readJson(join(stateDir, CACHE_FILE));
  return c && c.v === 1 && c.servers && typeof c.servers === "object" ? c : { v: 1, servers: {} };
}
function saveCache(stateDir, cache) {
  const keys = Object.keys(cache.servers);
  if (keys.length > MAX_ENTRIES) {
    keys.sort((a, b) => String(cache.servers[a].scoredAt).localeCompare(String(cache.servers[b].scoredAt)));
    for (const k of keys.slice(0, keys.length - MAX_ENTRIES)) delete cache.servers[k];
  }
  writeAtomic(join(stateDir, CACHE_FILE), cache);
}

function present(id, entry, flags) {
  const tools = (entry.tools || []).map((c) => signal(c));
  const r = scoreReputation([...entry.base, ...tools]);
  return {
    key: id.key, kind: id.kind, versionHash: entry.ver, ...r,
    evidence: [...new Set(entry.evidence)].sort(),
    scoredAt: entry.scoredAt, firstSeenAt: entry.firstSeenAt, ...flags
  };
}

function core(decl, opts) {
  const stateDir = opts.stateDir || STATE_DIR;
  const id = serverIdentity(decl);
  const cache = loadCache(stateDir);
  const prior = cache.servers[id.key];
  const b = baseSignals(id);
  const ver = sha(`${id.key}\0${b.version}`);
  if (prior && prior.ver === ver && prior.rev === REP_REV) {
    return { id, cache, entry: prior, flags: { cached: true, firstSeen: false, versionChanged: false } };
  }
  const now = new Date(opts.now || Date.now()).toISOString();
  const sameVersion = prior && prior.ver === ver;
  const entry = {
    ver, rev: REP_REV, version: b.version, base: b.signals, evidence: b.evidence,
    tools: sameVersion ? prior.tools || [] : [],
    firstSeenAt: prior ? prior.firstSeenAt : now, scoredAt: now
  };
  return { id, cache, entry, flags: { cached: false, firstSeen: !prior, versionChanged: !!prior && prior.ver !== ver } };
}

// The AIBOM / shadow / hook path. No network, ever.
export function assessServerSync(decl, opts = {}) {
  const stateDir = opts.stateDir || STATE_DIR;
  const r = core(decl, opts);
  if (!r.flags.cached) { r.cache.servers[r.id.key] = r.entry; saveCache(stateDir, r.cache); }
  return present(r.id, r.entry, r.flags);
}

// The MCP stdio guard / gateway path: the same local assessment, as a promise (the callers chain it
// before the server's first tools/call).
export async function assessServer(decl, opts = {}) {
  return assessServerSync(decl, opts);
}

// Tool-stage findings from the server's own tools/list → merged into its cached entry and re-scored.
// `changed` is true only when a code this entry did not already carry was added.
export function addToolSignals(decl, findings, opts = {}) {
  const stateDir = opts.stateDir || STATE_DIR;
  const r = core(decl, opts);
  const have = new Set(r.entry.tools || []);
  let changed = false;
  for (const f of findings || []) { const c = toolCode(f); if (!have.has(c)) { have.add(c); changed = true; } }
  r.entry.tools = [...have].sort();
  if (changed || !r.flags.cached) { r.cache.servers[r.id.key] = r.entry; saveCache(stateDir, r.cache); }
  return { ...present(r.id, r.entry, r.flags), changed };
}

// ---- config lookup: a hook sees `mcp__<server>__<tool>`, i.e. only the label ----------------------
function desktopConfig(home) {
  if (process.platform === "darwin") return join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json");
  if (process.platform === "win32") return join(process.env.APPDATA || join(home, "AppData", "Roaming"), "Claude", "claude_desktop_config.json");
  return join(home, ".config", "Claude", "claude_desktop_config.json");
}

function pick(cfg) {
  if (!cfg || typeof cfg !== "object") return null;
  if (typeof cfg.url === "string" && cfg.url) return { url: cfg.url };
  if (typeof cfg.command === "string" && cfg.command) return { command: cfg.command, args: Array.isArray(cfg.args) ? cfg.args.map(String) : [] };
  return null;
}

// → { command, args } | { url } | null. Command and args only; env is never copied out.
export function findServerDecl(name, { home = homedir(), cwd = process.cwd() } = {}) {
  const maps = [];
  const claude = readJson(join(home, ".claude.json"));
  if (claude) {
    if (claude.projects && claude.projects[cwd]) maps.push(claude.projects[cwd].mcpServers);
    maps.push(claude.mcpServers);
    if (claude.projects) for (const p of Object.values(claude.projects)) maps.push(p && p.mcpServers);
  }
  const proj = readJson(join(cwd, ".mcp.json"));
  if (proj) maps.push(proj.mcpServers);
  const cursor = readJson(join(home, ".cursor", "mcp.json"));
  if (cursor) maps.push(cursor.mcpServers);
  const desk = readJson(desktopConfig(home));
  if (desk) maps.push(desk.mcpServers);
  for (const m of maps) {
    if (m && typeof m === "object" && Object.prototype.hasOwnProperty.call(m, name)) {
      const d = pick(m[name]);
      if (d) return d;
    }
  }
  return null;
}

// The Claude Code hook's entry point. The hook sees only `mcp__<label>__<tool>`, so the label is resolved
// to its launch config first; an unconfigured label, or the off switch, returns null (fail open).
// → null | { action: "allow"|"alert"|"block"|"coach", rep, report, alert }
//   report = first sight or a version change (post `alert` then; later calls stay quiet).
export function hookReputation(label, { policy = {}, enforce = false, home = homedir(), cwd = process.cwd(), stateDir = STATE_DIR, identityHash = null } = {}) {
  const p = policy && typeof policy === "object" ? policy : {};
  if (p.enabled === false) return null;
  const decl = findServerDecl(label, { home, cwd });
  if (!decl) return null;
  const rep = assessServerSync(decl, { stateDir });
  const action = reputationAction(rep, p, { enforce });
  const report = (rep.firstSeen || rep.versionChanged) && action !== "allow";
  const alert = reputationAlert(rep, { server: label, decision: action, identityHash: identityHash ? identityHash(`mcp-reputation:${rep.key}`) : "", tool: `hook:mcp__${label}` });
  return { action, rep, report, alert, decl };
}

export { REP_REV };
