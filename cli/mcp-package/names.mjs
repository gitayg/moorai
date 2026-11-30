// The package NAME check for a registry MCP server: offline, from the name alone (no download, no
// registry request). A documented malicious or hallucinated name, a near-miss of a popular library, or a
// name from the other ecosystem (data/popular-packages.js classifyPackage). Used by the first-seen MCP
// server reputation (cli/mcp-reputation.mjs).
import { classifyPackage } from "../../data/popular-packages.js";

export const NAME_CODES = Object.freeze({
  "pkg-known-malicious": { category: "typosquat", tier: "block" },
  "pkg-typosquat": { category: "typosquat", tier: "justify" },
  "pkg-ecosystem-confusion": { category: "typosquat", tier: "notify" }
});

const finding = (id) => ({ threatId: id, category: NAME_CODES[id].category, tier: NAME_CODES[id].tier });

// ref: { ecosystem: "npm" | "pypi", name } → [{ threatId, category, tier }]
export function nameFindings(ref) {
  const v = classifyPackage(ref.name, ref.ecosystem);
  if (v === "malicious") return [finding("pkg-known-malicious")];
  if (v === "typosquat") return [finding("pkg-typosquat")];
  if (v === "confused") return [finding("pkg-ecosystem-confusion")];
  return [];
}
