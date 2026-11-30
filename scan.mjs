// Public library entry point for the MoorAI detection engine.
//
// This barrel is the STABLE import surface for consumers (e.g. `import { buildEngine, decideText }
// from "moorai/scan"`). It re-exports only the public engine surface; internal files under cli/, src/,
// data/ may move freely as long as these names keep resolving here.

export { buildEngine, decideText } from "./cli/hook-core.mjs";

export { skillIntents } from "./cli/skill-analysis.mjs";

export { contentHash, NO_KEY } from "./cli/content-hash.mjs";

export { skillSurfaceKind, isSkillSurface } from "./data/skill-surface.js";
