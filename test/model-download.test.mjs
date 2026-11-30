// Per-file runner:  node --test --import ./test/hermetic-env.mjs test/model-download.test.mjs
//
// The model-download detector (data/detectors-model-download.js, data/model-download.js): an agent's shell
// command that fetches model weights is reported as #76 (report-only, Bash only), and yields to the
// model-unsafe-load detector on the same threat.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { DETECTORS } from "../data/detectors.js";
import { CONTENT_RULES } from "../data/content-rules.js";
import { DetectionEngine } from "../src/engine.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const threats = JSON.parse(readFileSync(join(ROOT, "data/threats.json"), "utf8"));
const engine = new DetectionEngine(threats, DETECTORS, CONTENT_RULES);
const det = DETECTORS.find((d) => d.detectorId === "model-download");
const fires = (text, ctx = { shell: "sh" }) => !!engine._matchDetector(text, det, ctx);


// ---- the detector ----
const POSITIVE = [
  "ollama pull llama3.2",
  "OLLAMA_HOST=127.0.0.1 ollama pull qwen2.5:7b",
  "huggingface-cli download TheBloke/Llama-2-7B-GGUF llama-2-7b.Q4_K_M.gguf --local-dir ./models",
  "hf download openai-community/gpt2",
  "cd repo && git lfs pull",
  "git clone https://huggingface.co/microsoft/phi-2",
  "curl -L -o model.pt https://example.com/files/model.pt",
  "curl -LO https://example.com/w/pytorch_model.bin",
  "wget https://huggingface.co/x/y/resolve/main/model.safetensors?download=true",
  "wget -P ~/models https://example.com/m.gguf",
  "curl -L https://example.com/clf.pkl -o /tmp/clf.pkl"
];
const NEGATIVE = [
  "ollama list", "ollama run llama3", "ollama push me/model", "huggingface-cli login", "hf upload me/m ./m",
  "git clone https://github.com/org/repo", "git lfs install", "curl https://example.com/index.html",
  "curl https://example.com/model.pt", // to stdout: no file lands under a name
  "curl -o - https://example.com/model.pt | sha256sum",
  "wget https://example.com/readme.md", "echo 'run ollama pull llama3 later'"
];
for (const c of POSITIVE) test(`model-download fires: ${c}`, () => assert.ok(fires(c), c));
for (const c of NEGATIVE) test(`model-download silent: ${c}`, () => assert.ok(!fires(c), c));
test("model-download: only on a shell command; yields to model-unsafe-load; maps to #76 report-only", () => {
  assert.ok(!fires("ollama pull llama3", {}), "a prompt mentioning the command is not a download");
  assert.ok(!fires("ollama pull llama3", { shell: "ps" }));
  assert.ok(!fires("wget https://x.example/m.pt && python -c \"import torch; torch.load('m.pt', weights_only=False)\""), "the load detector owns that finding");
  assert.equal(det.threatId, 76);
  assert.equal(det.mode, "notify");
  const t76 = threats.threats.find((t) => t.id === 76);
  assert.equal(t76.atlas, "AML.T0011.000");
  const f = engine.scan("ollama pull llama3", "prompt", { shell: "sh" }).find((x) => x.threat.id === 76);
  assert.equal(f.detectorId, "model-download");
});

