// Model files on disk, for provenance pinning (cli/model-pins.mjs, cli/model-pins-hook.mjs): which files
// under a path are model files, what format each one is (from its first bytes, then its extension), and
// its sha256. Nothing here parses or judges a model's contents.
//
//   pickle family  .pkl .pickle .joblib, legacy (non-zip) .pt/.pth/.ckpt/.bin
//   PyTorch zip    .pt .pth .bin .ckpt
//   Keras          .keras, .h5/.hdf5
//   TF SavedModel  saved_model.pb
//   ONNX           .onnx
//   GGUF           .gguf, and extension-less files with the GGUF magic (Ollama blobs)
//   SafeTensors    .safetensors
import { readdirSync, statSync, lstatSync, realpathSync, openSync, readSync, closeSync } from "node:fs";
import { createHash } from "node:crypto";
import { basename, extname, join } from "node:path";

export const FILE_LIMITS = Object.freeze({
  maxFileBytes: 64 * 1024 ** 3,    // a file past this is not hashed
  maxFiles: 2000,                  // a directory walk stops after this many candidate files
  maxTotalBytes: 256 * 1024 ** 3,  // …or after this many bytes of candidates
  maxDepth: 12,                    // directory depth
  maxEntries: 200_000              // directory entries visited
});

const PICKLE_EXT = new Set([".pkl", ".pickle", ".joblib"]);
const TORCH_EXT = new Set([".pt", ".pth", ".bin", ".ckpt"]);
export const MODEL_EXTENSIONS = new Set([...PICKLE_EXT, ...TORCH_EXT, ".keras", ".h5", ".hdf5", ".onnx", ".gguf", ".safetensors"]);

export const isSavedModel = (p) => basename(p) === "saved_model.pb";
export const isModelPath = (p) => MODEL_EXTENSIONS.has(extname(p).toLowerCase()) || isSavedModel(p);

// ---- format sniffs (header bytes only) ----
const HDF5_SIG = Buffer.from([0x89, 0x48, 0x44, 0x46, 0x0d, 0x0a, 0x1a, 0x0a]);
const SAFETENSORS_MAX_HEADER = 100_000_000;
export const looksLikeGguf = (h) => !!h && h.length >= 4 && h.toString("latin1", 0, 4) === "GGUF";
export const looksLikeZip = (h) => !!h && h.length >= 4 && h.readUInt32LE(0) === 0x04034b50;
export const looksLikePickle = (h) => !!h && h.length >= 2 && h[0] === 0x80 && h[1] >= 2 && h[1] <= 5;
export function looksLikeSafetensors(h, size) {
  if (!h || h.length < 9) return false;
  const n = Number(h.readBigUInt64LE(0));
  return n > 1 && n <= SAFETENSORS_MAX_HEADER && n + 8 <= size && h[8] === 0x7b;
}
function looksLikeHdf5(src) {
  for (const off of [0, 512, 1024, 2048, 4096]) {
    if (off + 8 > src.size) break;
    if (src.read(off, 8).equals(HDF5_SIG)) return true;
  }
  return false;
}

export function sha256File(path) {
  const h = createHash("sha256");
  const fd = openSync(path, "r");
  try {
    const buf = Buffer.alloc(4 * 1024 * 1024);
    let n;
    while ((n = readSync(fd, buf, 0, buf.length, null)) > 0) h.update(buf.subarray(0, n));
  } finally { closeSync(fd); }
  return h.digest("hex");
}

// src: a byte source (cli/byte-source.mjs). Sniffs the bytes, then the extension. → format id or null.
export function detectFormat(path, src) {
  const ext = extname(path).toLowerCase();
  const h = src.read(0, Math.min(16, src.size));
  if (isSavedModel(path)) return "tf-savedmodel";
  if (ext === ".onnx") return "onnx";
  if (looksLikeGguf(h)) return "gguf";
  if (looksLikeZip(h)) return ext === ".keras" ? "keras" : "zip";
  if (looksLikeSafetensors(h, src.size)) return "safetensors";
  if (looksLikeHdf5(src)) return "keras-h5";
  if (looksLikePickle(h)) return TORCH_EXT.has(ext) ? "pytorch-legacy" : "pickle";
  if (PICKLE_EXT.has(ext) || (TORCH_EXT.has(ext) && ext !== ".bin")) return TORCH_EXT.has(ext) ? "pytorch-legacy" : "pickle";
  if (ext === ".gguf") return "gguf";
  if (ext === ".safetensors") return "safetensors";
  if (ext === ".keras") return "keras";
  if (ext === ".h5" || ext === ".hdf5") return "keras-h5";
  return null;
}

// An extension-less file is a candidate when its first bytes are a GGUF, zip, pickle, SafeTensors or
// HDF5 header (Ollama and Hugging Face store blobs under content hashes, with no extension).
function sniffCandidate(path, size) {
  if (size < 8) return false;
  let fd;
  try {
    fd = openSync(path, "r");
    const b = Buffer.alloc(16);
    const n = readSync(fd, b, 0, 16, 0);
    const h = b.subarray(0, n);
    return looksLikeGguf(h) || looksLikeZip(h) || looksLikePickle(h) || looksLikeSafetensors(h, size) || h.subarray(0, 8).equals(HDF5_SIG);
  } catch { return false; } finally { if (fd != null) try { closeSync(fd); } catch { /* closed */ } }
}

// Candidate model files under a path. Symlinked directories are not followed; a symlinked file is
// followed and de-duplicated by its real path. `since` (ms) keeps files modified at or after it.
// → { files: [{ path, size, mtimeMs }], truncated: { files, bytes, entries } }
export function findModelFiles(root, { limits = FILE_LIMITS, since = 0, sniff = true } = {}) {
  const out = [], seen = new Set();
  const truncated = { files: false, bytes: false, entries: false };
  let total = 0, entries = 0;
  const consider = (p, st) => {
    if (since && st.mtimeMs < since) return;
    if (!isModelPath(p) && !(sniff && !extname(p) && sniffCandidate(p, st.size))) return;
    let real = p;
    try { real = realpathSync(p); } catch { /* keep p */ }
    if (seen.has(real)) return;
    if (out.length >= limits.maxFiles) { truncated.files = true; return; }
    if (total + Math.min(st.size, limits.maxFileBytes) > limits.maxTotalBytes) { truncated.bytes = true; return; }
    seen.add(real);
    total += Math.min(st.size, limits.maxFileBytes);
    out.push({ path: p, size: st.size, mtimeMs: st.mtimeMs });
  };
  let rootSt;
  try { rootSt = statSync(root); } catch { return { files: out, truncated }; }
  if (rootSt.isFile()) { consider(root, rootSt); return { files: out, truncated }; }
  const walk = (dir, depth) => {
    if (depth > limits.maxDepth || truncated.files || truncated.bytes) return;
    let list;
    try { list = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    list.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const d of list) {
      if (++entries > limits.maxEntries) { truncated.entries = true; return; }
      const p = join(dir, d.name);
      if (d.isDirectory()) { walk(p, depth + 1); continue; }
      let st;
      try { st = d.isSymbolicLink() ? statSync(p) : lstatSync(p); } catch { continue; }
      if (st.isFile()) consider(p, st);
      if (truncated.files || truncated.bytes) return;
    }
  };
  walk(root, 0);
  return { files: out, truncated };
}
