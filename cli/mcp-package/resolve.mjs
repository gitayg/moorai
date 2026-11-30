// MCP server launch command → package reference. Pure and offline: parses the launch argv only.
// Used by the runtime MCP checks (server reputation, package policy, local-write scope, AIBOM usage) and
// the device report's package details.

// An exact npm version (no range, no dist-tag).
export const EXACT_SEMVER = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

export function splitCommand(s) {
  const out = [];
  const re = /"((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(String(s)))) out.push(m[1] !== undefined ? m[1].replace(/\\(.)/g, "$1") : m[2] !== undefined ? m[2] : m[3]);
  return out;
}

const NPM_RUNNERS = {
  npx: { valueFlags: ["--registry", "--cache", "--userconfig", "-c", "--call"], pkgFlags: ["-p", "--package"] },
  bunx: { valueFlags: ["--registry"], pkgFlags: ["-p", "--package"] },
  "pnpm dlx": { valueFlags: ["--registry", "--reporter"], pkgFlags: ["--package"] },
  "yarn dlx": { valueFlags: [], pkgFlags: ["-p", "--package"] },
  "npm exec": { valueFlags: ["--registry", "-c", "--call", "-w", "--workspace"], pkgFlags: ["--package"] },
  "pnpx": { valueFlags: [], pkgFlags: ["--package"] }
};
const PY_VALUE_FLAGS = ["--python", "-p", "--with", "--with-requirements", "--with-editable", "--index-url", "-i", "--index",
  "--extra-index-url", "--default-index", "--find-links", "-f", "--constraints", "-c", "--overrides", "--directory",
  "--python-preference", "--cache-dir", "--config-file", "--pip-args", "--env-file", "--index-strategy", "--keyring-provider"];
const DOCKER_VALUE_FLAGS = new Set(["-e", "--env", "--env-file", "-v", "--volume", "--mount", "--name", "--network", "--net", "-p",
  "--publish", "-w", "--workdir", "--entrypoint", "-u", "--user", "--platform", "--pull", "-l", "--label", "--cap-add",
  "--cap-drop", "-m", "--memory", "--cpus", "--add-host", "--dns", "-h", "--hostname", "--security-opt", "--tmpfs",
  "--ulimit", "--device", "--gpus", "--runtime", "--restart", "--log-driver", "--log-opt", "--ipc", "--pid", "--shm-size"]);

function base(cmd) {
  return String(cmd).replace(/\\/g, "/").split("/").pop().replace(/\.(exe|cmd|bat)$/i, "").toLowerCase();
}

export function isPathLike(s) {
  return /^(\/|\.\.?[/\\]|~[/\\]|[a-zA-Z]:[/\\]|file:)/.test(String(s));
}

export function parseNpmSpec(spec) {
  const s = String(spec).trim();
  if (!s || isPathLike(s) || /^(git\+|git:|https?:|github:|gitlab:|bitbucket:|npm:)/i.test(s) || s.endsWith(".tgz")) return null;
  const at = s.lastIndexOf("@");
  const name = at > 0 ? s.slice(0, at) : s;
  const version = at > 0 ? s.slice(at + 1) || null : null;
  if (!/^(@[a-z0-9][\w.~-]*\/)?[a-z0-9][\w.~-]*$/i.test(name) || name.length > 214) return null;
  return { ecosystem: "npm", name, version };
}

export function parsePypiSpec(spec) {
  const s = String(spec).trim();
  if (!s || isPathLike(s) || /^(git\+|https?:)/i.test(s) || /\.(whl|tar\.gz|zip)$/i.test(s)) return null;
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(?:(==|@)\s*([A-Za-z0-9.!+_-]+)|[<>=!~].*)?$/.exec(s);
  if (!m) return null;
  return { ecosystem: "pypi", name: m[1], version: m[4] && m[4] !== "latest" ? m[4] : null };
}

// The package token an npm runner launches (the raw spec text), or null.
function npmToken(args, runner) {
  const { valueFlags, pkgFlags } = NPM_RUNNERS[runner];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { i++; return args[i] || null; }
    const eq = a.indexOf("=");
    const flag = eq > 0 ? a.slice(0, eq) : a;
    if (pkgFlags.includes(flag)) return eq > 0 ? a.slice(eq + 1) : args[i + 1] || "";
    if (a.startsWith("-")) { if (eq < 0 && valueFlags.includes(a)) i++; continue; }
    return a;
  }
  return null;
}

function pypiToken(args) {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const eq = a.indexOf("=");
    const flag = a.startsWith("-") && eq > 0 ? a.slice(0, eq) : a;
    if (flag === "--from" || flag === "--spec") return eq > 0 ? a.slice(eq + 1) : args[i + 1] || "";
    if (a === "--") { i++; return args[i] || null; }
    if (a.startsWith("-")) { if (eq < 0 && PY_VALUE_FLAGS.includes(a)) i++; continue; }
    return a;
  }
  return null;
}

function npmFromArgs(args, runner, unknown) {
  const spec = npmToken(args, runner);
  return { ref: (spec ? parseNpmSpec(spec) : null) || unknown, spec };
}

function pypiFromArgs(args, unknown) {
  const spec = pypiToken(args);
  return { ref: (spec ? parsePypiSpec(spec) : null) || unknown, spec };
}

function dockerImage(args) {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith("-")) { if (!a.includes("=") && DOCKER_VALUE_FLAGS.has(a)) i++; continue; }
    return a;
  }
  return null;
}

function firstNonFlag(args) {
  return args.find((a) => !a.startsWith("-")) || null;
}

// A server already wrapped by `mcp-proxy/install.mjs` is `node …/moorai-mcp-guard.mjs [--server x] -- real…`.
export function unwrapGuard(argv) {
  const i = argv.findIndex((a) => /moorai-mcp-guard\.mjs$/.test(String(a)));
  if (i < 0) return argv;
  const sep = argv.indexOf("--", i);
  return sep >= 0 ? argv.slice(sep + 1) : argv;
}

// argv (command + args) → a package reference, or {ecosystem:"unknown"}.
export function resolveLaunch(argvIn) {
  return launchSpec(argvIn).ref;
}

// argv → { ref: resolveLaunch's answer, spec: the raw package token a registry runner (npx, uvx …) was
// given, or null }.
function launchSpec(argvIn) {
  let argv = argvIn.slice();
  const b0 = base(argv[0] || "");
  if (b0 === "cmd" && /^\/c$/i.test(argv[1] || "")) argv = argv.slice(2);
  else if ((b0 === "sh" || b0 === "bash" || b0 === "zsh") && argv[1] === "-c" && argv[2]) argv = splitCommand(argv[2]);
  const none = (ref) => ({ ref, spec: null });
  if (!argv.length) return none({ ecosystem: "unknown" });
  const cmd = base(argv[0]);
  const rest = argv.slice(1);
  const unknown = { ecosystem: "unknown", runner: cmd };

  if (cmd === "npx" || cmd === "bunx" || cmd === "pnpx") return npmFromArgs(rest, cmd, unknown);
  if ((cmd === "pnpm" || cmd === "yarn") && rest[0] === "dlx") return npmFromArgs(rest.slice(1), `${cmd} dlx`, unknown);
  if (cmd === "npm" && (rest[0] === "exec" || rest[0] === "x")) return npmFromArgs(rest.slice(1), "npm exec", unknown);
  if (cmd === "bun" && rest[0] === "x") return npmFromArgs(rest.slice(1), "bunx", unknown);

  if (cmd === "uvx") return pypiFromArgs(rest, unknown);
  if (cmd === "uv" && rest[0] === "tool" && rest[1] === "run") return pypiFromArgs(rest.slice(2), unknown);
  if (cmd === "pipx" && rest[0] === "run") return pypiFromArgs(rest.slice(1), unknown);
  if (/^python(\d(\.\d+)?)?$/.test(cmd) || cmd === "py") {
    const mi = rest.indexOf("-m");
    if (mi >= 0 && rest[mi + 1]) {
      const mod = rest[mi + 1];
      if (/mcp/i.test(mod)) return none({ ecosystem: "pypi", name: mod.replace(/_/g, "-"), version: null, inferred: true });
      return none(unknown);
    }
    const p = firstNonFlag(rest);
    return none(p ? { ecosystem: "local", path: p } : unknown);
  }

  if (cmd === "docker" || cmd === "podman") {
    const ri = rest.indexOf("run");
    const img = ri >= 0 ? dockerImage(rest.slice(ri + 1)) : null;
    return none(img ? { ecosystem: "docker", name: img } : unknown);
  }

  if (cmd === "node" || cmd === "deno" || cmd === "bun" || cmd === "tsx" || cmd === "ts-node") {
    const p = rest[0] === "run" ? firstNonFlag(rest.slice(1)) : firstNonFlag(rest);
    return none(p ? { ecosystem: "local", path: p } : unknown);
  }
  if (cmd === "uv" && rest[0] === "run") {
    const di = rest.indexOf("--directory");
    return none({ ecosystem: "local", path: di >= 0 && rest[di + 1] ? rest[di + 1] : firstNonFlag(rest.slice(1)) || "." });
  }
  if (isPathLike(argv[0])) return none({ ecosystem: "local", path: argv[0] });
  return none(unknown);
}
