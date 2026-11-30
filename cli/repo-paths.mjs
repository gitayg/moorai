// Which paths inside a repository are not the code that runs: its tests, fixtures, examples, docs and
// benchmarks, and its own CI and developer-environment tooling. Used by the oversight-weakening signals
// (cli/oversight-signals.mjs) to tell a test file and repository tooling from runtime code.

// Tests, fixtures, examples, docs and benchmarks. Wider than a published package needs, because a
// repository carries all of it and a `curl … | sh` in an example is a sample, not behaviour.
export const TEST_PATH = /(^|\/)(tests?|__tests__|__mocks__|__fixtures__|spec|specs|e2e|integration|fixtures?|testdata|test[-_]data|examples?|samples?|demos?|docs?|benchmarks?|bench)\/|(^|\/)test_[^/]+\.py$|_test\.py$|\.(test|spec)\.[cm]?[jt]sx?$/i;

// The repository's own CI and developer-environment tooling. Every entry is a dot-directory that no
// published package contains and that no install or run step of the server ever executes.
export const TOOLING_PATH = /(^|\/)\.(github|gitlab|circleci|devcontainer|flox|husky|buildkite|vscode|idea|azure-pipelines|teamcity)\//i;

// Developer utility scripts a repository ships for its own contributors (a setup wizard, a release
// helper). `bin/` is deliberately NOT here: that is where a package's real entry point lives.
export const DEV_SCRIPT_PATH = /(^|\/)(etc\/scripts|scripts|tools|hack|contrib|dev|build-support)\//i;

// → "repo-tooling" | "test-code" | null.
export function notRuntimeReason(rel, { devScripts = false } = {}) {
  if (!rel) return null;
  if (TOOLING_PATH.test(rel)) return "repo-tooling";
  // Only on request: inside a published package or a skill, a scripts/ directory can be the thing that
  // actually runs.
  if (devScripts && DEV_SCRIPT_PATH.test(rel)) return "repo-tooling";
  if (TEST_PATH.test(rel)) return "test-code";
  return null;
}
