// What mek (tinkworks/mek) checks on a pull request to tinkworks/erk, beside .github/workflows/ci.yml.
// Shadow only: mek posts these checks and nothing requires them; ci.yml's checks stay the required
// ones until mek's agree with them (#125).
//
// mek runs this file as it would be after the merge, on the files as they would be then. A job has
// no network but loopback, and only `shellTest`'s has a `.git`. mek's docs/design.md, "What a pipeline can call",
// lists the functions; calling one that mek doesn't have makes the whole run red.
//
// Only in ci.yml:
// - `cross` and `attest`: they stay there.
// - `verify({ check: "tla" })`, `release`, `checkUnsafe`, `dependencyPolicy` and `publicApi`: mek
//   hasn't built them yet (#125 adds each call when it has).
// - The eval, `cargo shear`, `scripts/corpus.py tokens` and `ci-verdict workflows`: mek has no
//   function for them. `pythonTest` has nothing to run: `scripts/corpus.py` has no unittest.
// - zizmor: ci.yml fails from medium severity up, and mek's fails on any finding.
//
// `plan`'s config is ci-verdict.toml's `nothing` and `[check.rust]` `paths`, copied; keep them equal.
const { rust } = await plan({
  nothing: [
    "*.md",
    ".bazel*", // strip:bazel
    ".claude/**",
    ".editorconfig",
    ".github/**",
    ".shellcheckrc",
    "LICENSE*",
    "Makefile",
    "_typos.toml",
    "bacon.toml",
    "bazel/**", // strip:bazel
    "changelog.d/**",
    "ci/Dockerfile",
    "ci/vm/**",
    "docs/**",
    "fuzz/**", // strip:fuzz
    "mek/**",
    "scripts/**",
  ],
  check: {
    rust: {
      paths: [
        "**/Cargo.toml",
        ".cargo/**",
        ".config/nextest.toml",
        ".devcontainer/**",
        ".dockerignore",
        ".gitattributes",
        ".github/actions/**",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        ".gitignore",
        ".template.toml",
        "AGENTS.md",
        "BUILD.bazel", // strip:bazel
        "CONTRIBUTING.md",
        "Cargo.lock",
        "Cargo.toml",
        "MODULE.bazel", // strip:bazel
        "README.md",
        "SECURITY.md",
        "apps/**",
        "ci/attest-signers.txt",
        "ci/runtime-reads.txt",
        "ci/tools.sha256",
        "ci/tools.txt",
        "clippy.toml",
        "corpus/**",
        "crates/**",
        "deny.toml",
        "docs/*.md",
        "docs/benchmarks.md",
        "docs/evals-baseline.json",
        "docs/report.schema.json",
        "docs/verification/*.md",
        "rust-toolchain.toml",
        "rustfmt.toml",
        "scripts/ci/actionlint.sh",
        "scripts/ci/ci-setup.sh",
        "scripts/ci/flaky.sh",
        "scripts/ci/perf.sh",
        "scripts/ci/pinned-binary.sh",
        "scripts/ci/stale-base.py",
        "scripts/ci/tools.sh",
        "scripts/ci/verdict.sh",
        "scripts/ci/vm-tools.sh",
        "scripts/cloud-env-setup.sh",
        "scripts/corpus.py",
        "scripts/cross-clippy.sh",
        "scripts/leak-check.sh",
        "scripts/release/**",
        "scripts/stub-cc.sh",
        "scripts/verify.sh",
        "tools/**",
      ],
    },
  },
});

const ci = { profile: "ci" };

// ci.yml's `test` environment: nextest's `ci` profile, and the property tests at a fixed seed.
const testEnv = {
  NEXTEST_PROFILE: "ci",
  PBT_FAILURE_DIR: "none",
  PBT_SEED: "20261212",
};

// These list the repository's files with `git ls-files`, and mek's `test` and `coverage` have no `.git`.
const needsGit = [
  "binary(e2e) & test(=license_is_one_choice_everywhere)",
  "package(erk-classify) & test(=rules::tests::config_is_strict_and_covers_every_tracked_path)",
  "package(erk-classify) & test(=tests::commands_run_and_bad_ones_print_usage)",
  "package(erk-classify) & test(=tests::no_read_in_this_repository_can_be_skipped)",
  "package(erk-classify) & test(=tests::rust_jobs_scripts_are_rust)",
  "package(erk-classify) & test(=tests::trace_reports_a_logs_findings)",
];
const filter = `not (${needsGit.map((t) => `(${t})`).join(" | ")})`;

await Promise.all([
  // Compiles nothing: ci.yml's `static`.
  repoRules(),
  lockRules({ when: rust }),
  format(),
  textLint(),
  // Not shfmt, which ci.yml doesn't run, nor zizmor (above).
  shellLint({ tools: ["shellcheck", "actionlint"] }),
  shellTest({ paths: ["scripts/*.test.sh", "scripts/*/*.test.sh"] }),

  // ci.yml's `lint`.
  clippy({
    when: rust,
    sets: [
      { name: "default", ...ci },
      { name: "all-features", ...ci, features: "all" },
    ],
  }),
  docs({ when: rust, ...ci, features: "all" }),

  test({ when: rust, ...ci, env: testEnv, filter }),
  // The floor is the Makefile's COVERAGE_FLOOR (repo-rules.toml, `mek-coverage-floor`). No `profile`:
  // mek's report step doesn't get it, and then finds nothing to report on.
  coverage({ when: rust, env: testEnv, filter, floor: 79 }),

  // ci.yml's `features`: each feature on its own, each in the crate that has it.
  check({ when: rust, ...ci, packages: ["erk"], features: ["tot-classifier"], noDefaultFeatures: true }),
  check({ when: rust, ...ci, packages: ["erk-eval"], features: ["tot-classifier"], noDefaultFeatures: true }),
  check({ when: rust, ...ci, packages: ["erk-tot"], features: ["model"], noDefaultFeatures: true }),
  // mek's own `features` asks something else: whether these build every dependency with the same
  // features. The builds with tot's classifier don't (it turns on serde_json's `float_roundtrip`).
  features({
    when: rust,
    runs: [
      { function: "lint", ...ci },
      { function: "test", ...ci },
    ],
  }),
]);
