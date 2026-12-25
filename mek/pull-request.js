// What mek (tinkworks/mek) checks on a pull request to tinkworks/erk, beside .github/workflows/ci.yml.
// Shadow only: mek posts these checks and nothing requires them; ci.yml's checks stay the required
// ones until mek can run the jobs that need a machine (tinkworks/mek#49, #50).
//
// mek runs this file as it is on the default branch, on the files as they would be after the merge.
// Only the functions that need no machine are here. They read the repository through GitHub's API:
// nothing builds and no script runs.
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

await Promise.all([
  // Compiles nothing.
  repoRules(),
  lockRules({ when: rust }),
]);
