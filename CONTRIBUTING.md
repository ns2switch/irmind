# Contributing to IRMind

[Español](CONTRIBUTING.es.md)

This guide is for contributors preparing an issue or pull request. IRMind is under development: use only synthetic data in issues, tests, examples, and review discussions. Never attach real incident evidence, credentials, or personal data. Report problems according to [SECURITY.md](SECURITY.md).

## License and DCO

Contributions intentionally submitted for inclusion are offered under **MIT OR Apache-2.0**, without additional conditions, as stated in the [README](README.md#license).

Every commit in a pull request must include a `Signed-off-by` trailer with the author's name and email. The trailer certifies the [Developer Certificate of Origin 1.1](https://developercertificate.org/). CI checks that its email matches the commit author.

```text
Signed-off-by: Your Name <you@example.com>
```

Use `git commit -s` for a new commit. To fix your last local commit, use `git commit --amend -s`. Sign each commit in a multi-commit pull request. Never sign on behalf of another person.

## Before opening a pull request

- Keep the change within the current [architecture](docs/development/architecture.md) and document any new public behavior.
- Add meaningful tests for policy, custody, parsing, or connector changes. Use synthetic fixtures.
- Open one pull request per change when it is ready for review. Describe the change, security implications, tests run, and known limits in the pull request template. Merging a pull request from a fork requires explicit maintainer approval, even if CI passes.

Use the toolchain pinned in `rust-toolchain.toml`, with rustfmt and Clippy, and have cargo-nextest, cargo-deny, and Python 3 available. Run these checks from the repository root.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo nextest run --workspace --all-features --cargo-profile ci --locked
cargo deny check
python3 -B .github/scripts/check_locked_workspaces.py
python3 -B .github/scripts/check_docs.py
```

The workspace check resolves all four locked dependency graphs, including the isolated EVTX fuzz workspace, and checks the shipping package versions.

English documentation is authoritative. Update a Spanish translation when its user-facing source changes, and put the English source commit hash in its first line.

## Changes we welcome

We welcome parsers, read-only connectors, accessibility and terminal improvements, better synthetic fixtures, documentation, and performance improvements that preserve custody and verification. Browse the [good first issues](https://github.com/ns2switch/irmind/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) for a starting point. Be kind and follow the [Code of Conduct](CODE_OF_CONDUCT.md).

We do not accept changes that weaken policy enforcement, signed custody, TLS certificate or hostname verification, secret isolation, or the mandatory content guard. Do not submit real incident records, personal data, private keys, or live service responses. Follow [SECURITY.md](SECURITY.md) for a minimal synthetic report and the optional private contact channel. Never post sensitive details.

## Parsers and mappings

`LogParser` detects the input format. A `SourceDecoder` decodes it into bounded `SourceRecordV1` records with provenance and taint. A separate `SourceMapper` assigns the category, outcome, and roles in the common schema. Use declarative TOML for mappings that can be expressed as tables. See the guides for [adding a parser or connector](docs/development/adding-a-module.md) and [adding a mapping](docs/development/adding-a-mapping.md).

## Skills and Sigma packages

- **Skills.** Propose improvements to built-in skills under `core/` and new community skills under `catalog/` in the skills repository. State which sources and mappings the skill needs, declare the minimum tools, and put the synthetic episode and its expected answers outside the installable package. Follow the [skill authoring guide](docs/development/writing-a-skill.md) and the [skills repository contribution guide](https://github.com/ns2switch/irmind-skills/blob/main/CONTRIBUTING.md).
- **Sigma packages.** Propose a package in an IRMind issue with its name, version, license, rule provenance, target log sources, and positive and negative synthetic fixtures. Use `/sigma inspect` to validate the pack and preview its manifest, then import and run the rules on a synthetic case to check field coverage and results. For SigmaHQ, provide the official release URL, its SHA-256, and DRL 1.1 attribution. Keep the upstream rules in the official release. See the [Sigma guide](docs/sigma.md) and the [package contract](docs/development/sigma-package-installation-contract.md).

## Local measurements

Keep measured performance and test or evaluation results on the development machine and in private maintainer reports. This includes timings, memory, throughput, comparisons, scores, benchmark runs, and model trials. GitHub notes, issues, pull requests, commits, comments, documentation, changelogs, summaries, artifacts, and Actions logs may describe behavior, design limits, and pass or fail status. Keep detailed diagnostic output local.
