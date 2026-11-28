[Spanish version](README.es.md)

# IRMind — terminal investigations with a signed record

IRMind is an open-source terminal assistant for DFIR analysts evaluating incident response workflows. Investigate local and remote evidence in a conversation, load forensic **skills** on demand and delegate bounded tasks to parallel **subagents**. The model proposes, **policy** decides, and a **signed custody record** preserves what happened.


**Pre-1.0 · evaluation software; not validated for real incidents.** An analyst has tested a multi-turn investigation with a real DeepSeek model on a public CloudTrail dataset, including a skill and confirmed findings. This is [partial validation](docs/development/manual-validation.md#partial-real-model-investigation-2026-11-17); real-connector and verification checks remain pending.

## Try the offline demo in two minutes

After [installing a verified release](docs/platforms.md#verify-a-release-before-installing), run:

```sh
irmind demo
```

No model setup, API key, account or cost. The real interface runs a synthetic investigation with an explicitly scripted model; no network request leaves the demo. Press Enter to advance, Space to pause and Esc to exit. Temporary evidence and keys are deleted on exit. The complete narrated walkthrough takes longer; you can explore its first results immediately.

![Automatic IRMind presentation with a full-width narration panel, synthetic evidence, streaming responses, signed approval, and custody verification](docs/assets/demo.gif)

*Captured with IRMind v0.5.3. The complete presentation runs the real product with synthetic evidence, ephemeral keys and an offline scripted model. Enter advances; Space pauses; Esc exits.*

> [!WARNING]
> Pre-1.0: each minor version may change case, export and definition formats without migration. Keep the IRMind version that created a case to open, verify or export it, or re-ingest the verified originals into a new case. If you have open v0.7.x cases, download their exact producing binaries from GitHub Releases before upgrading. Homebrew does not keep old versions. [Verify the SHA-256 checksum, Sigstore bundle, and GitHub attestation](docs/previous-versions.md).

## What you can do

- Open a case, set its scope, and investigate an alert from one terminal workspace.
- Ingest local evidence and search a case timeline and entity graph.
- Ask a selected AI model to suggest queries and load a signed forensic [skill](docs/skills.md) when needed.
  Included skills are maintained in [ns2switch/irmind-skills](https://github.com/ns2switch/irmind-skills), where anyone can propose improvements or new skills without writing Rust. Core skills arrive with IRMind releases; catalog skills will be installed with `/skills install catalog:<name>`.
- Review bounded plans, follow parallel tasks with `/subagents`, and cancel them without discarding completed work.
- Review and sign approvals before any external enrichment call.
- Inspect indexed records and available originals while the model receives bounded, redacted data.
- Verify, seal, export, and independently verify a case package.
- Run [local Sigma rules](docs/sigma.md) and [publish signed Markdown and PDF reports](docs/cases.md#publish-a-signed-report) from confirmed findings.

## Recent releases

- **v0.7.2** ingests standard CloudTrail gzip deliveries and identifies integrity digests when importing a directory. See the [parser guide](docs/parsers.md#cloudtrail-deliveries).
- **v0.7.1** adds local Sigma detection and signed reports. Case marker 6 and export V10 require v0.7.x. Use the original v0.6.x binary to open, verify, export or fully reconstruct a case it created.
- **v0.6.0** adds experimental source queries for Athena, BigQuery and Azure Log Analytics. They are disabled by default and require `[source_queries]` in the organization policy and credentials in the IRMind keystore. All three have been tested only with simulators. See the setup guides for the [Athena workgroup](docs/configuration.md#athena), [BigQuery sink](docs/configuration.md#bigquery) and [Entra app registration](docs/configuration.md#azure-log-analytics).
- **Format change in v0.6.0.** Case marker 5 and export V9 are incompatible with v0.5.x. Use the original IRMind binary to open, verify or export a v0.5.x case, or re-ingest the verified originals into a new case.
- **v0.5.7** reduces external sort passes for out-of-order records, including Azure VNet and NSG flow logs.
- **v0.5.5** adds support for Microsoft 365, Okta, email, Google Workspace, GitHub audit logs, Microsoft Defender, Falcon FDR, macOS logs, GuardDuty, and cloud flow, DNS and web access logs. It also adds eight bundled [forensic skills](docs/skills.md).

See the [changelog](CHANGELOG.md) for the full list and format notes.

## How it works

The model suggests a tool call. The policy checks its tool, arguments, case scope, execution mode, and limits. Approved connectors return evidence that stays local; the model sees a guarded copy. The signed audit trail records the proposal, decision, result, and case changes.

```text
Analyst → TUI → case + policy → authorized connector → local evidence
                  ↑       ↓
                 model   signed audit chain
```

See the [security model](docs/security-model.md) for the guarantees and their limits.

## Install

On macOS, the recommended binary installation is the [Homebrew tap](https://github.com/ns2switch/homebrew-irmind):

```sh
brew install ns2switch/irmind/irmind
brew upgrade ns2switch/irmind/irmind
```

The formula installs the main binary and EVTX helper from GitHub Releases with pinned SHA-256 hashes, without compiling IRMind. See the [platform guide](docs/platforms.md#homebrew) for trust checks and preserving the creating version before upgrading a case.

See the [Code signing policy](CODE_SIGNING.md) for current verification, team roles,
privacy and the status of native platform signing.
Windows Authenticode signing remains pending; SignPath Foundation may be
reevaluated after the public launch. There is no current signing sponsorship.

Start with the [verified release instructions](docs/platforms.md#verify-a-release-before-installing). Download and verify the saved installer before running it; do not pipe a network script to a shell. Source builds are optional for [contributors](CONTRIBUTING.md).



The [latest stable release](https://github.com/ns2switch/irmind/releases/latest) provides keyless Sigstore bundles, GitHub provenance, an SBOM, and checksums. Download a binary and `SHA256SUMS`, verify their exact signer identity and checksums with cosign 3.1.3 or newer, then check `gh attestation verify`. The current [install.sh](install.sh) and [install.ps1](install.ps1) select the stable release by default. For signed installer copies bundled with v0.7.4 or earlier, pass the exact tag as described in the [platform guide](docs/platforms.md#verify-a-release-before-installing).

Keep the IRMind version that created each case. See the [format-impact note](CHANGELOG.md) and [version policy](docs/development/decisions.md#pre-10-format-policy).

```sh
# Use the tag shown on the stable release page to verify its downloaded assets.
tag=v0.7.4; binary=irmind-linux-x86_64
for file in "$binary" SHA256SUMS; do
  cosign verify-blob "$file" --bundle "$file.sigstore.json" --certificate-identity "https://github.com/ns2switch/irmind/.github/workflows/ci.yml@refs/tags/$tag" --certificate-oidc-issuer https://token.actions.githubusercontent.com
done
awk -v name="$binary" '$2 == name { print }' SHA256SUMS | sha256sum -c -
gh attestation verify "$binary" -R ns2switch/irmind
```

## Explore the guided demo

Run `irmind demo`, or type `/demo` on the home screen. The product types commands and runs a ten-step investigation for you. A large narration panel explains the evidence, local queries, streaming response, signed approval and custody checks. No API key, passphrase, account or network is needed. The isolated temporary case and keys are deleted when you exit.

Use **Enter** to advance, **Backspace** to revisit a step, **Space** to pause or resume, and **Esc** to exit. The demo supports **80 × 24 cells**; **100 × 40** is recommended. PgUp/PgDn scroll compact narration and pause playback. The simulated external lookup still passes policy and is approved with the temporary analyst key; no request leaves the computer. At the end, choose to explore the sealed demo case, learn how to start your own, or exit. [The getting-started guide](docs/getting-started.md#try-it-in-five-minutes) shows the ten scenes.

## First case in the TUI

1. Run `irmind`. The first-run guide sets up signing and secrets backends; enter and confirm a masked passphrase if you choose the file backend. Save the analyst key fingerprint outside this computer. Choose a model in the guide or type `/settings model` afterward. No model is selected by default.
2. Type `/new`, enter a title, and choose a severity with the arrow keys. Enter creates a local case; the second form step adds optional remote scope.
3. In the case, type `/ingest` and select the synthetic [CloudTrail example](examples/cloudtrail-alert.json). IRMind hashes the file in place; copying the original is an explicit option.
4. Ask what the synthetic role assumption suggests, then press Enter. The response streams into the conversation. You can also chat without starting an investigation, or invoke `/aws-credential-compromise` for a forensic method. `/skills` lists 23 included methods for AWS, Azure, GCP, Windows, Linux, network and Kubernetes investigations. Each lists its required sources and coverage gaps.
5. Review the proposed tool call. An external lookup waits for a signed approval; choose a numbered option with the arrows and Enter. Type `/` for commands, `Ctrl+K` for the palette, `/pause` to cancel active work, or `/continue` after a model limit.
6. Use `/verify <source-root>` to check the original, then review `/report` before `/seal` and `/export`. The latter two show the case hash and signing-key fingerprint before confirmation.

You can ingest, inspect, and verify local evidence without a model. On later starts, IRMind verifies and reopens your most recently used open case. Use `/home` for the case list or `/settings preferences` to disable this behavior. `/settings` also manages connectors, credentials, mouse capture, and theme. `/help` lists the slash commands and reserved keys: Enter, Esc, arrows, Tab/Shift+Tab, PgUp/PgDn, Ctrl+C, Ctrl+K, and Ctrl+O. Ctrl+O or `/expand` toggles the selected or last expandable card without leaving the input box. Printable characters, including `/`, go into the focused form field; bracketed paste works there too.

## Modules

Version 0.8 uses one source-decoder → identified mapping → V3 writer pipeline in the CLI, TUI and demo. It uses CaseCreated version 8 and export V12. Cases made with v0.8.0-alpha.1 use case 7 and export V11 and need the alpha binary. [Earlier cases require their creating version or a new ingestion](docs/cases.md#cases-and-exports-from-an-earlier-version).

The normal build includes every current product module and both keystores. No remote connector or LLM is enabled until selected and configured. A smaller build uses `--no-default-features --features keystore-file` (at least one signer and secrets backend is required). All modules are experimental.

`/settings model` also has local LM Studio and vLLM presets and remote Mistral, Groq, Google Gemini, xAI, and Together presets. They reuse the OpenAI-compatible module; see [provider URLs and limits](docs/modules.md#openai-compatible).

| Module | Type | Cargo feature | Status | Setup |
| --- | --- | --- | --- | --- |
| OpenAI-compatible, including local Ollama | LLM | included | experimental | [LLM setup](docs/modules.md#openai-compatible) |
| Anthropic | LLM | `llm-anthropic` | experimental | [LLM setup](docs/modules.md#anthropic) |
| DeepSeek | LLM | `llm-deepseek` | experimental | [LLM setup](docs/modules.md#deepseek) |
| OpenRouter | LLM | `llm-openrouter` | experimental | [LLM setup](docs/modules.md#openrouter) |
| Elastic | SIEM | `siem-elastic` | experimental | [Elastic](docs/modules.md#elasticsearch-and-elastic-security) |
| Google SecOps | SIEM | `siem-chronicle` | experimental | [Google SecOps](docs/modules.md#google-secops-chronicle) |
| Splunk | SIEM | `siem-splunk` | experimental | [Splunk](docs/modules.md#splunk) |
| AWS CloudTrail and IAM | cloud | `cloud-aws` | experimental | [AWS](docs/modules.md#aws-cloudtrail-and-iam) |
| S3 object storage | cloud storage | `storage-s3` | experimental | [Object storage](docs/modules.md#cloud-object-storage-s3-gcs-azure-blob) |
| GCS object storage | cloud storage | `storage-gcs` | experimental | [Object storage](docs/modules.md#cloud-object-storage-s3-gcs-azure-blob) |
| Azure Blob object storage | cloud storage | `storage-azure` | experimental | [Object storage](docs/modules.md#cloud-object-storage-s3-gcs-azure-blob) |
| CrowdStrike | EDR | `edr-crowdstrike` | experimental | [CrowdStrike](docs/modules.md#crowdstrike) |
| SentinelOne | EDR | `edr-sentinelone` | experimental | [SentinelOne](docs/modules.md#sentinelone) |
| MISP | internal threat intel | `ti-misp` | experimental | [MISP](docs/modules.md#misp) |
| VirusTotal | external enrichment | `ti-virustotal` | experimental | [VirusTotal](docs/modules.md#virustotal) |
| GCP Cloud Audit / GKE | local parser + mapping | `parser-gcp-audit` (default) | experimental | [GCP and GKE](docs/parsers.md#gcp-cloud-audit-logs-and-gke) |
| Microsoft Entra ID | local parser + mapping | `parser-entra` (default) | experimental | [Entra](docs/parsers.md#microsoft-entra-id) |
| Microsoft 365 audit | local parser + mapping | `parser-m365` (default) | experimental | [M365](docs/parsers.md) |
| Okta System Log | local parser + mapping | `parser-okta` (default) | experimental | [Okta](docs/parsers.md) |
| Windows DNS Server debug log | local parser + mapping | `parser-windows-dns`, `mapping-windows-dns` (default) | experimental | [Windows DNS](docs/parsers.md#dns-server-debug-logs) |
| IIS W3C access logs | local parser + mapping | `parser-iis-w3c`, `mapping-iis-w3c` (default) | experimental | [IIS W3C](docs/parsers.md#iis-w3c) |
| AWS ALB and Classic ELB | local parser + mapping | `parser-elb`, `mapping-elb` (default) | experimental | [AWS ELB](docs/parsers.md#aws-load-balancer-access-logs) |
| Amazon S3 server access logs | local parser + mapping | `parser-s3-access`, `mapping-s3-access` (default) | experimental | [Amazon S3](docs/parsers.md#s3-server-access-logs) |
| Route 53 Resolver (network DNS) | local parser + mapping | `parser-route53`, `mapping-route53` (default) | experimental | [Route 53 Resolver](docs/parsers.md#route-53-vpc-resolver) |
| GitHub audit log | local parser + mapping | `parser-github-audit`, `mapping-github-audit` (default) | experimental | [GitHub audit](docs/parsers.md#github-audit-log) |
| Google Workspace Reports API | local parser + mapping | `parser-google-workspace`, `mapping-google-workspace` (default) | experimental | [Google Workspace](docs/parsers.md#google-workspace-reports-api) |
| macOS Unified Log and eslogger | local parser + mapping | `parser-macos`, `mapping-macos` (default) | experimental | [macOS exports](docs/parsers.md#macos-exports) |
| CrowdStrike FDR | local parser + mapping | `parser-fdr`, `mapping-fdr` (default) | experimental | [FDR](docs/parsers.md#crowdstrike-falcon-data-replicator) |
| Microsoft Defender exports | local parser + mapping | `parser-defender`, `mapping-defender` (default) | experimental | [Defender](docs/parsers.md#microsoft-defender-exports) |
| Email exports | local parser + mapping | `parser-email`, `mapping-email` (default) | experimental | [Email](docs/parsers.md#email-exports) |
| AWS GuardDuty | local parser + mapping | `parser-guardduty` (default) | experimental | [GuardDuty](docs/parsers.md#guardduty-exports) |
| AWS VPC Flow Logs | local parser + mapping | `parser-vpc-flow`, `mapping-cloud-flow` (default) | experimental | [Cloud flows](docs/parsers.md#cloud-network-flow-exports) |
| Azure VNet/NSG flow logs | local parser + mapping | `parser-azure-flow`, `mapping-cloud-flow` (default) | experimental | [Cloud flows](docs/parsers.md#cloud-network-flow-exports) |
| GCP VPC Flow Logs | local parser + mapping | `parser-gcp-flow`, `mapping-cloud-flow` (default) | experimental | [Cloud flows](docs/parsers.md#cloud-network-flow-exports) |
| Kubernetes audit | local parser + mapping | `parser-kubernetes` (default) | experimental | [Cluster context](docs/parsers.md#kubernetes-and-falco-interpretation) |
| Falco | local parser + mapping | `parser-falco` (default) | experimental | [Source alerts](docs/parsers.md#kubernetes-and-falco-interpretation) |
| Linux logs | local parser | `parser-linux` (default) | experimental | [Linux](docs/modules.md#linux-logs) |
| Windows EVTX | isolated local parser | `parser-evtx` (default) | experimental | [EVTX](docs/modules.md#windows-evtx) |
| Syslog parser | local parser | `parser-syslog` (default) | experimental | [Syslog](docs/modules.md#syslog-parser) |
| JSON and exported cloud log parser | local parser | `parser-json` (default) | experimental | [Local parser](docs/modules.md#streaming-json-and-exported-cloud-log-parser) |
| CloudTrail common-event mapping | local mapping | `mapping-cloudtrail` | experimental | [Mappings](docs/mappings.md) |
| Windows common-event mapping | local mapping | `mapping-evtx` | experimental | [Mappings](docs/mappings.md#windows-event-log) |
| ECS common-event mapping | local mapping | `mapping-ecs` | experimental | [Mappings](docs/mappings.md) |
| Elastic Common Schema parser | local parser | `parser-ecs` (default) | experimental | [ECS parser](docs/modules.md#elastic-common-schema-parser) |
| OCSF common-event mapping | local mapping | `mapping-ocsf` | experimental | [Mappings](docs/mappings.md) |
| OCSF JSON and Parquet parser | local parser | `parser-ocsf` (default) | experimental | [OCSF parser](docs/modules.md#ocsf-parser) |
| Velociraptor parser | local parser | `parser-velociraptor` (default) | experimental | [Velociraptor](docs/modules.md#velociraptor-parser) |
| Hayabusa parser | local parser | `parser-hayabusa` (default) | experimental | [Hayabusa](docs/modules.md#hayabusa-parser) |
| Chainsaw parser | local parser | `parser-chainsaw` (default) | experimental | [Chainsaw](docs/modules.md#chainsaw-parser) |
| plaso parser | local parser | `parser-plaso` (default) | experimental | [plaso](docs/modules.md#plaso-parser) |
| Declarative parser | local parser | `parser-declarative` (default) | experimental | [Custom formats](docs/parsers.md) |
| EZTools parser | local parser | `parser-eztools` (default) | experimental | [EZTools](docs/modules.md#eztools-parser) |
| Zeek parser | local parser | `parser-zeek` (default) | experimental | [Zeek](docs/modules.md#zeek-parser) |
| Suricata EVE parser | local parser | `parser-suricata` (default) | experimental | [Suricata](docs/modules.md#suricata-eve-parser) |
| OS keystore | signing and secrets | `keystore-os` (default) | experimental | [OS keystore](docs/modules.md#os-keystore) |
| Encrypted-file keystore | signing and secrets | `keystore-file` (default) | experimental | [File keystore](docs/modules.md#file-keystore) |

## Security model

- External tools accept only authorized calls. Unattended work permits only scoped reads.
- External enrichment waits for a signed analyst approval; containment is disabled.
- Original evidence stays local, while model input is bounded, guarded, and redacted.
- Audit entries are hash chained and signed; a sealed export can be checked on another computer. Keystore migrations enter a separate signed global chain.
- Pattern-based redaction can miss data, and a local signer can rewrite an entire chain unless its key fingerprint is pinned elsewhere. Do not treat this build as production-ready.

Read [security-model.md](docs/security-model.md) before connecting a provider.

## Roadmap

- **v0.1.x:** Stabilize the pre-release, validate a model and connector, and add native platform signing.
- **v0.2 (delivered):** Modular log parsers, precise artifacts and an isolated EVTX helper.
- **v0.3:** Typed common events, separate decoders and mappings, sole V3 writing, multicore ingestion and experimental SIEM connectors.
- **v0.4:** Add signed, progressively loaded forensic skills.
- **v0.5 (delivered):** Bounded parallel subagents, signed event branches and streamed engine events.
- **Public launch:** Publish the demo, benchmark, and initial community skills catalog.
- **v0.6:** Add budgeted source-side cloud queries.
- **v0.7:** Local Sigma detection and signed reports.
- **v0.8:** Hooks, MCP and the engine API.
- **1.0:** Stabilize signed formats and complete external security and connector validation.

See the [public roadmap](docs/development/roadmap.md) for scope and limits; these are intentions, not release commitments.

## Documentation

- [Getting started](docs/getting-started.md) · [Configuration](docs/configuration.md) · [Modules](docs/modules.md)
- [Parallel investigations](docs/subagents.md) · [Forensic skills](docs/skills.md) · [Skills repository](https://github.com/ns2switch/irmind-skills)
- [Platforms](docs/platforms.md) · [Security model](docs/security-model.md)
- [Architecture and development](docs/development/architecture.md) · [CLI automation](docs/development/cli.md) · [Roadmap](docs/development/roadmap.md)

## Contributing and security

One of the easiest ways to contribute is through [the skills repository](https://github.com/ns2switch/irmind-skills): improve investigation methods, describe required sources and false positives, or add synthetic evaluation episodes. No Rust is required. See the [skill contribution guide](https://github.com/ns2switch/irmind-skills/blob/main/CONTRIBUTING.md).

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the DCO and synthetic-data rules, and follow the [Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities privately through [SECURITY.md](SECURITY.md). Do not include real incident data in issues or pull requests.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), or
- MIT license ([LICENSE-MIT](LICENSE-MIT)),

at your option. Unless you explicitly state otherwise, a contribution intentionally submitted for inclusion is dual licensed under the same terms, without additional conditions.
