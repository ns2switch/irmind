# AWS credential compromise case study

[Español](README.es.md)

This exercise uses the stable **IRMind v0.7.5** binary. Velunara Quays Analytics, the company, repository, account data, identities, access key IDs and events are fictional. The generator writes local fixtures. It makes no AWS calls and creates no credentials. IP addresses are from RFC 5737 TEST-NET ranges. The repository URL uses `example.com`. The AWS service endpoints in CloudTrail are provider schema values. The 48-hour interval is 26 November 2026 at 08:00 UTC through 28 November 2026 at 08:00 UTC.

`scenario.json` is the fictional intake, outside the evidence folder. It establishes the repository disclosure and the assumed privilege level of the lab policy. CloudTrail can show subsequent API activity and policy attachment. Separate evidence would be needed to verify the repository disclosure or the effective permissions in a real case.

## Prepare the evidence and verify IRMind

Run the commands from this directory. The checked-in `data/` tree contains twelve CloudTrail `.json.gz` deliveries, one synthetic integrity digest, three `.sha256` companions and one GuardDuty finding. Two companions agree with the compressed source bytes and one deliberately disagrees. The underlying gzip remains valid. The digest follows the [AWS object and JSON layout](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-digest-file-structure.html) and has no AWS signature or S3 object metadata.

```sh
python3 generate.py --check
python3 generate.py --output /tmp/velunara-evidence
```

The generator uses the Python 3.9+ standard library. Use the committed bytes as the reference if your zlib produces a different compressed representation.

Download the [stable v0.7.5 release](https://github.com/ns2switch/irmind/releases/tag/v0.7.5), including one binary for your system, its `.sigstore.json` bundle, `SHA256SUMS` and `SHA256SUMS.sigstore.json`. With cosign **3.1.3 or newer**, verify the manifest signature, the exact binary checksum and the binary signature. For Linux x86-64:

```sh
sh verify-release.sh /path/to/release irmind-linux-x86_64
chmod +x /path/to/release/irmind-linux-x86_64
/path/to/release/irmind-linux-x86_64 --version
```

For the other asset names and optional GitHub build provenance verification, see the [v0.7.5 platform guide](https://github.com/ns2switch/irmind/blob/v0.7.5/docs/platforms.md#verify-a-release-before-installing).

## Open a case and run Sigma without a model

In the commands below, `irmind` is the verified binary. Use a fresh directory so that a configured model or connector from another case is never selected. Launch the TUI once, select the encrypted file backend for both uses, choose a disposable lab passphrase, record the analyst's public-key fingerprint separately and skip model setup. Reopen with the case ID printed by the next command.

```sh
export IRMIND_HOME=/path/to/new/velunara-lab
irmind
irmind case new 'Velunara Quays Analytics (fictional lab)' --severity high \
  --scope 'v2;sources=cloudtrail;accounts=111122223333;projects=;hosts=;from=2026-11-26T08:00:00Z;to=2026-11-28T08:00:00Z'
irmind tui CASE_ID
```

```text
/scope
/ingest data
/expand
/evidence
/sigma inspect sigma
/sigma import --license MIT sigma
/sigma run MANIFEST_SHA256 2026-11-26T08:00:00Z 2026-11-28T08:00:00Z
```

Review the import prompt and sign the manifest shown by `inspect`. Substitute the full manifest SHA-256 in the run command. `sigma/` is an original, lab-specific rule pack under the project's **MIT OR Apache-2.0** terms. The import declares the MIT option. No rules come from SigmaHQ. The IP and principal selections are exercise inputs, not portable indicators. Inspect the row locators and the coverage card. Open `ListUsers` via `/search ListUsers` and read the original record. v0.7.5's reviewed Sigma CloudTrail class does not enrol `ListUsers`. GuardDuty is corroborating evidence outside this pack's CloudTrail class.

On the verified Linux x86-64 release, folder ingestion reported 13 sources, four skips, two matching checksums and one mismatch. The pack proposed 71 unconfirmed matches from 264 CloudTrail events. `/evidence` counted 265 records including the GuardDuty finding. Those counts describe this committed collection.

## Investigate with a local model

For the optional assistant pass, start Ollama on loopback, pull `qwen3:4b`, and select it under `/settings model`. Record the model digest from `ollama list` or `GET http://127.0.0.1:11434/api/tags` and the server version from `/api/version`. No API key is required. Reauthorise the matching originals with `/verify` and the `data/` path if you reopened the case. Ask one question at a time.

```text
/aws-credential-compromise Compare ci-build activity from 192.0.2.18 with 203.0.113.42. Start by checking local coverage. Separate observations and hypotheses. Give exact source and row references.
Who created lab-ops-sync, which policy was attached, and what does the original StopLogging error say? Cite the source hash and record index.
Correlate the GetObject activity for lab-ops-sync with the GuardDuty finding. Explain what remains unknown and do not infer receipt or complete scope from a sample.
```

Expand the tool results and compare citations with the originals. Local read tools are authorised by policy when in scope. The skill has no external tool, and this exercise configures no external query connector. Signed Sigma admission is a separate analyst action. A source query needing consent would require its own provider configuration, scope and signature.

## Confirm, sign and verify

Use `/confirm FINDING_ID` on individual proposals after inspecting their supporting rows. The analyst can leave other proposals pending. Review the English and Spanish report previews and the limitations before signing renderings. The reports include confirmed findings at their checkpoint.

```text
/report preview en
/report save md en
/report save pdf en
/report save md es
/report save pdf es
/verify /absolute/path/to/data
```

Confirm the seal and create an export with originals. Use the separately recorded fingerprint to verify on a second architecture with the matching, verified v0.7.5 binary. No keystore is needed on the receiving system.

```sh
irmind seal CASE_ID
irmind export CASE_ID velunara-lab.irmind --include-originals \
  --source-root /absolute/path/to/data
/path/to/second/irmind verify-export velunara-lab.irmind --expected-key ANALYST_FINGERPRINT
```

The local `data/` hash comparison is a consistency check against a fictional unsigned declaration. The case signatures bind the receipts, evidence and reports. They do not make the source provider or the initial intake trustworthy. IRMind v0.7.5 and source queries are experimental. This is a reproducible lab, not validation for real incident handling.

This example uses the project's [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE) licence, at your option.
