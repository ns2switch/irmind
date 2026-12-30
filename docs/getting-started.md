# Getting started

This guide is for analysts evaluating IRMind with synthetic data. It takes you from installation to a first local case. Read the [security model](security-model.md) before connecting a real service.

> IRMind is under development. Do not use it for real incidents or sensitive data.

## Install a verified release

Start with the [platform guide](platforms.md#verify-a-release-before-installing): download the installer, verify its signed checksum list and publisher identity, then run the saved script. Linux x86_64/aarch64, macOS Apple Silicon and Windows x86_64 binaries are available. Native Apple signing/notarization and Windows Authenticode remain pending; Sigstore signatures and provenance are available.

After installation, run `irmind demo` before configuring a model. Building from source is optional for contributors: `cargo build --release --locked -p irmind` with Rust 1.97.1. Keep the executable that created each case.

## Try it in five minutes

Run `irmind demo` first, or type `/demo` on the home screen. You need no configuration, API key, passphrase, account or network. IRMind creates an isolated temporary case, ephemeral signing keys and the bundled synthetic HuntEval episode. It always uses an offline scripted model, without probing local or remote providers.

The presentation types and executes the actual commands. A large, full-width narration panel explains each result and highlights the live investigation above it. Ten scenes cover the AWS alert, signed case, parser confidence, local timeline/search/neighbors, a streamed investigation, policy approval, confirmed findings, `/demo check`, and verification, sealing and export. The expected answers load only for the local check; they never become evidence or model context.

Playback starts automatically. Reading time follows the narration length, with at least six seconds per scene at normal speed. **Enter** advances, **Backspace** revisits a scene without repeating completed signed actions, **Space** pauses or resumes, and **Esc** exits. Ctrl+C also cancels and exits the demo. The demo supports **80 × 24 cells**; **100 × 40** is recommended. Smaller windows show a resize notice. At compact sizes, secondary panels are hidden; **PgUp/PgDn** scroll narration and pause playback while controls stay visible. Failed work pauses with an explanation; Enter retries. Normal investigations keep their usual keys and smaller-terminal support.

Only this demo automatically signs the simulated external lookup and custody confirmations, using its temporary key. In a real case, the analyst reviews and signs those actions. The final screen offers normal exploration of the sealed case, instructions for a real case, or exit. Exiting deletes the temporary data and restores the terminal. Start a real session with `irmind`, then `/new`, `/ingest` and `/settings`.

![Introduction with the full-width narration panel below the live synthetic case.](ux/demo-guide/welcome.png)

![Real ingestion shows parser-json and 90 percent detection confidence.](ux/demo-guide/evidence.png)

![Local evidence queries run without a model or network request.](ux/demo-guide/explore.png)

![The narration explains the stopped enrichment and its temporary signed approval.](ux/demo-guide/approval.png)

![Custody verification and the exact seal confirmation in the offline presentation.](ux/demo-guide/custody.png)

## First launch

Running `irmind` without a subcommand opens the TUI. The first-run wizard explains why cases are signed and lets you choose `os` or `file` separately for signing and module secrets. Use Up/Down and Enter to choose each backend; unavailable options appear dimmed with a reason and cannot be selected. Both backends are compiled by default; IRMind never switches between them silently. The wizard preselects `file` when the system keyring is unavailable. It asks for the file passphrase twice in masked fields inside the TUI, checks its length, and works through an interactive SSH terminal without a graphical session. Esc goes back; Ctrl+C asks before exiting. On first use IRMind creates an analyst signing key and shows its public-key fingerprint. Save the fingerprint through a separate trusted channel. A lost key cannot be recovered from a case export.

If unlocking fails, the wizard shows an actionable reason and lets you retry or choose another backend. A wrong passphrase never exits the TUI. Unexpected startup errors point to the private `diagnostics.log` in the data directory. The chosen backends are stored in `keystore.toml`. Type `/settings keystore` to see the selection and fingerprint, manage credentials, change the file passphrase, or migrate. Secret entry stays masked inside the TUI. Replacing a credential leaves already-created connectors using the old value; type `/restart` to restart the session.

The normal build compiles all current product modules and both keystores, but enables no LLM or connector. The optional first-run “AI model” step, or `/settings model` later, offers local Ollama, LM Studio, and vLLM, plus approved remote presets. Ollama checks `http://127.0.0.1:11434`; if unavailable, start it with `ollama serve` and retry. Remote setup asks for a URL and masked API key, then asks before listing models or testing with synthetic text. Enabling remote case-data transfer requires separate signed confirmation. Type `/settings connectors` to see compiled and enabled modules. Select with arrows, use Tab and Enter to edit public fields, or open `/settings keystore` for credentials. The session reloads after an approved change.

![Settings navigation with Model, Connectors, Keystore, and Preferences sections](assets/settings.png)

![AI model setup dialog with a list of providers and an option to configure one later](assets/model.png)

After the first run, IRMind normally reopens the most recently used open case after verifying its custody chain. A sealed, deleted, or invalid case takes you to the home screen; an invalid chain also shows a warning. Use `/home` to see all cases or `/settings preferences` to turn automatic resumption off. On the home screen, type plain text in the bottom input to filter titles, or use `/cases all|open|sealed|inconsistent` to filter by status. Up/Down selects a case and Enter opens it.

![Verified recent case reopened with a Resumed notice and the case conversation input](assets/resumed.png)

`/new` starts with a required title and a severity list (Medium is selected by default). Enter creates a local case. Tab reaches the optional remote-scope step, where each source, account, project, host, object prefix, and UTC bound has a visible field and inline validation. A scope above the organization policy ceiling is rejected before creation. `/settings connectors` groups readable module names by type; its detail pane shows technical IDs, editable public parameters, missing credential names, and the feature needed by an uncompiled module. `/settings model`, `/settings connectors`, and `/settings keystore` open centered dialogs; Esc returns to settings.

![New case dialog with a title field, severity choices, and optional remote scope](assets/new.png)

![Grouped module view with readable names, status, public settings, and credential presence](assets/modules.png)

![Keystore settings showing separate signing and secrets backends and credential presence without values](assets/keystore.png)

![Preferences settings for recent-case resumption, mouse capture, context hints, and theme](assets/preferences.png)

The offline screenshot fixture lists two illustrative modules; the normal build includes all current product modules.

![Home screen with a recent case list and one input for filtering or slash commands](assets/home.png)

If `config.toml` needs recovery, the TUI offers restoration or a field-by-field review before any case opens. Session flags and environment overrides that change destinations are shown and require confirmation; rejecting them uses the saved settings.

## A synthetic first case

1. Type `/settings model` to choose and test a provider in the TUI, or skip it to work with local evidence only. See [configuration](configuration.md) for the provider choices.
2. Type `/new`, enter a title such as “Demo CloudTrail alert,” and select a severity. Press Enter to create a signed local case; the remote scope is optional.
3. Type `/ingest` and select [the synthetic CloudTrail file](../examples/cloudtrail-alert.json). IRMind hashes it in place and writes a derived Parquet index. It copies the original only if you explicitly use `/ingest --copy-original <path>`.
4. Ask “What does the synthetic AssumeRole event suggest?” and press Enter. The response appears incrementally. Use `/timeline` or `/graph` to inspect indexed events and `/search <words>` to find matching records.
5. Review tool proposals in the conversation. An external lookup requires a signed approval with numbered options; use the arrows and Enter. Type `/` for command suggestions or press Ctrl+K for the palette. If a model limit stops the turn, use `/continue` after reviewing the summary.
6. Run `/verify <source-root>` to check original bytes, review `/report`, and use `/seal` and `/export` only after checking the displayed case hash and signing-key fingerprint.

The export can be checked on a second computer with `irmind verify-export <PACKAGE> --expected-key <FINGERPRINT>`. See the [CLI reference](development/cli.md) for automation.

## Capture cases

Use a capture case to keep network totals calculated from the whole capture at import. Create one with `irmind case new --capture "Network capture" --scope "local only"`, or enable capture totals with F4 in the new-case form. Import PCAP or PCAPNG with `irmind ingest <case-id> capture.pcap`. The same case can hold Windows, Linux and CloudTrail evidence.

Capture cases are created with local-only scope and use case format 13. IRMind v0.8.15 cannot verify them or their exports. A standard case can import a capture with a warning and bounded packet scans, which may return partial network summaries. An existing case cannot be converted. To get capture totals, create a local capture case and import the originals there.

## Navigate the case

The conversation fills the case workspace. The opening card shows the case, model, and signing backend. Tool proposals, approvals, results, and findings appear in order. Long results start folded with a one-line summary. If no expandable card is selected, Ctrl+O or `/expand` uses the last one and preserves your draft. See [terminal keymaps](platforms.md#card-expansion-and-terminal-keymaps). `/sidebar` shows or hides case panels. Tab moves from the prompt to the conversation and through visible panels; Esc returns. Use `Ctrl+O` or `/expand` to expand a selected result from any focus. On a selected approval, use Up/Down and Enter, or type 1/2/3 followed by Enter to approve, deny with a reason, or edit arguments.

Graph queries and local searches also appear as result cards. Select a card and press Enter, or use `Ctrl+O` or `/expand` from the input box to expand it, then scroll within the conversation.

For large Parquet cases, add `--from=<UTC> --to=<UTC>`, `--account=<ID>` or `--project=<ID>`, and `--region=<NAME>` to `/search`, `/entity`, `/neighbors`, `/entity-timeline`, or `/path`. For example, `/search AssumeRole --from=2026-10-28T12:00:00Z --to=2026-10-28T13:00:00Z --account=123456789012 --region=eu-west-1` reads only matching partitions and timestamps. Both UTC bounds are required together, and the filter must remain inside the case scope. A neighbor card explicitly says when its 4,096-record sample is partial.

With a configured SIEM, `/siem-alert` retrieves one scoped alert by ID. The result appears as a guarded, foldable card in the same conversation. `/help` shows the argument order.

![Case conversation with a synthetic CloudTrail question and a model reply appearing incrementally](assets/conversation.png)

PgUp/PgDn scroll the focused view. New model text follows the end only while you are there. Up/Down recall prompts when the input is empty. `/help` lists every command and the reserved keys; `/help <command>` adds an example and related commands. Printable characters always enter the input field; no letter executes a shortcut. Mouse wheel scrolling is enabled by default. To keep terminal text selection, set `mouse_capture = false` in [configuration](configuration.md) and accept the file change in the TUI. Context hints are on by default and can be turned off in `/settings preferences`.

![Slash-command menu listing available commands and descriptions above the case input](assets/command-menu.png)

An external lookup waits for a signed approval. The card shows the exact arguments and the synthetic evidence fragment that supplied the tainted value.

![Numbered approval card for a VirusTotal lookup showing exact arguments and a highlighted untrusted evidence fragment](assets/approval-card.png)

## Next

Use [configuration](configuration.md) for scopes, policy, backends, and credential names. Use [modules](modules.md) for connector permissions and limitations, and [platforms](platforms.md) for SSH notes. The TUI is the primary workflow; subcommands serve automation.

## Forensic methods

Open `/skills` to inspect the 15 included cloud, Windows, Linux and network methods, install a reviewed local folder or sign an activation change. In a case, type `/windows-triage`, `/linux-triage` or `/aws-credential-compromise` and append your question. The agent can also choose a method from its description. Loading is progressive and always untrusted; policy and approvals stay the same. The [skills guide](skills.md) explains limits and signed receipts in export V8.

## Investigate with subagents

A larger question can produce a reviewed plan of bounded parallel tasks.
Check its sources and reserved budget before Start. `/subagents` shows activity
and coverage; `/subagents cancel <task>` cancels one task and `/pause` cancels
the investigation. Plans above 25% of remaining tokens or calls require your
signature. [The subagent guide](subagents.md) explains confirmation preferences,
shared limits and signed branch exports.

## Help and method inspection

`/help` opens a scrollable view; PgUp/PgDn scroll and Esc returns. `/skills` lists methods without requiring a model. `/subagents` shows delegated work or an explicit empty state. The synthetic settings fixture below is limited to three illustrative module rows; default product builds contain all modules.

![Scrollable command help in the current synthetic interface.](assets/help.png)

![Included forensic methods can be inspected without configuring a model.](assets/skills.png)
