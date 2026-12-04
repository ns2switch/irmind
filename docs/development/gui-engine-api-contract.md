# Local engine API for graphical clients

[Español](../es/development/gui-engine-api-contract.md) ·
[Synthetic vectors](gui-engine-api-vectors/README.md)

**Proposal for review.** RPC V3 over stdio replaces RPC V2 without dual
support or version fallback, under the pre-1.0 policy. Tool approvals move
from [RPC V2](v08-graphical-approvals-contract.md) to V3 with their existing
semantics. Case format 8, export V12 and the existing signature domains stay
unchanged. Graphical admission and case action review need approval before
implementation.

## 1. Graphical admission and case action review

The analyst configures an absolute path to the release executable they verified
using its checksum, Sigstore bundle and provenance. The GUI launches that file
directly with private pipes. Reject a redirected path, a replacement between
verification and launch, and an unverifiable file identity. Prove the platform's
launch procedure and its treatment of links before enabling it. Close unused
pipe ends and limit inheritance to the intended child. Keep frames out of
shared logs, transcripts, proxies, shells and developer tools.

The launcher selects RPC 3, a purpose of `case` or `catalog`, and an admission
mode of `file_passphrase` or `terminal`. Only case mode takes a UUID. The exact
launch argument arrays are in the vectors. On all platforms the primary
graphical route is `file_passphrase`, available only with the encrypted
file keystore. The GUI displays the exact purpose, case UUID when applicable,
and requested authority with the escaping rules below. The analyst enters
the passphrase in a masked input and deliberately submits it. Terminal mode
explicitly selects the existing IRMind-owned terminal admission. A failed
graphical launch closes the pipes. A terminal launch, including with the OS
keystore, is a separate analyst-initiated operation. A client label, PID,
window handle, launch path or displayed code grants no authority.

In `file_passphrase` mode, the client sends exactly one pre-admission frame,
using the same length and canonical J limits as below, before either side
writes the magic. The closed body is `{case_id,passphrase_hex,purpose}`.
The case UUID or catalog null and purpose must match the launch. The engine
verifies the passphrase with the selected encrypted file vault and checks
that it owns the active Analyst key. It uses the existing bounded Argon2id
and authenticated decryption under the vault lock. A valid passphrase alone
grants no authority to another case or purpose. Terminal mode uses no secret
frame on stdio.

The engine allocates an in-memory admission UUID and binds it to the exact
process, pipes, purpose, Analyst identity and case. A case admission verifies
custody, acquires the existing case session lease, and rechecks the purpose,
case and Analyst identity under the lease. A catalog admission has no case
lease and grants no case session. Opening a listed case requires a new process
and independent admission. The startup deadline is 60 s on a monotonic clock,
including verification. Cancellation, EOF, a malformed frame, unavailable
keystore, failed verification, invalid custody or lease failure close both
pipes before the magic or hello. One attempt is accepted per launch. Late
verification completions have no effect. The client waits for the server's
magic before sending its own magic and hello.

### Secret handling and trust boundary

Use the existing dedicated secret decoder design from V2 for startup and
`action_submit`. Bound the raw frame before reading it and parse the exact
canonical shape into borrowed fields before generic JSON parsing, logging
or construction of a JSON value. Decode lowercase hex for at most 4,096
bytes of exact UTF-8 directly into zeroizing memory. Clear raw and decoded
buffers on success, error, malformed input, cancellation and timeout. Both
sides keep the phrase out of history, autofill, clipboard, arguments,
environment, configuration, analytics, audit, model context, logs,
transcripts and crash reports. Suppress input-method capture where supported.
Offer the route only when the GUI input stack can meet these requirements.
The fixtures use synthetic phrases.

Apply the V2 approval display rules. Render the exact values as text, using
reversible JSON quotation and escaping for strings, with the additional
control, bidi and invisible characters escaped as specified in V2. Disable
links and markup. Keep evidence records and tool results out of the review.
Literal arguments remain labelled and displayed exactly. If any material
value would need redaction, lossy normalization or clipping to fit the frame
or pass ContentGuard, route the action to the TUI.

A compromised GUI can show different values from the ones IRMind signs,
capture the typed passphrase and reuse it while it is valid. Private stdio,
escaping, digest comparison and zeroization do not prevent capture at that
endpoint. This route requires a trusted GUI. Executable verification protects
the engine being launched. The OS must enforce process and handle isolation.
IRMind trusts neither a client-asserted authentication result nor evidence
as authority. The isolated TUI is the strict review path.

An IRMind-owned window, Touch ID and Windows Hello are optional follow-ups,
subject to their own platform qualification and any separate approval.
They are outside this wire contract and do not gate the file-keystore or
terminal paths.

### Shared wire and read cursors

Each admitted side writes `IRMIND-RPC-V3` followed by NUL, then sends frames
with a nonzero big-endian u32 length and compact canonical J. Keep the 64 KiB,
16-level and 4,096-node limits, positive increasing u32 request IDs, closed
schemas and request/reply envelopes from V2. Reject invalid UTF-8, BOM,
duplicate keys, noncanonical data, unknown fields and an unsupported protocol
by closing the connection. A decoded request for a capability or case outside
its admission returns error 3. All fields are required unless specified as
nullable. Decode u64 values losslessly, including in the GUI. UUIDs are canonical,
SHA-256 digests are 64 lowercase hex characters and time values are UTC epoch
seconds. Keep errors 1–8 from V2. Add error 9 with the fixed text
`Action presentation closed`. Error text never comes from evidence, the OS
or untrusted paths.

`hello {client,version}` with version 3 replies `{session,purpose,case_id,capabilities}`.
`purpose` is `catalog` or `case`, and `case_id` is null for a catalog. The
capabilities array is sorted and lists exact method names available to this
process. A client cannot negotiate more. Case sessions also keep `open_case`,
`case_status`, `subscribe`, `start_turn`, `cancel` and the approved
`approval_*` schemas for tool approvals. The tool view digest, codes, deadlines,
decision and dispatch semantics, zeroizing decoder and keystore rules carry
over as-is, including the TUI handoff. The new `action_*` protocol does not apply to tool approvals.

For new read views, use `{case_id,cursor,limit}` except where declared otherwise.
A page is `{case_id,head,rows,next_cursor}`. Request 1–64 rows, with fewer
when required by the frame size. Empty is valid at the end of listing. If a
single exact row cannot be returned, return error 8 and offer the corresponding
IRMind view. Sort by the keys declared per method. Opaque cursor strings are
server-issued 64 lowercase hex characters bound to session, method, case and
canonical filters, including the finding ID for citations. First and final
cursors are null. Cursors expire after the existing two-minute idle limit. A
sealed head remains readable. Guard and escape displayed text as data. The
signed journal remains the authority for state and results.

For `evidence_list`, `finding_list`, `finding_citations`, `report_list`,
`sigma_list` and `subagent_list`, bind the cursor to the authenticated
signed sequence at issuance and the last returned position in the declared
order. Keep a high-water sequence for membership. For Sigma, also bound
membership by the authenticated package installation sequence, and keep the
approved digest sort. Check the authenticated seal state and the projection
of the already traversed prefix at each continuation. The prefix includes
emitted row values and the membership and order up to the saved position.
After an append, a continuation succeeds if the seal and that prefix are
unchanged. Newly appended rows start appearing on a fresh listing, even when
their declared sort key would place them before the cursor. The page reports
the current authenticated `head`, which is informational for continuation.
Within the saved membership boundary, changes beyond the cursor may be
shown as the reader reaches them. A change to an already paginated status,
coverage, membership or order, or a seal transition, returns error 6 and
requires a new first page. An unknown, expired or wrong-filter cursor gets
error 2 for an otherwise admitted request. An out-of-admission case or
capability still gets error 3. The separate `case_list` catalog cursor uses
the authenticated inventory generation and returns error 6 if it changes.

### Action review methods

Operations requiring analyst review use these methods, separate from the
existing tool approval queue.

| Method | Params | Result |
| --- | --- | --- |
| `action_prepare` | `{case_id,head,action,arguments}`. Both case fields are null only for catalog creation. | `{presentation,view,view_sha256}` |
| `action_request_review` | `{case_id,presentation,view_sha256}` | `{state:"reviewing",review_expires_at}` on the file-keystore route |
| `action_submit` | `{case_id,presentation,view_sha256,passphrase_hex}` | `{state:"reviewing"}` when the engine accepts the one-time verification attempt. Poll status for the outcome. |
| `action_status` | `{case_id,presentation}` | `{state,result}`. Result is null until committed or a completed read result exists. |
| `action_cancel` | `{case_id,presentation}` | `{cancelled}` |

The exact view is `{action,arguments,case_id,context,effective_scope,expires_at,head}`.
Its digest is SHA-256 over ASCII `irmind-gui-case-action-view-v1`, one NUL byte
and J(view). This digest binds the IPC review. Existing signed records carry
the custody proof. Effective scope is computed from the policy and exact target.
The engine includes the
following authenticated `context` fields in the digest. A handle referring to
other material still requires exact content verification and display during review.

| Action | Context |
| --- | --- |
| `case_create` | `{default_budget,policy_sha256}` |
| `ingest_local` | `{selection_sha256}`, a session-local commitment to the resolved file or directory identities and decoder |
| `finding_confirm`, `finding_dismiss` | `{proposal_sha256}` |
| `sigma_run` | `{coverage_sha256}`, a commitment to the preview's exact current case coverage |
| `report_publish` | `{artifact_sha256}` |
| `case_seal`, `case_verify` | `{inventory_sha256}` |
| `case_export` | `{seal_sha256,destination_id_sha256}` with the resolved output parent and name bound to the review |
| `budget_set` | `{previous,organization}`, using the allocation shape below. Previous may be null. |
| `subagent_start` | `{plan_sha256,lease_sha256}` |

One action presentation is live per session. A different prepare while it is
live gets error 4. `view.expires_at` is the deadline to
request review, at most 60 s after preparation. On the first matching request
before that deadline, the engine opens the review phase for at most 5 minutes
from that request, capped by any earlier applicable lease, task, policy or
action deadline. Five minutes allows time to read a complete report or
ingest selection and enter the phrase, while keeping an uncommitted review
short-lived. Return its UTC deadline as `review_expires_at`, display it next
to the exact view, and leave the view and digest unchanged. Each phase has
both a wall-clock and monotonic deadline. Equality with either deadline
counts as expired. Neither repeating preparation for the same live view nor
repeating the request for an already active review extends a deadline.

The GUI shows the exact view, obtains a deliberate confirmation and submits a
fresh passphrase for that presentation. It sends no claim of authentication.
The engine accepts a single attempt for the review. Under the case lock, or
the catalog creation lock for `case_create`, it verifies the passphrase
through the locked file keystore and confirms that the vault still owns the
same Analyst key. Compare the echoed `view_sha256` to the stored digest and
recompute the exact view using the original preparation deadline. Reauthenticate
the chain and recheck head, seal, scope, policy, key, time, pending action,
admitted process and lease, as applicable. Check time and cancellation again
after the bounded password check and at commit. Consume the decision and
issue the existing Analyst records under the same lock, using the existing
operation's commit boundary. No operation starts from a review request or
an accepted verification attempt alone. Allow one attempt in flight and
at most three failed attempts per minute per session for case action
reviews. An incorrect phrase closes that presentation with status `failed`. A new review must
be initiated explicitly by the analyst. With an OS keystore signer, or if
exact review is unavailable, return error 8 and route the action to
`/approvals` in the TUI. The TUI recalculates the arguments and uses the
existing confirmation flow for the action.

Status is one of `ready`, `reviewing`, `working`, `committed`, `cancelled`,
`stale`, `expired`, `failed`. `working` and `committed` require successful
reauthentication and the checks above. A request to review or submit for a
closed presentation, including a prepare-phase expiry, returns error 9.
An unknown or replaced action presentation in the admitted session also
returns error 9. Use `action_status` to retrieve a known terminal status and
result. Error 5 is reserved for session expiry in the action protocol. A live
presentation with a mismatched view digest returns error 2. Reusing the RPC
request ID closes the connection. Presentations, input capture and request
deduplication are session-local. EOF, cancellation and expiry invalidate
uncommitted decisions and cancel cancellable work. A result already committed
survives disconnect. Refresh the authenticated view instead of automatically
retrying an uncertain mutation after restart. Status events carry bounded
projections only. A client overrun or cursor gap uses the existing resync
behavior.

## 2. List and create cases

Catalog-only `case_list {cursor,limit}` returns the common page with null
`case_id`, null `head` and rows `{case_id,title,severity,created_at,state}`,
ordered by descending creation time then UUID ascending. `state` is `open`,
`sealed` or `requires_creating_version`. Authenticate the inventory and current
metadata under the existing organization policy. Omit deletion intents and
tombstones. For an older case whose metadata cannot be authenticated in the
current format, return its discovered UUID and format state with null title,
severity and time. A corrupt current case fails closed and goes to the TUI.
Do not enumerate paths or metadata from a different data directory.

Catalog-only action `case_create` takes `{title,severity,scope}`. Title uses
the existing nonblank, at-most-200 UTF-8 byte limit. Severity is `low`,
`medium`, `high` or `critical`. Scope is `local` or an exact canonical
structured scope, at most 1,000 UTF-8 bytes and within policy. IRMind aborts
on an invalid structured scope. It shows the default signed budget when
confirming creation and commits existing CaseCreated and case metadata in
their usual transaction. Result is `{case_id,head}`. The catalog remains a
catalog after creation. Recovery after a lost response uses a refreshed
authenticated list, with an explicit decision before another creation.

## 3. Evidence and ingest

`evidence_list` rows are `{receipt_sha256,label,sha256,size_bytes,event_count,status}`
ordered by signed evidence sequence. The receipt digest identifies the signed
source or per-file outcome entry. The source hash, size and event count can
be null if their authenticated receipt lacks them. Status is `ingested`, `omitted` or
`failed`. The GUI projects digests and receipts, with originals staying in the
case workflow.

Action `ingest_local` takes `{paths,decoder}`, with 1–32 paths (each at most
4,096 UTF-8 bytes) and an explicit enabled decoder ID or null for detection.
Each path is absolute for the host and contains no NUL.
Use the same file identities, no-follow opens, parser limits and deterministic
ordering as local ingestion. Use the action review above to confirm the exact
resolved selection before reading evidence. Recheck the opened identity. A
linked, changed or ambiguous selection must never silently become a different
file.
The existing per-file atomicity and signed folder outcomes apply. If the
folder needs a parser decision or acquisition mode the GUI cannot present
exactly, return the TUI handoff for that input while preserving completed
files. Result is `{ingested,omitted,failed,integrity_verified,integrity_mismatches}`.
Display checksum mismatches prominently. Directory traversal and collector
sidecars follow the existing bounded ingest workflow. Disconnect cancels
further work and preserves committed files.

## 4. Findings

`finding_list` rows are `{finding_id,status,title,citation_count}` sorted by
signed proposal sequence. Status is `proposed`, `confirmed` or `dismissed`.
`finding_citations {case_id,finding_id,cursor,limit}` returns a page sorted by
committed citation index with rows `{source_sha256,artifact_sha256,row}`.
An optional value absent in an accepted citation is null. Resolve each
row using the current case verifier. An unresolved citation cannot enter the
confirmed report projection. Tainted title and evidence labels remain inert.

Actions `finding_confirm` and `finding_dismiss` take `{finding_id}`, display
the exact proposed finding and authenticated citations, and use the existing
Analyst decision. If the finding changes or another view settles it, return
stale. Result is `{finding_id,state}` where state is `confirmed` or `dismissed`.
Sigma source findings remain proposed until the analyst acts.

## 5. Sigma

`sigma_list` rows are `{pack_sha256,name,available,coverage}`, sorted by
pack digest. Coverage is `complete`, `partial` or `unavailable` for the
authenticated case source candidates. For the actual run scope use a preview.
Action `sigma_run` takes `{pack_sha256,from,to}` with from strictly before
to and the existing run bounds. It presents the exact installed/admitted pack,
scope, matched classes and uncovered rules before using the existing signed
case admission and evaluator. No download is triggered. Preserve per-rule
budgets, and retain the same partial/indeterminate semantics and custody.
Result is `{run_sha256,evaluated,skipped,indeterminate,findings}`; all counts
come from committed run results. The GUI describes indeterminate rows as
unavailable exact fields, and shows partial coverage even with zero matches.
Installation, updates and removal stay in IRMind's package flow.

## 6. Reports

`report_list` rows are `{report_sha256,format,language,artifact_bytes}`, sorted
by signed publication sequence. Both `report_preview` and `report_publish` use
`format` in `md|pdf` and `language` in `en|es`. Request
`report_preview {case_id,head,format,language}` returns
`{preview_sha256,facts,limitations,clipped}`. Facts and limitations are guarded,
inert UTF-8 previews with at most 8 KiB combined. If clipped, offer full review
in IRMind. A preview is bound to the exact case head, selected format and
language, and existing analyst text. The approved renderer verifies citations
and inclusion of only confirmed findings. Action `report_publish` takes
`{format,language,preview_sha256}`, requires the full exact preview in the
action review, and executes the current signed publication.
Result is `{report_sha256,artifact_bytes}`. A changed head or digest requires
a new preview. Markdown/PDF bytes and V12 proof objects are unchanged. Authoring
analyst text stays in IRMind's existing signed workflow.

## 7. Seal, export and verify

- `case_seal` takes `{}`. Authenticate the chain, display the exact head,
  inventory and Analyst fingerprint, and apply the existing seal checks for
  pending work and proofs under the case lock. Result `{seal_sha256,head}`.
- `case_export` takes `{destination,include_originals}`. Confirm the exact
  sealed head, output selection and originals choice. Use the existing V12
  exporter and custody limits. Reserve an approved destination, use an
  atomic temporary write in its parent, and reject links, replacements and
  overwrites. Result `{sha256,size_bytes}` describes the finished artifact.
- `case_verify` takes `{source_root}`. The path is null for normal private
  case verification. Require review of an external root and use existing
  original resolution, proof verification and verified outcome reporting.
  Return `{verified,head,notices}`, where notices is a bounded array of
  at most 16 fixed codes in `missing_original|partial_source_query|partial_sigma|ingest_gap`.
  An additional notice or checked artifact unavailable in this projection is
  surfaced through the TUI. Verification of a portable file stays in the
  existing independent CLI verifier with an expected public key.

Cancelling before final publication removes temporary output. Sealing and an
already published artifact survive disconnect. A stale selection or invalid
source prevents a success result.

## 8. Budget

`budget_status {case_id}` returns `{head,allocated,organization,effective,usage,source_query}`.
The first three allocation fields use `{model_tokens,tool_calls,cloud_bytes}`.
Allocated and effective may be null if the case has no applicable signed
allocation. Usage is `{model_tokens,tool_calls,cloud_bytes,ordinary_input_tokens,
cache_read_tokens,cache_write_tokens,cache_reporting_complete,output_tokens,cost_microusd}`.
Cache counts and cost may be null for unavailable data. Keep existing accounting.
For each populated effective limit, the 80% warning uses exact integers and
`used * 100 >= limit * 80` in at least 128 bits. Source query is null when unconfigured, or
`{scan_bytes,retained_rows,retained_bytes}`, each a
`{allocated,organization,used,reserved}` object. Unknown provider usage
is never reported as a measured zero or recovered as capacity.

Action `budget_set` takes `{model_tokens,tool_calls,cloud_bytes}`, shows the
old and new limits and the current ceiling, then writes the existing signed
case budget operation. Result is the authenticated budget view. Verify under
lock and reject above-ceiling requests. Source-query allocation changes stay
in the separately approved operation, through the TUI. A request never
starts a model call or changes charges.

## 9. Subagents

`subagent_list` rows are `{plan_sha256,task_id,kind,state,rounds,model_tokens,tool_calls}`,
ordered by signed plan sequence then task ID. Kind is `triage|cloud|endpoint|network|kubernetes|threat_intelligence`.
State is `preview|running|waiting_approval|complete|failed|cancelled|interrupted`.
Read only committed projections of progress and usage. IRMind shows the plan's
exact source selection, six built-in types, per-child and total reserved tokens,
calls, rounds, and applicable scan and retention dimensions. Cost is an estimate
where available. A plan preview that cannot be shown completely goes to the TUI.

`subagent_preview {case_id,plan_sha256}` returns
`{head,requires_analyst,reservations,tasks}`.
Plan totals and each task's `reservations` use the same
`{model_tokens,tool_calls,rounds,cloud_bytes,scan_bytes,retained_rows,retained_bytes}`.
Each task has `{task_id,kind,objective,local_source_hashes,query_source_ids,
remote_scope,reservations,skill_snapshot_sha256}` in signed ordinal order.
Use the existing SHA-256 task ID. The task nonce remains internal. Local source hashes
are the evidence hashes in the verified task set. Adopted query source IDs
are the configured identifiers in that task's authorized query share. The two
arrays are sorted and unique. Remote scope and skill digest can be null.
The exact per-task plan stays with the authenticated digest. Derived values are
rechecked against the live case and broker. Before a below-threshold launch,
`subagent_seen {case_id,plan_sha256,head}` acknowledges display of that current
preview and replies `{accepted}`. It grants no capacity. Once sent, the engine
still applies the analyst preference and the complete broker checks. A plan
requiring confirmation starts only through action `subagent_start` with
`{plan_sha256}` and the existing signed Analyst plan decision under the lock.
A plan that already started fails the stale decision check. As in the
[approved V2 plan contract](v08-child-source-query-contract.md), the threshold
is strictly above 25% of any of tokens, tool calls, billed scan bytes, retained
rows and retained bytes. Check it over the whole plan and reject any positive
reservation beyond the remaining amount. Individual child tool or query
approvals keep their own authorization and task binding.

`subagent_cancel {case_id,plan_sha256,task_id}` returns `{accepted}`. A null
task ID requests plan cancellation. Only the admitted plan and task may be
targeted. Use the existing broker cancellation, release of reserves and
durable recovery behavior. Cancellation never replays a provider request.
Recovery of interrupted work stays in IRMind's existing confirmed recovery
flow.

## Acceptance

Run the vectors independently in client and server tests. Exercise the
file-keystore and terminal admission paths, wrong and malformed phrases,
an untrusted client, wrong-case or concurrent sessions, process replacement,
both review deadlines and late verification, cancellation, and OS-keystore
handoff. Check stable pagination under appends, filter binding, changes to
an already paginated row, and seal transitions. Exercise every publication
or mutation over a synthetic case. After a stale review, disconnect or
forged confirmation there is no new custody entry. A committed action resolves
to the same current IRMind record and proof that the TUI produces. Verify a
sealed export across platforms. The GUI contract has no authority to alter
those records or verification rules.
