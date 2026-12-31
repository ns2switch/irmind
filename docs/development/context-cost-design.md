# Context cost, prompt caching and bounded context management

Design only. The observer and offline calculations measure the current engine;
no product cache markers, nonce changes, paging, context thresholds or auxiliary
models are implemented by this proposal. Output generation continues to use the
native model maximum and request-boundary accounting. No provider was called.

## 1. Baseline and reproducibility

Baseline engine: `55331ce7dd68acbe1299e50f9548876223e00d19`. The scripted
`LlmPort` receives real `CompletionRequest` values from ingestion, skills,
investigation, compaction and the three-child broker. It reports simulated usage:
`ceil(provider-neutral UTF-8 JSON bytes / 4)` for input and response bytes / 4
for output. This is a planning convention, **not a provider tokenizer, production
admission bound or measured bill**. Roles, call IDs, schemas, nonces and replayed
messages are included. Existing policy defaults, including 25 rounds, remain.

The prefix simulation puts tool definitions before messages, then finds the
longest byte prefix among prior requests **of the same actor**. For one illustrative
cache model it requires 1,024 simulated tokens and rounds down to 128-token blocks.
Those parameters are not universal vendor rules. It assumes perfect retention,
no eviction, sufficient breakpoints and compatible routing; real hits may be zero.
HTTP JSON key order is not itself the provider's tokenized prompt order.

Important correction to the initial hypothesis: automatic-cache providers may
already reuse much of a single turn. This run cannot establish actual cache hits
or savings. The engine currently discards their cache breakdown. After a skill
load, the allowed catalog contracts; preserving a larger catalog just to keep a
cache hit would be unacceptable. A greeting remains tool-free.

Current compaction tests **48,000 message/argument bytes**, excluding the tool
catalog, and summarizes in 24,000-byte chunks. Other independent bounds already
reduce `raw_records` to a 2,000-character excerpt. In these traces the largest
Tool messages were 2,520 bytes in the skill investigation and 4,883 in the mixed
plan, including envelopes/skill text: the 10,000-byte policy maximum is not the
size of every tool result.

## 3. Stable context without promoting untrusted content

Build an explicit context plan: trusted instructions and the allowed tool catalog;
then admitted skill capsules and immutable old conversation; then the changing
case snapshot, recent complete exchanges, current analyst input and new results.
The exact provider order may put tools before system. **Skills, case data,
compaction summaries and prior model text stay in guarded UNTRUSTED user/tool
content, never system.** Assistant/tool-call pairs remain atomic and linked by ID;
never move a tool result ahead of its assistant call for caching.

Freeze canonical tool names, descriptions, schemas and ordering for a permission
epoch. A policy/scope/model/profile/skill change starts a new epoch and cache
namespace; it does not preserve obsolete capabilities. Children use their own
source set, context and tool intersection. Never pool root and child histories.
Loading a skill may invalidate the prefix once; afterward reuse its admitted
snapshot. Removing or changing its permissions invalidates the prefix immediately.

### Nonces: retain the present defense by default

A nonce makes an enclosing delimiter unpredictable when untrusted text is first
admitted. It is not an authorization capability or a guarantee that a model will
ignore malicious instructions. The model, the analyst, a provider and potentially
an attacker with observation access can learn a nonce after use. A case/session
nonce would then be predictable for later evidence controlled by that attacker.

Current `isolate_untrusted` escapes **only the opening/closing delimiters for the
supplied nonce**. It does not escape every old nonce. A previous nonce inside a
fresh turn remains literal data; it does not match that turn's enclosing marker.
If every admission isolates against a reused case nonce, exact matching markers
are still escaped: knowledge alone is **not** a bypass. Reuse nevertheless removes
the fresh-boundary defense in depth and makes an accidentally unisolated path
persist across the case. A session nonce only shortens that exposure; it becomes
known after the first request too. Proving coverage of every admission path,
normalization and fragment boundary would be necessary before approving either
choice. Do not claim nonce secrecy is permanent or introduce reuse as a cache-only
change.

Safe first increment: retain the fresh per-turn nonce and cache only the stable
trusted head, with ordinary within-turn append-only reuse. This does not make the
rewrapped historical material cacheable across turns.

A later, separately reviewed alternative is **immutable admission capsules**:
fresh random nonce per newly admitted block, unchanged guarded bytes when replayed,
and bounded escaping of *all delimiter-shaped input* before applying an envelope,
including old active nonces, after final decoding/normalization and concatenation.
Store/hash the guarded capsule and its guard/policy
version; changed guard policy invalidates or regenerates it. No mutable source is
trusted from a previously verified hash. New evidence never inherits an old block's
nonce, and blocks from another case/child are not imported. This requires its own
encoding/escaping contract and hostile-evidence tests before rollout.

## 4. Provider cache profiles

| Provider | Proposed behavior and authoritative reference |
| --- | --- |
| Anthropic | Explicit `cache_control` on stable system/tool and guarded message blocks, at most four breakpoints; keep long-gap retention opt-in. A breakpoint's prefix must actually remain identical. The documented 20-position lookback means one final marker is not sufficient for every long history. Read `cache_read_input_tokens` and `cache_creation_input_tokens`. [Official caching guide](https://platform.claude.com/docs/en/build-with-claude/prompt-caching). |
| DeepSeek | Automatic prefix caching; no enable flag or speculative warm-up request. Persistence boundaries and best-effort retention matter. Read `prompt_cache_hit_tokens` / `prompt_cache_miss_tokens`; the former also appears as `prompt_tokens_details.cached_tokens`. [Cache guide](https://api-docs.deepseek.com/guides/kv_cache/), [Chat API usage](https://api-docs.deepseek.com/api/create-chat-completion/). |
| OpenAI | Automatic caching, stable prefixes and model-specific capabilities. Earlier profiles may use an opaque stable `prompt_cache_key`; current newer profiles have different routing/write/lifetime rules. Read Chat Completions usage fields; do not transplant Responses-only controls into the current adapter. [Official caching guide](https://developers.openai.com/api/docs/guides/prompt-caching), [Chat API](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create). |
| OpenRouter | Follow both the selected model and routed provider; preserve supported explicit markers and read `prompt_tokens_details.cached_tokens` / `cache_write_tokens`. Routing changes may lose reuse. Do not silently pin a new provider or change data residency for a hit. [Official guide](https://openrouter.ai/docs/guides/best-practices/prompt-caching). |
| Other compatible/local | Unknown by default. No unsupported cache fields, claimed hits or invented prices. Expose declared capabilities only where documented/tested for that endpoint. Native server-side caches may exist without client controls. |

Use an opaque case/profile/actor-scoped cache namespace where supported, without
case titles, evidence, credentials or personal paths in a routing key. A cache key
is not an access-control boundary. Cache reads never import another case's data.
Do not prewarm, keep a cache alive, retry an ambiguous billed request, extend
retention or send data to a second endpoint without explicit analyst configuration.
Provider retention/residency rules still apply; case sealing cannot erase their cache.

## 5. Accounting and /budget

Normalize reported usage to disjoint **ordinary input, cache read, cache write and
output**, retaining model/endpoint, availability and write lifetime. For OpenAI/
DeepSeek/OpenRouter, cached counts normally subdivide the reported input total:
do not add them again. Anthropic's total input is
`input_tokens + cache_read_input_tokens + cache_creation_input_tokens`.
Missing breakdown is unknown, not zero. Repeated streaming usage snapshots are
updates, not independent bills. Reject inconsistent breakdowns for pricing while
retaining a known total and the paid response.

The case token budget charges **every logical input token once**, including reads
and writes, plus output. Cache-price multipliers affect money, not token identity.
For example, a 0.1× price does not turn ten cache tokens into one budget token.
Child input reservations still cover the full request, never an assumed hit.
Keep request-boundary admission, actual overrun settlement and no credit from debt.

With complete configured rates, estimate:
`ordinary * input_rate + read * cache_read_rate + write * cache_write_rate + output * output_rate`.
Honor the provider/model/TTL rate; writes can cost more than ordinary input.
Without sufficient rates/breakdown, show cost unavailable rather than an invented
zero or a falsely bounded estimate. /budget shows all four quantities separately,
the combined charged total and any known cost; status-line display stays compact.

Extending `ModelUsage`/`UsageEvent`, branch reports and signed accounting bindings
requires a concrete receipt/schema amendment and new canonical vectors. Current
signed usage readers use closed fields; extra JSON keys cannot simply be slipped into signed
records. Unknown usage must not free an unsettled reservation. This design is not
that format approval.

The proposed first-increment [concrete accounting amendment](context-cache-accounting-contract.md)
provides the public value types, signed payload encoding and synthetic vectors
for that separate review.

## 6. Profile-aware compaction

Add a context profile distinct from `ModelOutputProfile`: documented/declared
window, tokenizer/counting capability, provenance and analyst input threshold.
Expose **Context window**, **Compact at** and **Target after compaction** in
`/settings model`, alongside the separate output capability. Persist analyst edits
through signed configuration; no model tool can change them. A proposed additive
`LlmPort::context_profile()` defaults to unknown. Its concrete contract must define
integer ranges, high/low-water validation, provider framing and policy ceilings
before implementation; do not infer context length from the output maximum.
Proposed initial prudent ceilings: **128,000 input-token upper bound and 512,000
serialized request bytes**, including tools/envelopes; lower provider windows win.
Use a safety margin and the unchanged native output maximum. An incompatible
window/output declaration produces an actionable settings error, not a smaller
output allowance or omitted safety instructions.

Use exact compatible token counts when available. Without an approved tokenizer,
use a conservative byte/framing upper bound for admission; the four-byte planning
estimator from this study is not safe enough for that job. New tokenizer
dependencies or counting-network calls require separate review. Unknown windows
retain the current conservative behavior and show how to configure the profile.
A candidate trigger is 75% of the safe input allowance, with a 45% post-compaction
target, instead of compacting repeatedly just below the same boundary.

Summarize one large eligible block **only if it fits the summarizer's window,
byte bounds and case admission**. Otherwise retain bounded hierarchical batches.
Preserve recent complete exchanges, exact source references, confirmed findings
and pending questions; validate summary citations against the case. Keep the full
guarded model reply signed within existing security limits. A separate bounded
summary used for future context is not a cut to the paid displayed answer.

## 7. Bounded tool summaries and pages

Most ordinary tool results are already stored as full bytes with an evidence
hash and signed `ToolResult` reference before a guarded model excerpt is returned.
Reuse those immutable bytes rather than rerunning queries. Skill reads and child
summaries have their own snapshot/branch provenance and are not silently replaced.

Propose a typed summary containing coverage/truncation, source hashes, useful row
IDs and a result ID, initially budgeted near 1 KiB plus 160 bytes of reference
metadata. A bounded Read tool can request a page of that exact result. Bind every
cursor to case, result hash, original authorized call/source set, row order and
policy epoch. Revalidate current scope/organization ceiling; never treat a hash
as permission. Each page counts as a tool call, is cancelable and passes taint,
provenance and ContentGuard. No fresh remote read is hidden behind a local cursor.

Keep the existing 5 MB acquisition cap, 1 MB guard input and 10,000-byte model
result policy. Initial paging should only expose a complete logical text that can
be screened safely within the existing guard limit; larger/binary objects remain
unavailable rather than bypassing it through tiny chunks. Do not leak a secret
split across page boundaries. No unlimited result retention, calls or page count.
A bounded case-local result lookup may need a reader port; the tool vocabulary,
receipt authorization and cursor encoding need a concrete contract first.

## 8. Optional auxiliary model

In `/settings model`, an **Auxiliary model** section reuses the provider/URL/model
and masked-credential flow. A signed profile for compaction/summaries is off by default; absence
uses the primary model. Provider, endpoint, model, native output/context capability,
SecretBackend key reference and role are explicit. A different remote endpoint
requires its own data-disclosure confirmation; no ambient key or silent fallback.
Summarization remains tool-free and guarded, with the actual model and usage signed.
An optional child-model choice must be visible in the plan and frozen before its
reservation; it cannot change a running child's budget or allowed sources.

## 9. Priority, effort and acceptance gates

After design review: first concrete ports/usage vectors; then adapter accounting
and cache markers with recorded synthetic streams; then prefix planning without
nonce changes; finally separately reviewed paging, capsules and auxiliary profiles.
No speculative cache hits fund reservations. No per-response token cap returns.
Tests must cover unknown/missing cache fields, conflicting snapshots, write/read
normalization, cache expiry/routing changes, old-nonce injection, edited evidence,
role separation, tool-pair validity, source-restricted children, page-boundary
secrets, exhausted budgets and full-response export. Compare quality and paid
usage on real models only through an explicit analyst-run evaluation.

## Approved implementation scope

The first increment implements provider cache accounting and stable trusted-prefix
cache markers as specified in [the accounting contract](context-cache-accounting-contract.md).
Immutable capsules and nonce changes, result summaries and pagination, and an
auxiliary model are separate from the per-model context profile.

The request still has a byte-for-byte provider safety bound, including framing,
against the documented context window minus the provider's maximum output. The
serialized body is capped at 512,000 bytes. Signed reservations and usage
settlement continue to use their existing bounds.

For a known model with expanded history, the application's separate 128,000
input-token ceiling starts with two serialized bytes per token. A higher
confirmed input-token ratio observed in the case tightens that estimate. The
history allowance triggers compaction at 75% and targets 45%, with room for
the serialized tools and other framing. Unknown or local models retain the
48,000-byte profile. The 48,000-byte profile keeps its existing compaction
behavior for known models too.

The existing signed request label records the context allowance and the effective
input ceiling, along with the serialized size when available. Per-turn nonces
and untrusted-content isolation remain unchanged.
