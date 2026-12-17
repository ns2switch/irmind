# Case-scoped email pseudonyms

Status · approved for v0.8.6. No change to signed case or export formats.

Use a deterministic pseudonym where the existing evidence guard would redact a
complete, unambiguous email span. Keep the span's field, rule and location in the
guard notice. The evidence and its authenticated SHA-256 and ordinal stay
unchanged. An analyst can read the original locally through that coordinate.
The model receives no lookup function or address table.

For the first version, accept only the existing guard's email matches that
also validate as a complete ASCII email token. Preserve the local part byte
for byte because its case can distinguish addresses. Lowercase the ASCII DNS
domain and require valid labels. Quoted local parts, Unicode addresses,
malformed spans, oversized values and ambiguous boundaries retain the existing
opaque masking or presentation denial. No normalization is applied to
neighboring text. The existing instruction, secret, control and composition
checks still apply. If a mail span overlaps a secret or an instruction match,
that stricter result wins. Apply screening before and after the replacement.
The pseudonym stays inside the nonce-delimited untrusted block.

## Derivation and lifecycle

Provision a random 256-bit pseudonym key in the keystore at explicit case
creation or analyst enablement under the case lock. Read operations never
provision a key. The keystore entry is keyed by the case UUID and is distinct
from the analyst's
signing key, artifact signing keys and any search-index keys. The first
presentation without a verified key keeps opaque masking until the key is
available. It never uses an unkeyed digest or a shared fallback key.

Compute HMAC-SHA-256 over these byte strings, concatenated in order:

1. ASCII `irmind-case-email-pseudonym-v1` followed by a zero byte.
2. The 16-byte RFC 9562 UUID in network byte order.
3. The length of the canonical ASCII address as an unsigned 16-bit big-endian integer.
4. The canonical ASCII address.

Emit the first 80 bits of the HMAC as exactly 20 lowercase hexadecimal
characters inside `[EMAIL_V1_<20 hex>]`. The keyed token avoids a stateful
counter. Repeated addresses produce equal tokens for the same case across
sessions, tools and models.
For a million distinct canonical addresses in a case, the birthday bound on
an accidental collision is about 4.14 × 10⁻¹³ (roughly one in 2.4 trillion
cases of that size). If two addresses collide, their markers look the same
to the model. The analyst can distinguish them locally by opening each
signed source hash and record index and reading the named field and span.
Equal markers alone do not establish identity. Different case keys and the UUID
make tokens independent across cases. No plaintext cache or mapping ledger is
written. Neither the key nor the address is serialized into a guard notice.
The key is never included in an export. Keep the same key across normal
keystore rewrapping. If the key is lost or removed, keep previously recorded
pseudonyms as displayed and fall back to opaque masking in new presentations.
Keep a disabled marker in the original keystore when removing an entry.
Imported or restored cases never acquire a replacement key automatically.
Document the
stability limit when reopening the case without its keystore on another machine.

## Boundaries

Literal strings resembling a pseudonym in evidence are escaped before guard
markers are inserted. A copied marker remains text and grants no authorization
or query capability. No API accepts the marker as an alternate email search
predicate. Repetition and known context can still reveal that mentions within
a case refer to the same address. No mechanism can hide that equality from a
model while also using a stable token. Candidate addresses never enter logs,
telemetry, prompts, reports or responses through the pseudonymization path.
The local analyst can resolve a field with
`irmind raw-records <case> <source-sha256> <index> --analyst-field Event.EventData.Arguments`
under the existing policy and case acquisition checks. Provisioning in this
implementation occurs at explicit case creation. Existing cases without a
case key retain opaque masking. The pseudonymized presentation is used for
authenticated structured records, including raw records, `event_query` and
`evtx_query`.

A case setting for real email values is deferred. Loopback and a provider name
cannot certify a local, offline model. A future option would require a local
operator-confirmed model with a bounded, authenticated local process and no
remote forwarding, a case-specific opt-in and default masking. It would also
need a policy for persisted conversations and exports. It would never relax
screening for secrets or instructions.

## Synthetic vectors

The adjacent JSON uses public test-only key bytes. It covers
&#45;&#45;notify `analyst@example.invalid` in an EVTX `Arguments` value, domain and
local-part case, different cases, and missing keys. Guard integration tests
must also establish that a competing secret or instruction finding wins and
that literal pseudonym text cannot stand in for a guard-generated value.
