# ContentGuard v2 contract · v0.8.5 proposal

[Español](../es/development/contentguard-v2-contract.md)

Review required before implementation. This replaces evidence presentation by
ContentGuard, with the existing fail-closed boundary and independent tool policy.
It uses the existing `GuardActivated` fingerprint and audit kinds, case 8 and
export V12. Bind the new rules, limits and interpretation tables to a new
fingerprint; preserve the fingerprints recorded in existing cases. Do not write
back to originals, mapped rows or the signed evidence commitments. Keep V1 for
unstructured contexts until the applicable V2 adapter has passed its tests.

## Input, coordinates and output

The adapter authenticates evidence and supplies the existing citation
`(source_sha256, record_index)`, parser/schema identity and structural position.
A field name, tag, embedded URL or value never authenticates its own schema.
The model gets the verified citation outside the evidence text. Each visible
value, including intact identifiers and schema locations, remains inside the
existing `UNTRUSTED_<nonce>` boundary. Tool admission, egress authorisation,
permissions, authenticated analyst access, and citation verification still
apply. No content returned by the guard becomes runnable or trusted.

The guard minimally replaces each unsafe source span with a fixed placeholder
`[REDACTED_rNN]`, assigning zero-based `r00`, `r01`, etc. in field traversal and
then byte order. The model and analyst see the same notice with canonical field
reference, fixed rule, and half-open original UTF-8 byte range `[start,end)`.
The browser/TUI renders evidence as escaped text. Inspection normalisation and
escaping are not applied as changes to the evidence value. The problem value is
absent from the notice, the model request and diagnostic logs. An analyst-only local view resolves the citation by checking the source and
ordinal, then shows the original field as escaped plain text under the existing
case and original-read permissions. The model still receives the screened
view. The analyst can also verify and inspect the authorised source outside
IRMind. If the original is unavailable, the view reports the reason and
retains the citation. Only audit information already carried by a screened
output or existing guard notice is emitted. This proposal adds no signed fields or kinds.

Use JSON-style field references in the notices. Indices are zero-based. Render
known field components literally; identify unsafe names by their ordinal within
the authenticated object and never echo those names. Nested XML positions have
an additional presentation-only location (node ordinal and `text`, `comment`,
`cdata`, or attribute ordinal). Byte ranges always refer to the original JSON
scalar after decoding its JSON string escapes, or to the original field name.
Missing, overflowed or unavailable values have an explicit state and citation;
they never look like an empty or absent field. Rows with unparseable structure
carry a fixed diagnostic and citation. The fail-closed branch for an unparsed
record is a prerequisite for this contract: presentation of arbitrary bytes
without a trustworthy span map is unsafe.

## Recognised identifiers and audit of existing masks

Validate the complete value against the authenticated field type. For untyped
text, only clearly delimited complete identifier tokens may be considered,
never a prefix or substring of an arbitrary value. A recognised identifier
exempts its exact token from personal-data heuristics. It remains subject to
hostile-content, secret, egress and scope checks. Retain the original spelling.
Typed AWS account numbers and identifiers of numeric events require schema
provenance; a bare number in prose cannot exempt a phone or credential.

| Value or current rule | Treatment in evidence sent to the model |
| --- | --- |
| GUID | Full 8-4-4-4-12 ASCII hex, with matching optional braces. Preserve the digits. |
| SID | Validate the full security identifier and each bounded decimal component. |
| Hash | Supported digest width and exact hexadecimal for authenticated hash fields. Standalone secret recognition has precedence. |
| ARN | Validate the recognised ARN structure with a bounded nonempty resource and no controls. The resource portion still receives instruction and secret checks. |
| Event ID and cloud account number | Validate against the signed parser/schema's documented type and range/width. Require canonical unsigned decimal for numeric schemas. |
| IP address | Parse the full IPv4 or IPv6 token, with normal syntax and no suffix. Keep original spelling; only comparison canonicalises. |
| `email` | Retain visible redaction for a free-text email sent to the model. Account identifiers that look like email remain redacted under this proposal. An analyst can read the original. |
| `phone` | A free-text international phone indication can be useful for privacy but digit runs in timestamps, GUIDs, IPs, SIDs and account IDs distort forensic evidence. Retain the current match strength for unclassified text; exempt only the validated tokens above. Make every change visible. |
| `secret`, `private_key` | Retain and identify spans without exposing original bytes. Credentials can remain usable, unlike ordinary evidence identifiers. |
| `terminal-control`, `hidden-html`, `encoded-blob`, `instruction-in-evidence`, `instruction-in-json` | These protect the output and instruction boundary, separate from personal-data masking. Preserve detection and sanitise with explicit spans or diagnostics. |

## XML and span attribution

Only authenticated XML-bearing fields and strict complete XML fragments are
eligible for schema treatment. Use a bounded parser that records input byte
ranges. XML is inert; never resolve a URI, fetch a schema, open an external
entity or execute an argument. Prohibit DTDs and external/general entities.
Permit predefined and numeric character references with checked UTF-8 mapping.

Recognise `xmlns` and namespace declarations structurally. Recognise
`xsi:schemaLocation` only when `xsi` resolves to the XML Schema instance
namespace; accept a bounded sequence of namespace/location URI pairs. URI
validation is syntactic, with no I/O. Exempt only the URL heuristic on these
schema spans. Keep scanning the entire name and value for every other rule,
including instructions expressed as decoded text or spread over adjacent nodes.
A declaration in JSON text, a fabricated `schemaLocation` prefix, a malformed
URI or a URL in a comment/argument has no exemption. Represent a schema URI as
a typed escaped display value rather than a clickable target. Apply remaining
instruction checks to the XML-decoded and percent-decoded URI text with a
bounded one-step percent decode. Invalid URI escapes fail schema attribution.

At an authenticated XML document boundary, preserve XML whitespace before and after the root, including CRLF. Display it escaped in the JSON string. Preserve a single UTF-8 BOM only at the start of the XML document. Inside an element with child elements and no meaningful text, treat indentation made of CR, LF, CRLF, tabs and spaces as XML formatting. Inside Arguments or its descendants, mixed text, attributes, comments, CDATA and elements that preserve XML space, use the normal screening rules. ESC is always screened. The approved margin vectors remain unchanged. The inter-element vectors add the approved exception to their former interior-CRLF expectation. [Document margin vectors](v085-evidence-query-vectors/xml-document-whitespace.json) · [Inter-element vectors](v085-evidence-query-vectors/xml-interelement-whitespace.json).

Run the existing whole-record detector as an oracle before allowing more text.
Compare the raw, locally decoded and canonical structural views, and scan
contiguous and space-separated scalar sequences in source order and canonical
field order, including field names and XML attributes, comments and CDATA.
Record spans for cues in every view. Where normalisation (including Unicode
confusables, supported base64 and numeric/predefined XML references) maps a
cue to several disjoint spans, neutralise the union of contributing spans in
all implicated values. If an opaque encoded token cannot provide a finer
span, neutralise that token. If attribution inside a parseable value is
ambiguous, omit only the implicated value(s) with a diagnostic. Preserve
independently verified siblings. Recheck the rendered post-redaction evidence
before wrapping it. If the detector still reports an unattributed cue, block
that presentation and emit the citation and diagnostic. This fail-closed
exception requires review along with the normal span-local behaviour.

## Bounds and release tests

Proposed ceilings per row: 64 KiB input, 32 KiB total decoded inspection data,
256 scalars, depth 16, 8 KiB per XML value, 256 XML nodes, depth 16, 64 attributes
per document, 64 recognised encoded tokens; at most 32 notices and the existing
tool response limit. Use checked arithmetic and bounded buffers. Never truncate
before inspecting a value and then mark the visible prefix clean. An exceeded
local bound marks that value unavailable plus a notice, or uses the failed row
presentation if structural isolation is impossible. Cancellation returns an
explicit operation result. Guard failures never mint evidence or citations.

Run the existing 19 approved URL vectors unchanged and compare the old and new
instruction verdicts. For every previously blocked cue that is now only partly
hidden, prove that the rendered evidence excludes the cue and every reversible
representation of its span; add false-positive, cross-field, malformed XML,
attribute, comment, CDATA, encoding, very-long-input and expansion-bound tests.
Verify that altering a field name cannot grant typed status or broaden tool
permissions. Test TUI/CLI views and the model adapter, unchanged raw citations
and signed replay, bounded work, and egress with a fake model first. Qualification
runs three times on the privately retained control cases, followed by the
release workflow after review.

[Synthetic vectors](v085-evidence-query-vectors/vectors.json) · [Generator](v085-evidence-query-vectors/generate.py).
