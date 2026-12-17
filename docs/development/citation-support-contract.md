# Checking whether local citations support an answer

[Español](../es/development/citation-support-contract.md)

Proposal for v0.8.4. The check is local and uses authenticated case rows. It
runs after response screening and before an answer is shown as factual.

## Claims and verified fields

Recognise a bounded set of explicit claims. Use one sentence or structured
claim item at a time, with its own citations. Parse RFC 3339 and the supported
explicit UTC date formats, canonical textual IP addresses, complete hashes,
explicit event IDs and bounded lexical names of accounts, hosts, files and
processes. Normalise time to UTC at the precision given by the claim.
Windows names may use deterministic case-insensitive comparison within the
same typed field. Preserve lexical identity for systems with case-sensitive
names. Never guess a time zone, a missing time component or a short hash.

Record the role of each value. A timestamp of a successful logon does not
support an account-creation timestamp. To mark a claim supported, accept
only registered event or field relationships. For example, a Windows
account-creation claim requires an event from the authenticated Security
provider with ID 4720, the target account field and the creation event time
in the same cited row. Presence in a comment or driver message does not
establish the same relationship. Split composite claims before checking.
Comparisons, causality, speculative motives, ambiguous roles and unsupported
cross-row joins are not checkable.

For a local-only case, a Linux account-creation claim can also use an
row with signed `parser-linux` and `mapping-linux-auth-extraction` bindings,
`syslog.appname=useradd`, a message
beginning with `new user: name=<account>, UID=<decimal>` and the explicit
timestamp from the same row. The original timestamp and the indexed time
must agree. Linux account names match case-sensitively. A similar message
from another program, an inferred timestamp or a row from an unregistered
decoder provides no support for this relation.

Resolve every citation by the recorded source SHA-256 and exact record
index. Check case scope and provenance and verify the row by the usual
custody path. Limit the first profile to 32 checkable claims, eight
citations per claim, and the existing local query time and memory limits.
When resolution or extraction hits a limit, report it as not checkable.
Keep the original evidence under the existing ContentGuard controls.

## Analyst result and persistence

- Supported. Every material value and registered relationship is present
  in authenticated rows and the exact coordinates are shown.
- Unsupported. The relevant cited rows resolve and lack the values or
  relationship, or contradict the claim.
- Not checkable. A cited row is unavailable, the claim is outside the
  supported grammar, or the result is ambiguous or incomplete.

Label each result beside the claim. Unsupported statements appear as
unverified model text in the local review area. The report's fact view
only uses supported statements eligible under the existing confirmation
rules. Store the check alongside the final answer in its existing signed
text field, using a fixed section rendered by IRMind. Escape the model
answer so it cannot impersonate the locally generated section. The case
format and export schema stay as they are. A future machine-readable
signed object needs its own proposal.

Optionally ask the model once to correct or withdraw listed claims within
the same turn. Admit that request under the preventive budget, supply only
the existing allowable context, disable tools for the correction and run
the local check again. Preserve the final local warning when the budget,
scope or verification prevents repair.

[Machine-readable synthetic examples](citation-support-vectors.json)
