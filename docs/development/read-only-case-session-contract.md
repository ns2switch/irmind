# Read-only case sessions during a signing session

Status **Proposed for v0.9**. The first operations are local indexed search,
timeline and single-record display. Any operation that emits a signed entry,
executes a model tool, opens an uncopied original or invokes recovery stays
with the signing session. Case and export encodings stay as specified by their
existing contracts.

## Trust and access

A separate reader opens the case store in read-only mode. It never opens the
encrypted vault, loads signing keys or provider credentials, creates a keystore,
repairs storage, or resumes a deletion. Authorization to read the case comes
from the same local operator access as existing case commands. Verification
uses a trusted Analyst public key fingerprint supplied or previously confirmed
by the operator, and Agent keys bound to the authenticated case history under
that trust anchor. A key found in the same unauthenticated database cannot
establish trust. A missing or ambiguous anchor stops the query. A tombstone or
case deletion in progress also stops the query.

Bind the reader to the case UUID, verified audit head and operation head, and
the authenticated artifact inventory. Obtain those reads from one database
snapshot. Retain the snapshot and verified file handles for the query. Verify
the artifact bytes used by the query against that inventory, so an open
descriptor alone cannot make a subsequent file modification trusted.
If the required artifact set changes, either use the exact still-verifiable
snapshot or return a fixed retry message. Apply case scope and ContentGuard as
usual. Label results with their snapshot head. Keep private storage paths out
of tool errors and display. Reading never creates a new custody receipt.

## Coordination with the signing session

The existing exclusive lock stays mandatory for unlocking a signing vault and
for every signed write. The reader does not take or bypass that lock. Its
read lease is compatible with ordinary case writes and prevents deletion or
physical cleanup of the retained artifact generation. It is acquired and
released using the existing case lifecycle locks wherever possible. A reader
cannot recover cached or stored secrets. Normal TUI reads can still use the
session that already owns the vault. Cross-process IPC is outside this contract.

## Acceptance

Exercise two independent processes against a synthetic case, with the signing
session gradually ingesting, appending, compacting and sealing. Verify that the
reader has a coherent result and that every shown row authenticates against
its declared heads. Test that a denied deletion while leased can proceed after
the lease is released through the existing rules. Replace the public-key
anchor, the case UUID, and an indexed artifact independently and require closed
failure. Test concurrent signing attempts, a possible writer crash, no change
in the reader's keystore and signed-chain bytes, and stable diagnostics on
Linux, macOS and Windows. Once qualified, document the operator-supplied public
fingerprint and read-only commands in both languages.
