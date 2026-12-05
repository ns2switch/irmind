# PCAP B0 contract for review

This contract proposes offline PCAP and PCAPNG ingestion as a patch release.
Case format 8 and export V12 retain their current envelopes and validation.
B0 contains documentation and synthetic vectors. It changes no dependency,
decoder, mapping, signed format or runtime behavior.

## Inputs and boundaries

Accept classic PCAP 2.4 in both byte orders and with microsecond or nanosecond
timestamps. Recognize the four magic values by bytes. Use the per-file
snapshot length and link type. In PCAPNG, require a valid Section Header Block,
derive byte order anew per section, and reset interface numbering at every
section boundary. Support Interface Description, Enhanced Packet and Simple
Packet blocks. A Simple Packet uses interface zero and has no timestamp.
This classifier does not infer a format from a file name or adjacent files.

Validate a full record or block envelope before using any packet byte.
In PCAPNG, lengths must be aligned, fit their type-specific minima, and
agree with the trailing length. Check the captured length, declared original
length and padding inside the block. Resolve packet interface IDs only
against the current section's committed interface descriptions. Ignore
unsupported, entirely framed control blocks. Decryption Secrets Blocks,
Name Resolution Blocks, optional comments, unknown vendor data and
application payloads have no effect on the projection. No live capture,
decryption, name resolution, reassembly, parser subprocess or network access
is part of this design.

Use a 1 MiB maximum captured packet or block, 256 interfaces per section,
and 256 options per description. Use the existing source-read and output
limits and cancellation points. Earlier limits still apply when tighter.
Check increases and offset arithmetic before allocating, converting or
advancing. Unknown block types inside a valid envelope can be skipped
without keeping their body. Keep at most one bounded record in memory.
Option 9 (if_tsresol) defaults to decimal microseconds when absent.
Respect its decimal or binary encoding and the signed if_tsoffset.
Use integer arithmetic and reject a resolution or conversion outside the
existing supported time range. Missing timestamps remain absent. A timestamp
with excess precision is represented at nanosecond precision by flooring
the fractional second. Retain the original tick and scale in the record view.
Classic PCAP fractional values must be within the unit.

A capture cut at physical EOF retains every complete packet up to the last
verified boundary. One nonempty incomplete terminal record or block counts
as one rejected record with a bounded incomplete-tail notice. A clean EOF on
a record boundary issues no such notice. A truncated global header or first
Section Header Block is inadmissible. An invalid complete length, trailing
length mismatch, unknown interface or contradictory framing is a structural
error. The source fails closed for an untrusted framing boundary. An
authenticated packet envelope with unsupported packet semantics stays
available as a readable, unclassified packet record. Never search ahead for
magic or a putative resynchronization in payload bytes. Unreadable underlying
I/O, a resource-cap violation and cancellation are distinct from a short
tail and do not give permission to retain a partial source.

The entire input, including a cut suffix and nonpacket blocks, remains
covered by the ordinary source hash and existing source verification.
Standalone and imported captures go through existing file admission and
the isolated evidence pipeline where applicable. No environment fallback
or broader path policy is introduced.

## Record view and citation

One complete packet is one source record in file order. The record index
counts complete packet records and blocks from zero over the entire input.
Control blocks and the cut suffix consume no packet index. The reference
includes the original source SHA-256, packet index, and the physical byte
offset of the packet-record or packet-block header. The offset is measured
from the start of the admitted source, before any packet-level header.
Interface ID, section ordinal, timestamp and timestamp precision, link
type, original length and captured length remain readable even when the
transport is unclassified.

The normal original-record index stores a bounded JSON object of packet
metadata and validation observations. It uses fields from the existing
source-record and common-event contracts. A native decoder ID/version such
as `parser-pcap` / `pcap-source-v1` identifies this source type without
changing the case, source-record or export encoding. A separately identified
mapper projects existing network categories, source and destination IPs,
transport and ports when observed. Keep the receiver and sender roles distinct.
An address or port alone cannot establish protocol outcome, process, user,
host owner or service.

Baseline layer scope is Ethernet (bounded VLAN stack), raw IPv4/IPv6,
Linux cooked v1/v2 and loopback/null. Run a bounded IPv4 or IPv6 header walk
for validated IP. Report literal IP version and final transport protocol
when present. Read TCP and UDP ports only from available first fragments,
including the IPv6 fragment-header case. Preserve unsupported link types
and truncated snapshots as an unclassified packet with the observed lengths.
An original length exceeding captured length is a snapshot observation, not
evidence of a cut capture file. For routing or tunnel payloads, only the
validated outer layer is in scope. Use the versioned IANA link-type registry.

`raw records` presents that same bounded metadata for the exact cited
packet, including the offset and any missing-layer or cut-snapshot reason.
It is legible without a hex dump. No packet payload, optional comments, key
material or decoded user text appears in a model-facing raw record by default.
Original capture bytes remain under normal evidence access policy.
Search, timeline, seal, rebuild and V12 export retain existing traceability
through the source digest and record index. Unsupported receivers should see
the same explicit exact-decoder/mapping capability error as any new source.

## Dependency decision

Recommend an offline Rust decoder using existing checked I/O, source
limits, hashing and standard byte conversion. Add no production dependency
for B1. The accepted block and link-layer subset is finite and can be
structurally validated before inspection. Keep envelope handling separate
from link/transport projection, with independent vector tests of both.
The comparison below remains useful if B1 needs a broader compatible subset.

| Option | Dependency and review implications |
|---|---|
| Small bounded reader in existing Rust pipeline | Zero new dependencies, fixed block/packet budgets and explicit distinction between clean EOF, incomplete terminal envelope and structural error. IRMind maintains the limited grammar and tests every supported length, endian and timestamp boundary. |
| [pcap-parser 0.17.0](https://docs.rs/crate/pcap-parser/0.17.0/source/Cargo.toml) | MIT OR Apache-2.0. Streaming API available with no default features. Adds the crate, circular buffer, nom and rusticata macros to the existing lockfile. Still needs IRMind limits, application-specific EOF classification, link/transport projection, and a dependency/advisory review before adoption. |
| [pcap-file 2.0.0](https://docs.rs/crate/pcap-file/2.0.0/source/Cargo.toml) | Rust PCAP/PCAPNG reader/writer. Carries the writer/round-trip API and a byte-order helper. Still needs the same checked bounds, original-evidence rules and deployment dependency review. |
| Live libpcap/Npcap binding | Exceeds the offline acceptance boundary and changes the native deployment requirements. |

A packet-layer crate would be a separate decision if the B1 scope expands
beyond those fixed headers. There is no dependency update in this block.
Format references are IETF work in progress, pinned here
[classic PCAP](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcap-09),
[PCAPNG](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcapng-06)
and [link types](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcaplinktype-18).

## B1 acceptance checks proposed by B0

- Run the [synthetic vectors](vectors/pcap-b0.json) in a bounded streaming
  decoder, including split reads, precise timestamps, unsupported records,
  and cut and structurally corrupt captures. Validate the existing decoder
  contract and error semantics when a read itself fails.
- Assert every complete packet is emitted in source order and exactly once.
  Compare indexed output, metadata views and quotes on all five distribution
  targets. A restorable temporary outcome must not hide an infrastructure
  failure or structural error.
- Drive admitted capture → query → readable raw records → seal → V12 verified
  export → exact rebuild. Capture the old source-format and export-V12
  vectors unchanged and compare the five distribution manifests. Test with
  the new mapping isolated from existing native identities.
- Before a PCAP patch, finish the agreed B1–B3 work and exercise the release
  installer, reproducibility and public provenance gates.

Regenerate the vectors with `python3 -B docs/development/vectors/pcap-b0.py`.
The generator produces test inputs and expected observations. It does not
decode a capture or implement ingestion.
