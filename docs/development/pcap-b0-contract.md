# PCAP B0 contract for review

[Español](../es/pcap-b0-contract.md)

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

Recognize gzip by its own magic followed by a PCAP or PCAPNG magic in at
most 64 KiB of decoded sample. The preflight uses the CloudTrail procedure.
Stream every member, verify CRC and length, count decoded bytes before
normalizing, and recheck source identity and hash after normalization.
Stop the second pass at its measured decoded-byte ceiling. Keep the 50 GiB
decoded maximum and the earlier source and disk policy ceilings. Reserve the
disk required by the existing spool before the second pass. B1 must measure
a conservative reservation for the bounded packet projection, including the
minimum envelope size. A change to the spool budget needs its own approval.
A truncated gzip member fails preflight even if its decoded prefix contains
complete packets. A structurally valid gzip whose decoded capture ends at an
incomplete packet follows the same cut-tail rule as a plain capture.

Validate a full record or block envelope before using any packet byte.
In PCAPNG, lengths must be aligned, fit their type-specific minima, and
agree with the trailing length. Check the captured length, declared original
length and padding inside the block. Resolve packet interface IDs only
against the current section's committed interface descriptions. Ignore
unsupported, entirely framed control blocks. Decryption Secrets Blocks,
Name Resolution Blocks, optional comments, unknown vendor data and
application payloads have no effect on the projection. No live capture,
decryption, name resolution, reassembly, parser subprocess or network access
is part of this design. Unknown control blocks contribute to a local count.

Use a 1 MiB maximum captured packet or block, 256 interfaces per section,
and 256 options per description. Cap each file at 10 million complete packets
and 1 million nonpacket blocks. Use the existing source-read and output
limits and cancellation points. Earlier limits still apply when tighter.
Check increases and offset arithmetic before allocating, converting or
advancing. Unknown block types inside a valid envelope can be skipped
without keeping their body. Keep at most one bounded record in memory.
Option 9 (if_tsresol) defaults to decimal microseconds when absent.
Respect its decimal or binary encoding and the signed if_tsoffset.
Use checked integer arithmetic. An unsupported resolution or time outside
the indexed range marks that packet time unavailable. A malformed option
envelope remains a structural error. Timestamp regressions are flagged in
file order. Timeline can sort by the existing timestamp and citation key. Missing timestamps remain absent. A timestamp
with excess precision is represented at nanosecond precision by flooring
the fractional second. Retain the original tick and scale in the record view.
An out-of-range classic PCAP fractional part marks time unavailable.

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
from the start of the admitted **uncompressed** source, before any packet
header. For gzip, the original-source byte offset is absent. The bounded
packet view carries a separate decoded-stream offset and the packet ordinal.
Verification uses the hash of the compressed original and a bounded decode
to recover the position.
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
including the IPv6 fragment-header case. Keep at most eight IPv6 extension
headers, advancing on checked lengths. Recognize VLAN TPIDs `0x8100`
(802.1Q), `0x88A8` (802.1ad) and legacy `0x9100`, with at most two tags.
A third tag leaves the packet unclassified with notice `vlan-limit`.
An unsupported EtherType leaves it unclassified with notice
`unsupported-ethertype` ("unsupported EtherType"). In both cases the
record keeps its observed lengths and any already decoded VLAN IDs.
These packet-level notices do not invalidate the capture framing. Record
ICMP and ICMPv6 type and code only from a complete header. Record each
fragment and its offset without reassembly. Preserve unsupported link types
and truncated snapshots as an unclassified packet with the observed lengths.
An original length exceeding captured length is a snapshot observation, not
evidence of a cut capture file. For routing or tunnel payloads, only the
validated outer layer is in scope. Use the versioned IANA link-type registry.

`raw records` presents that same bounded metadata for the exact cited
packet, including the offset and any missing-layer or cut-snapshot reason.
It is legible without a hex dump. No packet payload, optional comments, key
material or decoded user text appears in a model-facing raw record by default.
B1 depends on the general v0.8.1 raw-record fix. Both views and delegated
queries check the ordinal against the authenticated source's committed record
count and resolve the exact row. Keep the existing single-record read,
acquisition policy, case scope and query deadlines. B1 tests 99,999,
100,000, the last admitted ordinal and the first out-of-range ordinal
with the same rule used for the other file sources.

Original capture bytes remain under normal evidence access policy.
A new decoder registration and the magic sample are the only required
classifier changes. The retired case and export classifier remains at
case 8 and V12. Give PCAP its own mapping identity. When a shared
private network binding has to change to expose reuse, compare the affected
native mapping V2 closures in the five distributions and let the maintainer
review the identity change before B1. Reusing the public network contract
does not require changing the CommonEvent schema.

Search, timeline, seal, rebuild and V12 export retain existing traceability
through the source digest and record index. Unsupported receivers should see
the same explicit exact-decoder/mapping capability error as any new source.

### Approved amendment · Ethernet ARP

Classify EtherType `0x0806` on Ethernet (including admitted VLAN tags)
as ARP only for hardware type 1, protocol type `0x0800`, hardware
address length 6, protocol address length 4, and operation 1 (request)
or 2 (reply). Require the complete 28-byte ARP message before projecting
any address. Ignore trailing Ethernet padding. Retain the operation and
IPv4 and MAC addresses from the ARP sender and target fields, in separate
roles. Keep zero-address placeholders readable without indexing them as
entities. These are assertions in an untrusted frame and do not establish
device ownership, address-to-device bindings or a successful exchange.

Mark a broadcast request with a zero sender IPv4 address and a nonzero
target IPv4 address as a probe. Mark a broadcast reply with the same
nonzero sender and target IPv4 address as a gratuitous reply. A mark
describes the packet's form and does not establish spoofing or whether
an earlier request existed. For other frames, both marks are false.

An unsupported ARP link, hardware type, protocol type or operation leaves
the packet unclassified with `arp-unsupported-link-type`,
`arp-unsupported-hardware`, `arp-unsupported-protocol` or
`arp-unsupported-operation`, respectively. Missing bytes or incorrect
address lengths produce `arp-invalid-length`. The unclassified packet
keeps its ordinal, offset and observed lengths. These notices do not
invalidate the capture framing. LLDP and IGMP remain out of scope.
The existing source record, case 8 and export V12 encode these observations
without new signed fields. B1 tests the approved amendment using its six
synthetic vectors. [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html)
· [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227.html).

## Flow and application views

Use the existing network projection and CommonEvent ECS fields used by
Zeek and Suricata. The PCAP binding is a distinct source class within that
mapping family. Sigma does not opt into PCAP in this patch. Preserve
packet records in the existing evidence tools and filter them with the
current time and worker budgets.

An optional, deterministic local flow summary groups supported packet
rows by protocol, ordered endpoint pair (IP and port), and VLAN stack.
It runs within one source, section and interface. The first observed
direction sets forward/reverse. A 60-second inactivity gap or 15-minute
window closes a flow. A bounded table holds at most 65,536 active flows,
capped at 32 MiB before a run. At capacity, evict the oldest active entry
by last observed packet ordinal and then the canonical key. Keep counts
and surface evictions. Only timestamped, fully identified tuples enter
the summary. On a time regression retain file order and flag the row.
The flow's last-seen clock is monotonic. Counters use observed original
packet sizes and the summary distinguishes FIN, RST and incomplete or
unknown TCP state. A summary always points back to its source packets.
It is an on-demand projection over authenticated packet rows.

Use single-packet, bounded optional fields. Parse DNS names with at most
16 compression pointer hops, names up to 253 bytes and up to 16 answers,
and report query name, type, rcode and bounded answers. A complete
TLS ClientHello within one record and packet may expose SNI and up to
eight ALPN values, with at most 64 extensions and a 16 KiB inspection
cap. A complete cleartext HTTP/1.x request within one packet may expose
Host, method and URI, with at most 8 KiB inspected and a 2 KiB URI.
Malformed lengths or incomplete application messages omit application
fields. A packet stays searchable. Keep all values tainted and send them
through ContentGuard. B1 may omit individual application metadata
families if they cannot pass the agreed bounds and vector checks.

The per-file result retains its current signed envelope. SourceManifestV2
commits the count of rejected incomplete records and bounded diagnostics.
The existing source record set commits the complete-packet count and
each packet's decoding, truncation and fragment indicators. The verification
command can recompute those counters from the admitted data. The local summary also
reports unknown control blocks and flows and evictions for a flow view.
Those three counters are not stored as new signed scalars. Inspect the
original capture when an independent recount of unknown blocks is needed.
If exact signed file-level counters beyond those derived from existing V12
records become a requirement, take a format contract to v0.9.

## Ingestion summary and recovery

The analyst's ingestion summary shows all complete packets, decoded
and undecoded packets, truncated packets, and discarded incomplete
records, with bounded reasons. An undecoded packet retains its ordinal,
metadata and citation. The report distinguishes a snapshot truncated at
capture time from an incomplete record discarded at EOF. Unknown control
blocks and flow evictions have separate counters. When structural damage,
integrity failure or a resource limit rejects the source, the per-file
outcome reports the reason. No discard is silent.

The 10 million packet limit is inclusive. Attempting to admit another
complete packet yields a fixed error with actionable guidance.

> The capture exceeds 10,000,000 packets. Use editcap -c 10000000 to split
> it into derivatives and ingest the parts. The original capture is unchanged.

Keep the acquired original and its SHA-256. In a separate output directory,
run `editcap -c 10000000 original.pcapng parts.pcapng` to produce numbered
files. For a gzip input that passes integrity validation, decompress a
working derivative before splitting it. Record the SHA-256 of every part
and the original in the acquisition notes, together with the command and
part order. Ingest the parts as separate sources. Record the original
digest and each admitted part's digest in the case's signed analyst
methodology, using the existing report text. Citations resolve to the
part's hash and packet ordinal. Keep the acquisition notes with the
original so a verifier can repeat the split. [Wireshark editcap manual](https://www.wireshark.org/docs/man-pages/editcap.html).

When gzip preflight rejects a truncated member, retain the original gzip
and its hash. To recover a prefix outside IRMind, write the output from
`gzip -dc -- original.pcapng.gz > recovered.pcapng` in a separate directory.
Record the nonzero exit status and the decompressor's warning as evidence
of the damaged stream. Inspect the recovered capture against its framing.
Only ingest a derivative with a valid capture header and complete packets
up to a verified boundary. A cut final packet follows the plain capture
tail rule. Data emitted before the gzip error has no end-to-end CRC
guarantee for the damaged member. Hash the derivative and record its
relationship to the original and the recovery command in the acquisition
notes and signed analyst methodology. [GNU gzip manual](https://www.gnu.org/software/gzip/manual/gzip.html).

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
| [pcap-parser 0.17.0](https://docs.rs/crate/pcap-parser/0.17.0/source/Cargo.toml) | MIT OR Apache-2.0. Streaming API available with no default features and Rust 1.65. The prototype resolves circular, nom, memchr and rusticata-macros. The crate and circular include unsafe code. Still needs IRMind limits, application-specific EOF classification, link/transport projection, and a dependency/advisory review before adoption. |
| [pcap-file 2.0.0](https://docs.rs/crate/pcap-file/2.0.0/source/Cargo.toml) | MIT, MSRV undeclared in the examined manifest. The probe pulls byteorder_slice, byteorder, thiserror and two generations of syn through proc-macros. The read buffer uses unsafe code. Still needs the same checked bounds, original-evidence rules and deployment dependency review. |
| [etherparse 0.21.1](https://docs.rs/crate/etherparse/0.21.1/source/Cargo.toml) with the proposed reader | MIT OR Apache-2.0, Rust 1.83, arrayvec only with default features disabled. Uses unsafe internally and does not parse a capture container. 0.21.1 fixes [RUSTSEC-2026-0596](https://rustsec.org/advisories/RUSTSEC-2026-0596.html). |
| Live libpcap/Npcap binding | Exceeds the offline acceptance boundary and changes the native deployment requirements. |

On 2026-12-05, the pinned crate sources for pcap-parser and pcap-file
were available. pcap-file has a 3.x line and this comparison measures 2.0.0
only. etherparse published the 0.21.1 fix in response to its IPv6 advisory.
An adoption decision would need the full resolved workspace advisory and
license checks, including the transitive unsafe dependencies. The parser
proposal uses safe Rust. No dependency is changed in this block.

| Release microbenchmark, warm-cache median of 3 | Stripped probe bytes | Delta vs. bounded reader | Seconds |
|---|---:|---:|---:|
| Bounded reader + fixed Ethernet/IPv4/UDP probe | 349,072 | 0 | 0.0752 |
| pcap-parser + that same fixed packet probe | 356,856 | +7,784 | 0.0488 |
| pcap-file + that same fixed packet probe | 358,104 | +9,032 | 0.0434 |
| Bounded reader + etherparse strict slicer | 376,048 | +26,976 | 0.1726 |

Linux x86-64, Rust 1.97.1, ThinLTO, one codegen unit. Each probe counted
4,653,056 complete records and returned the same source-port sum
57,441,976,320 over 269,877,272 bytes (SHA-256
0a61b998fe5be458bbc2b5621068b0f348fdedf20cd1d4285766dd6c9b40d8b5).
The file repeats the generator's synthetic Ethernet/IPv4/UDP packet 71
times in batches of 65,536. The method measures fixed classic PCAP framing
and port extraction only. The sizes describe those stripped executables.
B1 will measure elapsed time and peak RSS with the full IRMind release
binary and its actual features, including capture I/O, gzip, projection
and Parquet writing, on a synthetic capture of at least 2 GB. The
faster framing-only results do not address provenance, retained metadata
or the failure semantics required in this contract. For that scoped
grammar, prefer the zero-dependency reader.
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
- Use the existing workflow for fuzzing the container and packet decoders
  with AddressSanitizer, including unknown blocks, cuts and decompression.
- B2 rehearses and verifies the release installers, publication, reproducibility
  and provenance before tagging. B3 proposes a synthetic case study after B2.

Regenerate the vectors with `python3 -B docs/development/vectors/pcap-b0.py`.
The generator produces test inputs and expected observations. It does not
decode a capture or implement ingestion.

## B1 disk qualification

Admission streams the capture without creating a row spool. It hashes the
original stream, verifies all gzip trailers, and measures decoded bytes,
complete packets, UTC date partitions and whether the rows need sorting. The
second pass checks that it has the same source, enforces both measured ceilings,
and verifies the hash from the bytes used to build the index.

The row allowance `R` sums 2,624 bytes of bounded metadata per packet plus
allowances for the application fields actually decoded from its captured
bytes. HTTP charges up to eight times the retained method, Host and URI
lengths. TLS charges four times the SNI and ALPN lengths with a per-entry
allowance. DNS charges for expanded names and each retained answer, including
those represented by compression pointers. A short packet without application
fields contributes only the base allowance. ARP fits in that allowance.

For a group of ordered captures, a dry pass runs the same Parquet writer
with a discard sink. It counts headers, encoded pages, indexes and footers
without opening an output file. Admission adds filesystem allocation and
metadata allowances, the source tuple spool and any original copies. It
validates the input hashes against the streaming preflight before using that
count. The writing pass checks those hashes again.

For one disordered source with `N` packets and `D` date partitions, admission reserves
`R + 49N + 64 KiB × D + 64 MiB`. A source that needs sorting also reserves
`3R` for normalized rows and the input and output runs. A requested original
copy adds the original file length. In a group, provisional outputs are
summed, and the staging and sorting allowances use the largest active inputs
under the existing worker limits. A low-space error includes required and
available bytes before writing a row spool or provisional Parquet artifact.
Only PCAP uses this calculation.

`python3 scripts/generate_pcap_b1_benchmark.py --bytes 500000000 --frame-bytes 60 minimal.pcap`
generates the dense Ethernet case. Use `--bytes 2000000000 --frame-bytes 1514`
for the larger corpus and repeat with `--gzip`. These frames have only
synthetic IPv4/UDP headers and padding. Run with the complete release binary
in an isolated case. Measure elapsed time, process peak RSS and the greatest
simultaneous disk use of the case, including unsigned temporary files. Report
the reservation and observed high-water mark separately. The frame size
changes the number of rows per input byte and is part of each result. Use
`--bytes 160000024 --frame-bytes 0` for the minimum 16-byte packet record.
The zero-length snapshots retain a 60-byte original length and exercise the
maximum number of rows per byte permitted by the reader. A larger capture
at that density would exceed the 10-million-packet cap and must be split.
