# Proposed v0.9 source coverage

[Español](../es/development/v09-source-profile-proposal.md)

Status. Scope proposal. Support, mapping identities and signed formats remain
subject to their respective reviews.

## TAR evidence containers

Propose a bounded, streaming TAR and tar.gz reader with explicit member
selection. Start with POSIX regular files and a closed header profile. Describe
non-supported header variants before adding them. Authenticate the container
and record member identity before ingestion. Enumerate without extracting to a
filesystem, then reopen the same authenticated container and feed selected
members to existing parsers. Recheck size and SHA-256 across passes and ensure
that digests of separate members cannot substitute for the container digest.
Do not implement a container/member receipt or new citation format without a
separate contract.

Apply the ZIP protections to normalised paths, case-folded duplicate detection,
parent conflicts, links, special files, data beyond declared sizes and bombs.
Do not follow links or extract or admit them as sources. Reject unknown or
ambiguous size/path overrides, hard links to regular members and hidden
duplicate members. Count every header, including unselected ones. Check
header checksums and verify gzip's CRC before trusting a complete inventory.
Cap depth, sparse-expansion and special metadata before allocating, and disable
recursive archives initially.

The current ZIP package limits are 8,192 entries, 1 MiB per entry, 64 MiB total
and a 128:1 ratio. Retain the entry-count and ratio ceilings and path rejection.
The strict byte limits can be the default profile; a different size allowance
for large evidence needs its own review. For gzip, check the cumulative
decompression ratio and actual decoded bytes before attempting any member
processing. TAR cannot in general assign a compressed byte range to an
individual member. Enforce the uncompressed per-member cap instead of
claiming a TAR per-member compression ratio that was never measured.

The first useful coverage test is whether a standard collection's auth, syslog
and web records can be selected and queried through their existing parsers
with the same counts and evidence as an independently extracted copy.

## Microsoft Graph and Defender XDR

- Graph sign-in. Admit a Graph export only after its official response or exact
  sign-in schema is identified, including a UTC-convertible `createdDateTime`,
  event ID, identity and typed `status` fields. Distinguish it from Entra
  operational tables and generic JSON. Verify arrays and `value` pages
  independently and never follow a next link during local ingestion. Map
  user identity, source IP, app/resource, time, and documented result.
  Missing or malformed status is unknown. Conditional access status is not
  the overall sign-in result. Target questions involve identity, source and
  chronology of authentication.
- Defender XDR. Existing decoders and mappings already cover native
  `DeviceProcessEvents`, `DeviceNetworkEvents` and labelled `DeviceEvents`.
  Qualify exact Advanced Hunting schema projections against the current
  profiles, with explicit table identity and typed discriminating fields.
  A generic exported array containing `EventID`, `Provider`, `Image` or
  `DestinationIp` does not identify Defender XDR. Keep unmatched projections
  outside those profiles until separate schema and mapping review.
- Use effective process identifiers only within their documented device and
  creation scope. Prefer versioned/start-key identities where present. Keep
  observed path, hashes, process roles, endpoints and ports distinct. DNS
  requires an explicitly documented action and its typed query/response
  fields. `RemoteUrl` alone never proves DNS resolution, transfer or
  exfiltration. Unknown actions retain an unclassified result and provenance.

[Graph sign-in schema](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0)
· [DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
· [DeviceNetworkEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
· [DeviceEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table)

## Generic structured data

Use the [generic structured profile](generic-structured-contract.md) after existing native detectors. It supports lexical questions about exact email, flow, indicator, assessment, vulnerability and ledger fields. Graph and Defender profiles supply authenticated provider-specific roles, status and process relationships. TAR makes selected member bytes available to existing and generic parsers. AD1 continues to rely on external extraction.

## Disk images

AD1 remains external. Select and extract the original artifacts using an
independent image reader and retain the image, member and derivative hashes
and their transformation records. Score questions against the original
evidence before measuring what IRMind can answer.

[Windows artifact workflow](https://github.com/ns2switch/irmind/blob/5f53b9ac0c38781600d0d4b2c6e117d6b9ea0017/docs/development/windows-artifact-workflow.md)
