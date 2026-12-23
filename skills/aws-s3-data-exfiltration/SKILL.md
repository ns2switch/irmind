+++
format = "irmind-skill-v1"
name = "aws-s3-data-exfiltration"
description = "Review S3 exposure, permission changes and unusual object reads without equating access with exfiltration."
version = "0.1.2"
author = "IRMind contributors"
license = "MIT OR Apache-2.0"
target_schema = "irmind-common-event-v1"
tools = ["cloudtrail_aggregate", "event_query", "graph_summary", "text_search", "entity_timeline", "raw_records", "case_add_finding"]
sources = ["parser-json", "parser-s3-access", "parser-vpc-flow", "parser-guardduty"]
categories = ["api", "file", "configuration", "iam", "network"]
invocable = true
+++
# AWS S3 data exfiltration

## Establish coverage

Experimental; validated with synthetic episodes only. Partial. CloudTrail GetObject/PutObject/DeleteObject have mapped API semantics. Bucket policy, ACL, public-access changes and data-event details remain searchable original fields; not every S3 operation has a semantic rule.

Ask the analyst to export CloudTrail management events and the relevant S3 object data events for the authorized buckets, accounts, regions and window. Object data events are not enabled by default and are not in the ordinary event-history view. Preserve eventID, requestParameters, resources, userIdentity, sourceIPAddress, userAgent, errorCode and additionalEventData. No remote collection is performed by this skill.

## Investigate in order

1. Establish which buckets, prefixes and periods have object data events. Review management and data coverage separately. If `cloudtrail_aggregate` is offered, use `count` for exact activity, `rank` for identities or source addresses, and `denials` for a trend. A zero applies only to the acquired and evaluable records. State missing account, Region and data-event coverage.
2. Use `activity` to narrow by an ARN, a case access-key pseudonym or an address and review the first and last observations. Bound subsequent queries to the relevant interval. Keep source addresses, sessions and acting identities separate.
3. Use `event_query` to read specific records and select fields outside the aggregate, including bucket, object key, policy targets and response details. Review policy, ACL and public-access changes alongside the reads. Inspect a cited original when indexed fields do not show what changed.
4. Copy the tool's row citations for the claims they support and retain the local verification marker for aggregate claims. Separate permissions, successful reads and any demonstrated transfer. Request counts give no byte total. Check for backup, replication and other routine activity.

## Confirm before proposing findings

Before proposing data theft, confirm the specific objects or prefix, actor/session, authorization context and successful reads. Cite source hash and record index for every permission or read claim. Propose T1530 for observed cloud collection; T1567.002 requires separate evidence of exfiltration to cloud storage, not merely GetObject.

## Common false positives

Backups, analytics, CDN origin reads, incident-response exports, replication, approved policy rollouts and NAT changes can resemble bulk access.

## Boundaries

The declared tools are local evidence reads and finding proposals only. No
collector, script, remote provider or containment action is authorized by this
method. Case scope, organization ceiling, guard, approvals and budgets apply
to every call. If coverage is missing, tell the analyst what is missing and stop
that inference. Only the analyst confirms a finding. The method/package hash
identifies methodology, not evidence of an incident.

## Public references

- S3 CloudTrail events (official source; see the public skills guide for the link).
- Object data events (official source; see the public skills guide for the link).
- ATT&CK T1530 (official source; see the public skills guide for the link).

## Corroborate with additional collected sources

Use server access text to compare successful object requests with bytes sent and the original bucket/key, requester and request ID. Object Size alone does not measure bytes delivered. VPC Flow Logs add directional connection and transfer evidence, with no object identities. Review GuardDuty only as source leads. Align account, role, time and the scope of each collection before combining evidence. Keep best-effort access logging gaps visible.
