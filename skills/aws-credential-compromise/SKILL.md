+++
format = "irmind-skill-v1"
name = "aws-credential-compromise"
description = "Review possible AWS credential misuse, privilege changes and follow-on activity in CloudTrail."
version = "0.1.2"
author = "IRMind contributors"
license = "MIT OR Apache-2.0"
target_schema = "irmind-common-event-v1"
tools = ["cloudtrail_aggregate", "event_query", "graph_summary", "text_search", "entity_lookup", "entity_timeline", "neighbors", "path", "raw_records", "case_add_finding"]
sources = ["parser-json", "parser-guardduty", "parser-vpc-flow", "parser-s3-access"]
categories = ["authentication", "iam", "configuration", "file", "network"]
invocable = true
+++
# AWS credential compromise

## Establish coverage

Check the authorized accounts, regions and interval. Identify CloudTrail sources,
collection gaps and available event categories. Work with local case evidence;
this method declares no remote tool. Missing management or data events constrain
conclusions and must be stated explicitly.

## Investigate in order

1. Check account, Region, management or data event scope and the observed interval. If `cloudtrail_aggregate` is offered, start with `rank` for a broad view, `denials` for a time trend, or `count` for an exact proposition. A zero establishes no recorded matches only for the acquired and evaluable records. State gaps and account coverage separately.
2. Narrow with `activity` by ARN, source address or a case access-key pseudonym. Review the first and last observations, and use `rank` or `count` with exact field filters when comparing identities or intervals. Shared addresses and assumed roles can cover several actors.
3. Use `event_query` for individual records and fields outside the aggregate. Check original identity, session issuer and error details as needed. Review ConsoleLogin, role assumptions and credential or permission changes. Keep the initiating principal and target resource distinct. Use the mapped outcome and supporting response fields for success.
4. Copy the row citations supplied by the tools and keep the aggregate's local verification marker for aggregate claims. Compare the sequence against plausible automation or administrator activity and say which observations support the interpretation.

## Report defensible results

Cite source hashes and record references for each claim. Use mapped category,
outcome and role filters only where coverage exists. Label hypotheses and
techniques as proposals for analyst review, and describe uncertainty. This
method neither changes scope nor authorizes containment or external enrichment.
The methodology hash identifies the method used; it is not evidence of an attack.

## Corroborate with additional collected sources

Corroborate with GuardDuty, VPC Flow Logs and S3 server access when they are available in the same case. A GuardDuty finding is an unconfirmed source lead. Confirm principal, account and Region against original CloudTrail records. Use VPC records for links and permitted/denied connection results. Correlate S3 requester and request ID with a successful audit operation before attributing bucket access. These sources may cover different intervals or accounts.
