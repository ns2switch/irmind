# CloudTrail aggregate query policy

For an authorization-denial summary, the query includes the exact recorded
codes below. It retains the code on each result row. The list identifies
reported authorization failures and does not infer a denial from every HTTP
403 or infer the missing IAM permission.

| Code | AWS reference |
|---|---|
| `AccessDenied` | [IAM and EC2 troubleshooting](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_iam-ec2.html) |
| `AccessDeniedException` | [CloudTrail API common errors](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/CommonErrors.html) |
| `UnauthorizedOperation` | [EC2 API error codes](https://docs.aws.amazon.com/ec2/latest/devguide/errors-overview.html) |
| `Client.UnauthorizedOperation` | [EC2 unauthorized operation](https://docs.aws.amazon.com/ec2/latest/devguide/query-api-troubleshooting.html) |

The `cloudtrail_aggregate` tool takes an `operation` and flat parameters.

| Operation | Parameters | Result |
| --- | --- | --- |
| `count` | `filter_field` and `filter_value` for an exact match, plus optional `missing_field`. Use matching numbered suffixes to add conditions. | Matching records and count bounds when coverage is incomplete. |
| `rank` | `group_by` defaults to `event.action`. Add numbered grouping fields for a tuple. Set `distinct_by` to count another dimension within each group. Accepts the same filters as `count`. | Ranked groups with the selected metric and first and last observations. |
| `denials` | `grain` is `day` or `hour`. Omit `codes` to include all the denial codes above, or supply a comma-separated subset. | Leading UTC bucket and total denials. |
| `activity` | `pivot` is `source.address`, `aws.cloudtrail.user_identity.arn` or `aws.cloudtrail.user_identity.access_key_id`. Supply the exact `value`, using a case pseudonym for access keys. | First and last observed activity and matching values. |

All operations accept `from` and `to` together for an inclusive start and
exclusive end in RFC 3339 UTC. Omitting both covers all acquired events.
The optional `limit` bounds rows in the response.

An empty string remains a value. An uninterpretable field prevents an exact
answer if the remaining conditions could match that record.

The combination dimensions use ECS and the AWS CloudTrail integration's
field names. The tools expose the following `event_query` selectors.

| Dimension | Selector | Naming reference |
| --- | --- | --- |
| `event.action` | `source.eventName` | [ECS event](https://www.elastic.co/docs/reference/ecs/ecs-event) |
| `cloud.service.name`, `cloud.region`, `cloud.account.id` | Corresponding `common.*` fields | [ECS cloud](https://www.elastic.co/docs/reference/ecs/ecs-cloud) |
| `user.id` | `common.user.id` | [ECS user](https://www.elastic.co/docs/reference/ecs/ecs-user) |
| `source.address` | `source.sourceIPAddress` | [ECS source](https://www.elastic.co/docs/reference/ecs/ecs-source) |
| `error.code` | `source.errorCode` | [ECS error](https://www.elastic.co/docs/reference/ecs/ecs-error) |
| `aws.cloudtrail.user_identity.arn`, `.type`, `.access_key_id` | `source.userIdentity.arn`, `source.userIdentity.type`, `source.userIdentity.accessKeyId` | [Elastic AWS CloudTrail integration](https://www.elastic.co/docs/reference/integrations/aws/cloudtrail) |

Use the original address as the source-side selector when its spelling differs
from the normalized IP in the derivative. Select access keys by case
pseudonym. The AWS methods refer to native CloudTrail names when directing
the analyst to the original records. The selector table links that vocabulary
to the aggregate without changing the packages or the signed mapping.
Changes to the signed mapping are tracked in [#542](https://github.com/ns2switch/irmind/issues/542).
Narrowing row queries using the aggregate is tracked in [#543](https://github.com/ns2switch/irmind/issues/543).

Use `common.source.ip` for a normalized IP when following a pivot back to
`event_query`.

Use `activity` for first and last observations of an ARN, a case access-key
pseudonym, or an address. Compare exact counts or ranks over separate UTC
intervals to check a change in behavior. For an issued session, inspect the
issuing event's `source.responseElements.credentials.accessKeyId` and query
subsequent use through `source.userIdentity.accessKeyId` with that pseudonym.
The records must establish the relationship.

Use a typed action, service or error filter in `event_query` to benefit from
the native index. A string in a free-text search can occur anywhere in the
record, so a different native key alone cannot rule out a text match.

Count and absence queries return the confirmed minimum and the possible upper
bound when coverage allows one. A zero is conclusive only when both bounds are
zero. Rankings distinguish a confirmed first place from a rank that could
change because a value or boundary could not be evaluated.

The case and effective policy must both permit local-only access. The current
aggregate combines a case's CloudTrail artifacts and does not carry row-level
organization grants. Reusing these counts in a narrower scope could reveal
activity from outside that scope, including through a zero or distinct count.
A query under an organization grant requires independently scoped inputs
before aggregation and proof of which inputs it covered.

Local CloudTrail ingestion builds the signed combination table in cases that support it.
Its descriptor commits to the authenticated inventories and coverage. The
temporary reduction database is private to the case and is discarded after
publishing the ordered, dictionary-compressed Parquet.

The model sees the effective operation, filters and time interval followed by
the answer. Buckets are UTC dates or RFC 3339 hours, and observation endpoints
use RFC 3339. A distinct ranking states its dimension and provides each
group's confirmed event count separately from its distinct value count.

Each signed combination-table result returns `[cloudtrail-aggregate:<content_sha256>]`
before any row citations, including results with zero matches. For each
aggregate citation in an answer, IRMind checks that the digest is registered
in the case's authenticated audit chain and that the model received it as a
tool result in the current turn. This check establishes the provenance of the
citation. The result's filters, interval and coverage still determine whether
it supports the claim.

The signed report and V12 verification output identify aggregate claims as
verifiable only in the local case. The package still verifies row coordinates
and signatures. Independent aggregate recalculation in V12 is tracked in
[#539](https://github.com/ns2switch/irmind/issues/539). Scope-aware aggregation is
tracked in [#541](https://github.com/ns2switch/irmind/issues/541).

Each displayed row carries its first resolved source citation and, when
different and within the response budget, its last. If the first coordinate
is unavailable, the response gives a narrowly timed `event_query` to
inspect matching records. The response counts omitted rows and describes how
to narrow the query for more results. Cite the signed summary for totals,
rankings and absences. Cite individual records when stating which identity
performed a specific action or when a particular observation occurred.

If the account portion of an IAM ARN is masked, a count or rank can filter
`aws.cloudtrail.user_identity.arn` by `name:user/Name` or `name:role/Name`.
This compares the exact IAM resource name, including case, and can match more
than one account. Group by ARN to keep those identities separate. STS session
labels are not IAM resource names. [AWS IAM identifiers](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html)

## Reported transfer volume

Use `operation=transfer` for `additionalEventData.bytesTransferredIn` and
`additionalEventData.bytesTransferredOut`. Set `transfer_group` to `identity`,
`access_key`, `address`, `bucket` or `object`, or leave it at `all`. Object
groups include the bucket when it is available. The optional `object_prefix`
matches the beginning of the guarded object key. Set `grain` to `day` or
`hour` for UTC buckets. Exact filters can narrow the source-native action,
service or error before the original records are read.

AWS documents the counters from the reporting service's perspective. A
downloaded object can contribute to the outbound counter and an upload to
the inbound counter. The service can also report bytes for other API
operations or for errors. The counters alone establish neither the size of
an object nor data exfiltration. See [AWS Transfer Family download events](https://docs.aws.amazon.com/transfer/latest/userguide/cloudtrail-logging.html),
[AWS S3 Tables event examples](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-tables-log-files.html)
and [AWS directory-bucket event examples](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-log-files.html).

The result lists the number of matching events with each counter, without
it, and with an unavailable value. Only visible nonnegative integer values
contribute to the sum. A recorded zero is valid. An absent value adds no
number and can leave the result a partial sum. A scan limit or an acquisition
gap also makes the result partial. Directional sums are decimals represented
as strings to preserve integer precision. The result gives sample citations
of the signed rows used in the reduction. Use `event_query` with
`source.additionalEventData.bytesTransferredIn` and
`source.additionalEventData.bytesTransferredOut` to inspect those fields.

This operation reads the authenticated event rows. It writes no fields into
the signed CloudTrail combination table or the export. Every candidate passes
through the existing row ContentGuard before its counters and grouping fields
can contribute to the response.
