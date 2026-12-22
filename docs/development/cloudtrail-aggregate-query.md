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

The case and effective policy must both permit local-only access. The current
aggregate combines a case's CloudTrail artifacts and does not carry row-level
organization grants. Reusing these counts in a narrower scope could reveal
activity from outside that scope, including through a zero or distinct count.
A query under an organization grant requires independently scoped inputs
before aggregation and proof of which inputs it covered.
