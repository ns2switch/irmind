# Network transfer review

This guide is a proposed workflow for investigating possible data exposure.
A high byte count identifies traffic to examine.

Start with the capture interval and the network ranges in effect at that
time. Report the internal ranges used, where the capture was taken, and
whether snapshots, capture gaps, or unsupported packets limit the view.
Check elapsed time in UTC before comparing network and host records.

Rank internal hosts by captured data sent outside the internal ranges. Review
external destinations and compare bytes in each direction per conversation.
Separate wire bytes from data bytes, local and multicast traffic from routed
traffic, and possible repeated TCP data from observed data. Inspect shorter
disjoint intervals for bursts and recurrence. Review DNS and ICMP volumes
alongside other traffic, using cited packets to check what the summary counted.

Use a cited opening packet when attributing who initiated a connection.
DNS replies and SNI provide possible names for endpoints. Correlate host,
port, time, process identity, and session separately. Account for proxies,
address translation, shared hosts, and VPNs when attributing endpoints.
Windows process and network events or Linux process and service logs can
help substantiate a relationship.

For cloud storage, correlate available CloudTrail S3 access records against
the time interval, identity, network address, bucket, and object. Follow a
case access-key pseudonym across issuance and use events when the records
establish that relationship.
CloudTrail byte fields describe what the AWS service reported for the event.
Missing counts, event selectors, and request outcomes limit any explanation.
Application responses can contribute outbound bytes without returning a file.

Check scheduled backups, synchronization, software updates, and video calls.
Document what each alternative would explain, what evidence it has, and
which observations remain unknown. Make the conclusion about data exposure
only as specific as the combined packet, host, and cloud records support.
