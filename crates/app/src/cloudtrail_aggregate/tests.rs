#![allow(clippy::unwrap_used)]

use super::*;

fn hash(byte: char) -> String {
    std::iter::repeat_n(byte, 64).collect()
}

fn fixture(windows: Vec<Interval>, limit: usize) -> HourlyAggregate {
    HourlyAggregate::new(
        hash('a'),
        BTreeSet::from([hash('b')]),
        BTreeSet::from([Dimension::EventName, Dimension::AccessKey]),
        Coverage {
            unavailable_files: 0,
            requested: Interval {
                start: 0,
                end: 7_200,
            },
            sources: BTreeMap::from([(
                hash('c'),
                SourceCoverage {
                    windows,
                    rejected_records: 0,
                    known_limitations: BTreeSet::from([SourceLimitation::ManagementEventsOnly]),
                },
            )]),
        },
        limit,
    )
    .unwrap()
}

fn row(row: u64) -> Coordinate {
    Coordinate {
        parquet_sha256: hash('b'),
        row,
        original_sha256: hash('c'),
        record: row,
    }
}

fn completed() -> (Descriptor, Vec<u8>) {
    let mut run = fixture(
        vec![Interval {
            start: 0,
            end: 7_200,
        }],
        8,
    );
    let dimensions = BTreeMap::from([(Dimension::EventName, "DescribeInstances".into())]);
    run.add_row(row(1), 16, 100, &dimensions).unwrap();
    run.add_row(row(2), 16, 100, &dimensions).unwrap();
    run.add_row(row(3), 15, 100, &dimensions).unwrap();
    run.finish().unwrap()
}

#[test]
fn same_authenticated_rows_reproduce_bytes_counts_and_canonical_witnesses() {
    let (descriptor, content) = completed();
    descriptor
        .validate(&hash('a'), &BTreeSet::from([hash('b')]), &content)
        .unwrap();
    descriptor
        .verify_recalculation(&content, Ok(completed()))
        .unwrap();
    let encoded = descriptor.encode().unwrap();
    let independent_citation = Descriptor::decode(&encoded).unwrap();
    let (fresh, _) = completed();
    independent_citation
        .verify_recalculated_descriptor(&fresh)
        .unwrap();
    let mut invalid_citation = independent_citation;
    invalid_citation.content_sha256 = hash('e');
    assert_eq!(
        invalid_citation.verify_recalculated_descriptor(&fresh),
        Err(AggregateError::Discrepancy)
    );

    let rows: Vec<serde_json::Value> = serde_json::from_slice(&content).unwrap();
    assert_eq!(rows.len(), 2);
    for group in rows {
        assert_eq!(group[1]["count"], 3);
        assert_eq!(group[1]["first"]["coordinate"]["record"], 3);
        assert_eq!(group[1]["last"]["coordinate"]["record"], 2);
    }
    let mut damaged = content.clone();
    damaged.push(b' ');
    assert_eq!(
        descriptor.validate(&hash('a'), &BTreeSet::from([hash('b')]), &damaged),
        Err(AggregateError::Discrepancy)
    );
    assert_eq!(
        descriptor.verify_recalculation(&damaged, Ok(completed())),
        Err(AggregateError::Discrepancy)
    );
    assert_eq!(
        descriptor.validate(&hash('d'), &BTreeSet::from([hash('b')]), &content),
        Err(AggregateError::StaleInputs)
    );
    assert_eq!(
        descriptor.validate(&hash('a'), &BTreeSet::from([hash('d')]), &content),
        Err(AggregateError::StaleInputs)
    );
}

#[test]
fn coverage_explicitly_finds_gaps_and_rejects_intersections() {
    let run = fixture(
        vec![
            Interval {
                start: 10,
                end: 3_600,
            },
            Interval {
                start: 3_601,
                end: 7_200,
            },
        ],
        8,
    );
    assert_eq!(
        run.descriptor.coverage.gaps().unwrap(),
        BTreeMap::from([(
            hash('c'),
            vec![
                Interval { start: 0, end: 10 },
                Interval {
                    start: 3_600,
                    end: 3_601
                }
            ]
        )])
    );
    let mut coverage = run.descriptor.coverage;
    coverage.sources.get_mut(&hash('c')).unwrap().windows[1].start = 3_599;
    assert_eq!(coverage.gaps(), Err(AggregateError::Coverage));
    coverage
        .sources
        .get_mut(&hash('c'))
        .unwrap()
        .windows
        .clear();
    assert_eq!(coverage.gaps().unwrap()[&hash('c')], [coverage.requested]);
}

#[test]
fn limits_and_duplicate_coordinates_reject_before_changing_counts() {
    let mut run = fixture(
        vec![Interval {
            start: 0,
            end: 7_200,
        }],
        2,
    );
    let first = BTreeMap::from([(Dimension::EventName, "GetCallerIdentity".into())]);
    let second = BTreeMap::from([(Dimension::EventName, "GetObject".into())]);
    run.add_row(row(1), 0, 0, &first).unwrap();
    assert_eq!(
        run.add_row(row(1), 0, 0, &first),
        Err(AggregateError::Input)
    );
    assert_eq!(
        run.add_row(row(2), 0, 0, &second),
        Err(AggregateError::Limit)
    );
    run.add_row(row(2), 0, 0, &first).unwrap();
    assert!(run.groups.values().all(|stats| stats.count == 2));
}

#[test]
fn access_key_groups_admit_only_scoped_selectors() {
    let mut run = fixture(
        vec![Interval {
            start: 0,
            end: 7_200,
        }],
        8,
    );
    let raw = BTreeMap::from([(Dimension::AccessKey, "AKIA0000000000000000".into())]);
    assert_eq!(run.add_row(row(1), 0, 0, &raw), Err(AggregateError::Input));
    let alias = BTreeMap::from([(
        Dimension::AccessKey,
        "[AWSKEY_V1_00000000000000000000000000000000]".into(),
    )]);
    run.add_row(row(1), 0, 0, &alias).unwrap();
}

#[test]
fn absence_is_limited_to_acquired_coverage_and_requires_a_known_field() {
    let query = InvestigationQuery::Absence {
        dimension: Dimension::EventName,
        value: "DeleteObject".into(),
    };
    let interval = Interval {
        start: 0,
        end: 7_200,
    };
    let fields = BTreeMap::from([(Dimension::EventName, "GetObject".into())]);
    let mut complete = fixture(vec![interval], 8);
    complete.add_row(row(1), 0, 0, &fields).unwrap();
    let answer = complete.investigate(interval, &query, 8).unwrap();
    assert!(answer.absence_in_acquired_sources);
    assert_eq!(answer.status, CoverageStatus::CompleteAcquiredSources);
    assert!(
        !answer.coverage.sources[&hash('c')]
            .known_limitations
            .is_empty()
    );
    complete.add_row(row(2), 1, 0, &BTreeMap::new()).unwrap();
    assert!(
        !complete
            .investigate(interval, &query, 8)
            .unwrap()
            .absence_in_acquired_sources
    );

    let mut rejected = fixture(vec![interval], 8);
    rejected
        .descriptor
        .coverage
        .sources
        .get_mut(&hash('c'))
        .unwrap()
        .known_limitations
        .insert(SourceLimitation::RecordsRejected);
    rejected.add_row(row(1), 1, 0, &fields).unwrap();
    let answer = rejected.investigate(interval, &query, 8).unwrap();
    assert!(answer.gaps.is_empty());
    assert_eq!(answer.status, CoverageStatus::Partial);
    assert!(!answer.absence_in_acquired_sources);

    let mut with_gap = fixture(
        vec![Interval {
            start: 1,
            end: 7_200,
        }],
        8,
    );
    with_gap.add_row(row(1), 1, 0, &fields).unwrap();
    let answer = with_gap.investigate(interval, &query, 8).unwrap();
    assert!(answer.absence_in_acquired_sources);
    assert_eq!(answer.gaps[&hash('c')], [Interval { start: 0, end: 1 }]);
    assert_eq!(answer.descriptor.observed.records, 1);
    assert_eq!(
        answer.descriptor.observed.outside(interval).before_first,
        Some((1, 0))
    );
}

#[test]
fn activity_uses_joint_counts_and_forged_selectors_are_rejected() {
    let interval = Interval {
        start: 0,
        end: 7_200,
    };
    let mut run = fixture(vec![interval], 12);
    let known = "[AWSKEY_V1_00000000000000000000000000000001]";
    let fields = BTreeMap::from([
        (Dimension::AccessKey, known.into()),
        (Dimension::EventName, "GetObject".into()),
    ]);
    run.add_row(row(0), 0, 0, &fields).unwrap();
    run.add_row(
        row(1),
        1,
        0,
        &BTreeMap::from([(Dimension::EventName, "GetObject".into())]),
    )
    .unwrap();
    let answer = run
        .investigate(
            interval,
            &InvestigationQuery::Activity {
                pivot: Dimension::AccessKey,
                value: known.into(),
            },
            3,
        )
        .unwrap();
    assert_eq!(answer.rows.len(), 1);
    assert_eq!(answer.rows[0].count, 1);
    assert_eq!(answer.rows[0].first, AggregateCoordinate::Resolved(row(0)));
    let forged = InvestigationQuery::Activity {
        pivot: Dimension::AccessKey,
        value: "[AWSKEY_V1_00000000000000000000000000000002]".into(),
    };
    assert!(matches!(
        run.investigate(interval, &forged, 3),
        Err(AggregateError::Input)
    ));
}

#[test]
fn descriptor_codec_rejects_noncanonical_data_and_false_coverage() {
    let (descriptor, _) = completed();
    let mut bytes = descriptor.encode().unwrap();
    assert_eq!(Descriptor::decode(&bytes).unwrap(), descriptor);
    bytes.push(b'\n');
    assert_eq!(Descriptor::decode(&bytes), Err(AggregateError::Input));
    let mut changed = descriptor;
    changed
        .coverage
        .sources
        .get_mut(&hash('c'))
        .unwrap()
        .windows
        .clear();
    assert_eq!(changed.encode(), Err(AggregateError::Coverage));
}

#[test]
fn reopen_checks_known_inputs_content_and_canonical_witnesses() {
    let (descriptor, content) = completed();
    let inputs = BTreeSet::from([hash('b')]);
    let open = |descriptor, content: &[u8], limit| {
        HourlyAggregate::reopen(descriptor, &hash('a'), &inputs, content, limit, 8)
    };
    let aggregate = open(descriptor.clone(), &content, content.len()).unwrap();
    let answer = aggregate
        .investigate(
            Interval {
                start: 0,
                end: 7_200,
            },
            &InvestigationQuery::Absence {
                dimension: Dimension::EventName,
                value: "GetObject".into(),
            },
            8,
        )
        .unwrap();
    assert!(answer.absence_in_acquired_sources);
    assert_eq!(
        open(descriptor.clone(), &content, content.len() - 1).err(),
        Some(AggregateError::Limit)
    );

    let mut records: Vec<serde_json::Value> = serde_json::from_slice(&content).unwrap();
    records[0][1]["first"]["coordinate"]["parquet_sha256"] = hash('e').into();
    let invalid = serde_json::to_vec(&records).unwrap();
    let mut descriptor = descriptor;
    descriptor.content_sha256 = crate::hex(&crate::sha256(&invalid));
    assert_eq!(
        open(descriptor, &invalid, invalid.len()).err(),
        Some(AggregateError::Discrepancy)
    );
}

#[test]
fn access_denied_and_ip_activity_keep_intersections_and_coverage_separate() {
    let capture = Interval {
        start: 0,
        end: 7_200,
    };
    let mut run = HourlyAggregate::new(
        hash('a'),
        BTreeSet::from([hash('b')]),
        BTreeSet::from([
            Dimension::PrincipalArn,
            Dimension::SourceIp,
            Dimension::ErrorCode,
        ]),
        fixture(vec![capture], 32).descriptor.coverage,
        64,
    )
    .unwrap();
    let principal = "arn:aws:iam::111122223333:user/example";
    let common = BTreeMap::from([
        (Dimension::PrincipalArn, principal.into()),
        (Dimension::SourceIp, "192.0.2.1".into()),
        (Dimension::ErrorCode, "AccessDenied".into()),
    ]);
    run.add_row(row(1), 0, 0, &common).unwrap();
    run.add_row(row(2), 3_600, 0, &common).unwrap();
    let mut other = common;
    other.insert(Dimension::SourceIp, "192.0.2.2".into());
    other.remove(&Dimension::PrincipalArn);
    run.add_row(row(3), 3_600, 0, &other).unwrap();
    let denied = run
        .investigate(capture, &InvestigationQuery::AccessDenied {}, 8)
        .unwrap();
    assert_eq!(denied.status, CoverageStatus::CompleteAcquiredSources);
    assert_eq!(denied.uninterpretable[&Dimension::PrincipalArn], 1);
    assert_eq!(
        denied
            .rows
            .iter()
            .map(|record| record.count)
            .collect::<Vec<_>>(),
        [1, 1]
    );
    let ip = InvestigationQuery::Activity {
        pivot: Dimension::SourceIp,
        value: "192.0.2.1".into(),
    };
    let activity = run.investigate(capture, &ip, 8).unwrap();
    assert_eq!(activity.status, CoverageStatus::CompleteAcquiredSources);
    assert_eq!(activity.rows.len(), 2);
    assert!(
        activity
            .rows
            .iter()
            .all(|record| record.count == 2 && record.hour_utc.is_none())
    );
    assert!(
        activity
            .rows
            .iter()
            .all(|record| record.first != AggregateCoordinate::Resolved(row(3)))
    );
    let capped = run.investigate(capture, &ip, 1).unwrap();
    assert!(!capped.omitted_rows);
    assert_eq!(capped.rows.len(), 2);
    assert_eq!(capped.status, CoverageStatus::CompleteAcquiredSources);
}

#[test]
fn failed_streaming_write_cannot_return_a_publishable_descriptor() {
    struct FailsWrite(usize);

    impl io::Write for FailsWrite {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::Error::other("write failed"));
            }
            let written = data.len().min(self.0);
            self.0 -= written;
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut run = fixture(
        vec![Interval {
            start: 0,
            end: 7_200,
        }],
        8,
    );
    run.add_row(
        row(1),
        0,
        0,
        &BTreeMap::from([(Dimension::EventName, "GetCallerIdentity".into())]),
    )
    .unwrap();
    assert_eq!(
        run.finish_into(&mut FailsWrite(64)),
        Err(AggregateError::Storage)
    );
}

#[test]
fn exact_scan_cannot_publish_after_skipping_rows_or_files() {
    let capture = Interval {
        start: 0,
        end: 7_200,
    };
    let aggregate = || fixture(vec![capture], 8);
    let mut output = Vec::new();
    let mut scan = ExactAggregateScan::new(aggregate(), BTreeMap::from([(hash('b'), 2)])).unwrap();
    let fields = BTreeMap::from([(Dimension::EventName, "GetCallerIdentity".into())]);
    assert_eq!(
        scan.observe(row(1), 0, 0, &fields),
        Err(AggregateError::Input)
    );
    scan.observe(row(0), -1, 0, &fields).unwrap();
    assert_eq!(
        scan.finish_into(&mut output),
        Err(AggregateError::Incomplete)
    );
    assert!(output.is_empty());

    assert!(matches!(
        ExactAggregateScan::new(aggregate(), BTreeMap::from([(hash('d'), 2)])),
        Err(AggregateError::StaleInputs)
    ));

    let mut scan = ExactAggregateScan::new(aggregate(), BTreeMap::from([(hash('b'), 2)])).unwrap();
    scan.observe(row(0), -1, 0, &fields).unwrap();
    scan.observe(row(1), 0, 0, &fields).unwrap();
    let descriptor = scan.finish_into(&mut output).unwrap();
    let stored = HourlyAggregate::reopen(
        descriptor,
        &hash('a'),
        &BTreeSet::from([hash('b')]),
        &output,
        output.len(),
        8,
    )
    .unwrap();
    let answer = stored
        .investigate(
            capture,
            &InvestigationQuery::Absence {
                dimension: Dimension::EventName,
                value: "GetCallerIdentity".into(),
            },
            8,
        )
        .unwrap();
    assert_eq!(answer.rows[0].count, 1);
    assert_eq!(answer.rows[0].first, AggregateCoordinate::Resolved(row(1)));
}

#[test]
fn aggregate_query_arguments_are_typed_and_bounded() {
    assert!(matches!(
        InvestigationQuery::from_arguments(
            r#"{"operation":"activity","pivot":"source.address","value":"192.0.2.1"}"#
        ),
        Ok(InvestigationQuery::Activity {
            pivot: Dimension::SourceIp,
            ..
        }),
    ));
    assert!(matches!(
        InvestigationQuery::from_arguments(
            r#"{"operation":"access_denied","skip_authentication":true}"#
        ),
        Err(AggregateError::Input),
    ));
    assert!(matches!(
        InvestigationQuery::from_arguments(&" ".repeat(4_097)),
        Err(AggregateError::Limit),
    ));
    let capture = Interval {
        start: 0,
        end: 7_200,
    };
    let run = fixture(vec![capture], 8);
    assert!(matches!(
        run.investigate(capture, &InvestigationQuery::AccessDenied {}, 51),
        Err(AggregateError::Limit)
    ));
}

#[test]
fn export_key_claim_requires_a_witness_to_credit_a_positive_count() {
    let (descriptor, _) = completed();
    let mut claim = AccessKeyClaim {
        alias: "[AWSKEY_V1_00000000000000000000000000000000]".into(),
        interval: descriptor.coverage.requested,
        coverage: descriptor.coverage.clone(),
        count: 1,
        witness: None,
    };
    assert_eq!(claim.export_check(&descriptor), Err(AggregateError::Input));
    claim.witness = Some(row(0));
    assert_eq!(
        claim.export_check(&descriptor),
        Ok(KeyExportCheck::RecomputeFromWitness(&row(0)))
    );
    claim.witness.as_mut().unwrap().parquet_sha256 = hash('d');
    assert_eq!(claim.export_check(&descriptor), Err(AggregateError::Input));
    claim.count = 0;
    claim.witness = None;
    assert_eq!(
        claim.export_check(&descriptor),
        Ok(KeyExportCheck::LocalCaseOnly)
    );
}

#[test]
fn acquired_absence_distinguishes_an_absent_original_field_from_an_unreadable_value() {
    let mut run = fixture(Vec::new(), 8);
    let query = InvestigationQuery::Absence {
        dimension: Dimension::EventName,
        value: "DeleteObject".into(),
    };
    let interval = run.descriptor.coverage.requested;
    run.add_row_with_absent(
        row(1),
        30,
        125,
        &BTreeMap::new(),
        &BTreeSet::from([Dimension::EventName, Dimension::AccessKey]),
    )
    .unwrap();
    let answer = run.investigate(interval, &query, 8).unwrap();
    assert_eq!(answer.status, CoverageStatus::CompleteAcquiredSources);
    assert_eq!(answer.matches_in_acquired_sources, Some(0));
    assert_eq!(answer.descriptor.observed.first, Some((30, 125)));
    assert_eq!(
        answer.descriptor.observed.outside(interval).after_last,
        Some((30, 125))
    );
    assert_eq!(answer.gaps[&hash('c')], [interval]);

    run.add_row(row(2), 31, 0, &BTreeMap::new()).unwrap();
    let answer = run.investigate(interval, &query, 8).unwrap();
    assert_eq!(answer.status, CoverageStatus::CompleteAcquiredSources);
    assert_eq!(answer.matches_in_acquired_sources, None);
    assert_eq!(answer.uninterpretable[&Dimension::EventName], 1);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercise ranks and denial counts on the same fixtures"
)]
fn cloudtrail_ranks_each_activity_dimension_after_combining_hours() {
    let capture = Interval {
        start: 0,
        end: 7_200,
    };
    let dimensions = BTreeSet::from([
        Dimension::PrincipalArn,
        Dimension::SourceIp,
        Dimension::EventName,
        Dimension::ErrorCode,
    ]);
    let mut run = HourlyAggregate::new(
        hash('a'),
        BTreeSet::from([hash('b')]),
        dimensions,
        fixture(Vec::new(), 256).descriptor.coverage,
        256,
    )
    .unwrap();
    let principal = "arn:aws:iam::111122223333:user/example";
    let codes = [
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "Client.UnauthorizedOperation",
    ];
    for n in 1u64..=25 {
        let name = if n > 20 { "ZFrequent" } else { "AOther" };
        let ip = if n > 20 {
            "192.0.2.255".into()
        } else {
            format!("192.0.2.{n}")
        };
        let fields = BTreeMap::from([
            (Dimension::PrincipalArn, principal.into()),
            (Dimension::SourceIp, ip),
            (Dimension::EventName, name.into()),
            (
                Dimension::ErrorCode,
                codes[usize::try_from(n).unwrap() % codes.len()].into(),
            ),
        ]);
        run.add_row(row(n), if n < 23 { 0 } else { 3_600 }, 0, &fields)
            .unwrap();
    }
    let activity = run
        .investigate(
            capture,
            &InvestigationQuery::Activity {
                pivot: Dimension::PrincipalArn,
                value: principal.into(),
            },
            1,
        )
        .unwrap();
    assert_eq!(activity.omitted_by_dimension[&Dimension::SourceIp], 20);
    assert_eq!(activity.omitted_by_dimension[&Dimension::EventName], 1);
    let ip = activity
        .rows
        .iter()
        .find(|r| r.dimension == Dimension::SourceIp)
        .unwrap();
    assert_eq!((ip.value.as_str(), ip.count), ("192.0.2.255", 5));
    assert!(
        activity
            .rows
            .iter()
            .any(|r| r.dimension == Dimension::EventName && r.value == "AOther")
    );
    let denied = run
        .investigate(capture, &InvestigationQuery::AccessDenied {}, 20)
        .unwrap();
    assert_eq!(
        denied
            .rows
            .iter()
            .map(|r| r.value.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(codes)
    );
    let trend = InvestigationQuery::from_arguments(
        r#"{"operation":"denial_trend","grain":"day","codes":["AccessDenied","AccessDeniedException"]}"#,
    ).unwrap();
    let daily = run.investigate(capture, &trend, 1).unwrap();
    assert_eq!(daily.matches_in_acquired_sources, Some(13));
    assert_eq!(daily.rows.len(), 1);
    assert_eq!(daily.rows[0].hour_utc, Some(0));
    assert_eq!(daily.rows[0].count, 13);
    assert!(
        !InvestigationQuery::from_arguments(
            r#"{"operation":"denial_trend","grain":"day","codes":["InternalError"]}"#,
        )
        .unwrap()
        .valid_public_selector()
    );
}

#[test]
fn cloudtrail_count_distinct_and_boundary_coverage_are_explicit() {
    let dimension = Dimension::SourceIp;
    let mut run = HourlyAggregate::new(
        hash('a'),
        BTreeSet::from([hash('b')]),
        BTreeSet::from([dimension]),
        fixture(Vec::new(), 32).descriptor.coverage,
        32,
    )
    .unwrap();
    for (record, second, origin) in [
        (1, 20, "cloudformation.amazonaws.com"),
        (2, 40, "cloudformation.amazonaws.com"),
        (3, 45, ""),
    ] {
        run.add_row(
            row(record),
            second,
            0,
            &BTreeMap::from([(dimension, origin.to_owned())]),
        )
        .unwrap();
    }
    let complete = Interval {
        start: -10,
        end: 70,
    };
    let count = InvestigationQuery::Count {
        dimension,
        value: "cloudformation.amazonaws.com".into(),
    };
    let result = run.investigate(complete, &count, 1).unwrap();
    assert_eq!(result.matches_in_acquired_sources, Some(2));
    assert!(
        result
            .descriptor
            .observed
            .outside(complete)
            .before_first
            .is_some()
    );
    assert!(
        result
            .descriptor
            .observed
            .outside(complete)
            .after_last
            .is_some()
    );
    let partial = run
        .investigate(Interval { start: 30, end: 60 }, &count, 1)
        .unwrap();
    assert_eq!(partial.unresolved_hours, BTreeSet::from([0]));
    assert_eq!(partial.matches_in_acquired_sources, None);
    let distinct = run
        .investigate(complete, &InvestigationQuery::Distinct { dimension }, 1)
        .unwrap();
    assert_eq!(distinct.distinct_in_acquired_sources, Some(2));
    let absent_ip = run
        .investigate(
            complete,
            &InvestigationQuery::Absence {
                dimension,
                value: "192.0.2.3".into(),
            },
            1,
        )
        .unwrap();
    assert!(absent_ip.absence_in_acquired_sources);
}
