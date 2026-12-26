#!/usr/bin/env python3
"""Check the closed IRMind vocabulary against the offline ECS projection."""

import json
from pathlib import Path
import re
import unittest

from generate_evtx_field_names import OUTPUT, field_names
from windows_rule_review import (
    ADDITIONAL_REVIEW, PUBLISHED_OPERATION_EXCEPTIONS, PUBLISHED_TABLE_EXCEPTIONS, REVIEW,
    classifications, native_operation_exceptions, render_review,
)


HERE = Path(__file__).resolve().parent
COMMON = HERE.parents[1] / "crates/domain/src/common_event"
ECS = json.loads((HERE / "ecs-9.5.0.json").read_text(encoding="utf-8"))

# IRMind adds bounds and validation to these ECS wire types.
TYPES = {
    "Boolean": {"boolean"},
    "Text": {"keyword"},
    "LongText": {"keyword", "wildcard"},
    "Ip": {"ip"},
    "Port": {"long"},
    "Pid": {"long"},
    "Unsigned": {"long"},
    "HttpStatus": {"long"},
    "Time": {"date"},
    "Md5": {"keyword"},
    "Sha1": {"keyword"},
    "Sha256": {"keyword"},
    "Direction": {"keyword"},
    "TextList": {"keyword", "wildcard"},
    "DnsAnswers": {"object"},
}
NON_ECS_FIELDS = {
    "file.modified": "Legacy signed alias for ECS file.mtime. Do not silently rename.",
    "irmind.cluster.identity": "Authenticated acquisition-scoped cluster identity.",
    "irmind.collector.artifact": "Name assigned to an artifact by its collector.",
    "irmind.detection.id": "Upstream detection identity distinct from an evidence record.",
    "irmind.detection.source_severity": "Source-native severity label.",
    "irmind.flow.ref": "Source-local flow correlation reference.",
    "irmind.iam_role.id": "Provider role identifier with scoped observations.",
    "irmind.key.id": "Provider key identifier with scoped observations.",
    "irmind.kubernetes.authorization_decision": "Source-specific authorization decision.",
    "irmind.kubernetes.node": "Source-specific node name.",
    "irmind.kubernetes.pod": "Source-specific pod name.",
    "irmind.kubernetes.service_account": "Source-specific service account name.",
    "irmind.kubernetes.stage": "Kubernetes audit stage.",
    "irmind.kubernetes.subresource": "Kubernetes API subresource.",
    "irmind.resource.id": "Provider resource identifier with scoped observations.",
    "irmind.session.id": "Source-scoped session identity.",
    "irmind.source_event.id": "Identifier carried by the source rather than assigned by IRMind.",
    "winlog.channel": "Native Windows event log channel in the public Winlogbeat field list.",
    "winlog.logon.id": "Windows logon session identifier in the public Winlogbeat Security field list.",
    "winlog.logon.type": "Windows logon type name in the public Winlogbeat Security field list.",
    "winlog.event_data.ServiceName": "Service affected by a Windows event, not the event producer.",
    "winlog.event_data.ServiceFileName": "Windows service binary path in the public Elastic Defend field list.",
    "winlog.event_data.TaskName": "Native Task Scheduler task name under winlog.event_data.",
    "winlog.event_data.ActionName": "Native Task Scheduler action name under winlog.event_data.",
}
KIND_EXCLUDED = {
    "asset", "enrichment", "metric", "pipeline_error", "signal",
}  # The signed v1 enum models forensic events, alerts and state.
FIELD_ROW = re.compile(r'\(\s*\w+,\s*"([^"]+)",\s*\d+,\s*(\w+)\s*\)')


class CommonEventEcsTest(unittest.TestCase):
    def test_field_set_and_types(self):
        source = (COMMON / "fields.rs").read_text(encoding="utf-8")
        rows = FIELD_ROW.findall(source.split("\nfields!(", 1)[1])
        fields = dict(rows)
        self.assertEqual(len(fields), len(rows))
        self.assertEqual(set(fields) - ECS["types"].keys(), NON_ECS_FIELDS.keys())
        for name, kind in fields.items():
            if name in NON_ECS_FIELDS:
                continue
            with self.subTest(field=name):
                self.assertIn(ECS["types"][name], TYPES[kind])

    def test_windows_category_type_pairs(self):
        self.assertEqual(classifications(), PUBLISHED_TABLE_EXCEPTIONS)
        self.assertEqual(native_operation_exceptions(), PUBLISHED_OPERATION_EXCEPTIONS)

    def test_windows_review_matches_the_proposed_tables(self):
        original = REVIEW.read_text(encoding="utf-8")
        self.assertEqual(render_review(original), original)
        additional = ADDITIONAL_REVIEW.read_text(encoding="utf-8")
        self.assertEqual(render_review(additional, "windows-additional"), additional)

    def test_windows_view_aliases_follow_the_reviewed_definitions(self):
        generated = field_names()
        self.assertEqual(OUTPUT.read_text(encoding="utf-8"), generated)
        source = (COMMON / "fields.rs").read_text(encoding="utf-8")
        known_fields = dict(FIELD_ROW.findall(source.split("\nfields!(", 1)[1]))
        for row in generated.splitlines()[1:]:
            columns = row.split("\t")
            self.assertIn(len(columns), (5, 8))
            self.assertIn(columns[4], known_fields)

    def test_network_direction(self):
        source = (COMMON / "value.rs").read_text(encoding="utf-8")
        body = re.search(r"impl NetworkDirection \{(.*?)\n\}", source, re.S)[1]
        render, parse = body.split("pub fn parse")
        for method in (render, parse):
            self.assertEqual(set(re.findall(r'"([^"]+)"', method)), set(ECS["values"]["network.direction"]))

    def test_category_type_outcome_and_kind(self):
        source = (COMMON / "codes.rs").read_text(encoding="utf-8")
        for field, enum in {
            "event.category": "EventCategory",
            "event.type": "EventType",
            "event.outcome": "EventOutcome",
            "event.kind": "EventKind",
        }.items():
            with self.subTest(field=field):
                body = re.search(rf"codes!\(\s*{enum},(.*?)\);", source, re.S)[1]
                values = set(re.findall(r'"([^"]+)"', body))
                expected = set(ECS["values"][field])
                if field == "event.kind":
                    expected -= KIND_EXCLUDED
                self.assertEqual(values, expected)


if __name__ == "__main__":
    unittest.main()
