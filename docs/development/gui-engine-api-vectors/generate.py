#!/usr/bin/env python3
"""Generate synthetic wire proposals. This is an encoder, not an RPC server."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

MAGIC = b"IRMIND-RPC-V3\0"
CASE = "00000000-0000-4000-8000-000000000001"
OTHER = "00000000-0000-4000-8000-000000000002"
SESSION = "00000000-0000-4000-8000-000000000003"
PRESENTATION = "00000000-0000-4000-8000-000000000004"
TASK = "a" * 64
HEAD = "1" * 64
NEXT_HEAD = "2" * 64
SOURCE_HASH = "3" * 64
ARTIFACT = "4" * 64
PACK = "5" * 64
PLAN = "6" * 64
PREVIEW = "7" * 64
AUX = "8" * 64
CURSOR = "9" * 64
FINDING = "00000000-0000-4000-8000-000000000006"
SOURCE_RECEIPT = "b" * 64
NOW = 1_800_000_000
BEFORE = {"model_tokens": 2_000, "tool_calls": 100, "cloud_bytes": 1_000_000}
CEILING = {"model_tokens": 5_000, "tool_calls": 100, "cloud_bytes": 2_000_000}
AFTER = dict(BEFORE, model_tokens=3_000)
SOURCE_BUDGET = {
    name: {"allocated": 100, "organization": 200, "used": 70, "reserved": 10}
    for name in ("scan_bytes", "retained_rows", "retained_bytes")
}
BUDGET_USAGE = {
    "model_tokens": 2050, "tool_calls": 8, "cloud_bytes": 0,
    "ordinary_input_tokens": 1500, "cache_read_tokens": 400, "cache_write_tokens": None,
    "cache_reporting_complete": False, "output_tokens": 150, "cost_microusd": None,
}
ERRORS = {
    2: "Invalid engine request", 3: "Case or operation not admitted",
    4: "The case is busy", 5: "Engine session expired",
    6: "Refresh case status and subscribe again",
    7: "Operation cancelled", 8: "Review this request in IRMind /approvals",
}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def raw_frame(body):
    return (struct.pack(">I", len(body)) + body).hex()


def frame(value):
    return raw_frame(canonical(value))


def request(number, method, **params):
    return frame({"id": number, "method": method, "params": params})


def reply(number, result):
    return frame({"error": None, "id": number, "result": result})


def fault(number, code):
    return frame({"error": {"code": code, "message": ERRORS[code]}, "id": number, "result": None})


def example(stage, name, requests, replies, expected, setup=None, native_event=None):
    return {
        "stage": stage, "name": name, "setup": setup or {},
        "requests_hex": requests, "replies_hex": replies,
        "native_event": native_event, "expected": expected,
    }


def read(stage, method, result, **params):
    return example(stage, method, [request(1, method, **params)], [reply(1, result)],
                   "authenticated_projection", {"admitted_case": CASE, "head": HEAD})


def page(rows, cursor=None, case=CASE):
    return {"case_id": case, "head": HEAD if case else None, "rows": rows, "next_cursor": cursor}


def listing(stage, method, rows, cursor=None, **extra):
    return read(stage, method, page(rows, cursor), case_id=CASE, cursor=None, limit=2, **extra)


def review_view(action, arguments, context, case):
    view = {"action": action, "arguments": arguments, "case_id": case, "context": context,
            "effective_scope": "local", "expires_at": NOW + 60, "head": HEAD if case else None}
    digest = hashlib.sha256(b"irmind-gui-case-action-view-v1\0" + canonical(view)).hexdigest()
    return view, digest


def reviewed(stage, action, arguments, context, result, *, case=CASE, terminal="committed",
             event="local_confirm", expected="existing_effect_once"):
    view, digest = review_view(action, arguments, context, case)
    prepared = {"presentation": PRESENTATION, "view": view, "view_sha256": digest}
    requests = [
        request(1, "action_prepare", case_id=case, head=HEAD if case else None,
                action=action, arguments=arguments),
        request(2, "action_request_review", case_id=case, presentation=PRESENTATION, view_sha256=digest),
        request(3, "action_status", case_id=case, presentation=PRESENTATION),
    ]
    replies = [reply(1, prepared), reply(2, {"state": "reviewing"}),
               reply(3, {"state": terminal, "result": result})]
    result = example(stage, action + "_" + terminal, requests, replies, expected,
                     {"admitted_case": case, "head": HEAD if case else None, "now": NOW},
                     {"after_request": 2, "event": event} if event else None)
    result["view_j_sha256"] = digest
    return result


def build():
    cases = []
    hello = request(1, "hello", client="irmind-gui", version=3)
    cases.append(example(1, "admit_catalog", [MAGIC.hex(), hello], [
        MAGIC.hex(), reply(1, {"session": SESSION, "purpose": "catalog", "case_id": None,
                              "capabilities": ["action_cancel", "action_prepare", "action_request_review",
                                               "action_status", "case_list"]})],
        "catalog_only", {"startup": "native"}, {"before_magic": True, "event": "local_admit"}))
    for startup in ("native_cancel", "no_qualified_desktop", "late_callback", "replacement_executable"):
        cases.append(example(1, startup, [], [], "close_before_magic", {"startup": startup}))
    cases += [
        example(1, "v2_magic", [b"IRMIND-RPC-V2\0".hex()], [], "close"),
        example(1, "zero_length_frame", [struct.pack(">I", 0).hex()], [], "close"),
        example(1, "oversize", [struct.pack(">I", 65537).hex()], [], "close_before_reading_body"),
        example(1, "invalid_utf8", [raw_frame(b"\xff")], [], "close"),
        example(1, "duplicate_key", [
            raw_frame(b'{"id":1,"id":2,"method":"hello","params":{"client":"irmind-gui","version":3}}')],
            [], "close"),
        example(1, "forged_gui_confirmation", [
            request(1, "action_request_review", case_id=CASE, presentation=PRESENTATION,
                    view_sha256=AUX, native_result="verified")], [], "close_no_authority"),
        example(1, "wrong_case", [request(1, "case_status", case_id=OTHER)],
                [fault(1, 3)], "no_projection", {"admitted_case": CASE}),
    ]

    cases.append(example(2, "case_list", [request(1, "case_list", cursor=None, limit=2)],
                         [reply(1, page([
                             {"case_id": CASE, "title": "Synthetic case", "severity": "medium",
                              "created_at": NOW, "state": "open"},
                             {"case_id": OTHER, "title": None, "severity": None,
                              "created_at": None, "state": "requires_creating_version"},
                         ], case=None))], "authenticated_projection", {"purpose": "catalog"}))
    cases.append(example(2, "catalog_cannot_open_case", [request(1, "open_case", case_id=CASE)],
                         [fault(1, 3)], "no_case_lease", {"purpose": "catalog"}))
    cases.append(reviewed(2, "case_create", {"title": "Synthetic triage", "severity": "high", "scope": "local"},
                          {"default_budget": BEFORE, "policy_sha256": AUX}, {"case_id": CASE, "head": HEAD}, case=None))
    duplicate = reviewed(2, "case_create", {"title": "Synthetic triage", "severity": "high", "scope": "local"},
                         {"default_budget": BEFORE, "policy_sha256": AUX}, {"case_id": CASE, "head": HEAD}, case=None)
    duplicate["name"] = "case_create_terminal_review_replay"
    duplicate["requests_hex"].append(request(4, "action_request_review", case_id=None,
                                             presentation=PRESENTATION, view_sha256=duplicate["view_j_sha256"]))
    duplicate["replies_hex"].append(fault(4, 5))
    cases.append(duplicate)

    cases.append(listing(3, "evidence_list", [
        {"receipt_sha256": SOURCE_RECEIPT, "label": "synthetic.json", "sha256": SOURCE_HASH,
         "size_bytes": 301, "event_count": 2, "status": "ingested"}], CURSOR))
    cases.append(example(3, "stale_evidence_cursor", [
        request(1, "evidence_list", case_id=CASE, cursor=CURSOR, limit=2)], [fault(1, 6)],
        "restart_page", {"cursor_head": HEAD, "actual_head": NEXT_HEAD}))
    ingest_args = {"paths": ["/synthetic/windows.evtx"], "decoder": None}
    ingest_result = {"ingested": 1, "omitted": 0, "failed": 0,
                     "integrity_verified": 1, "integrity_mismatches": 0}
    cases.append(reviewed(3, "ingest_local", ingest_args, {"selection_sha256": AUX}, ingest_result))
    cases.append(reviewed(3, "ingest_local", ingest_args, {"selection_sha256": AUX}, None,
                          terminal="stale", event="local_confirm_after_identity_replacement",
                          expected="no_file_opened_for_ingest_and_no_new_receipt"))

    cases.append(listing(4, "finding_list", [
        {"finding_id": FINDING, "status": "proposed", "title": "Synthetic match", "citation_count": 1}]))
    cases.append(listing(4, "finding_citations", [
        {"source_sha256": SOURCE_HASH, "artifact_sha256": ARTIFACT, "row": 4}], finding_id=FINDING))
    for action, state in (("finding_confirm", "confirmed"), ("finding_dismiss", "dismissed")):
        cases.append(reviewed(4, action, {"finding_id": FINDING}, {"proposal_sha256": AUX},
                              {"finding_id": FINDING, "state": state}))
    cases.append(reviewed(4, "finding_confirm", {"finding_id": FINDING}, {"proposal_sha256": AUX}, None,
                          terminal="stale", event="local_confirm_after_competing_decision",
                          expected="no_second_decision"))
    cases.append(reviewed(4, "finding_confirm", {"finding_id": FINDING}, {"proposal_sha256": AUX}, None,
                          terminal="expired", event="local_confirm_after_monotonic_deadline",
                          expected="no_new_decision"))

    cases.append(listing(5, "sigma_list", [
        {"pack_sha256": PACK, "name": "Synthetic pack", "available": True, "coverage": "partial"}]))
    cases.append(reviewed(5, "sigma_run", {"pack_sha256": PACK, "from": NOW - 3600, "to": NOW},
                          {"coverage_sha256": AUX}, {"run_sha256": ARTIFACT, "evaluated": 8,
                           "skipped": 2, "indeterminate": 1, "findings": 0}))
    cases.append(example(5, "backwards_sigma_interval", [
        request(1, "action_prepare", case_id=CASE, head=HEAD, action="sigma_run",
                arguments={"pack_sha256": PACK, "from": NOW, "to": NOW - 1})], [fault(1, 2)],
        "no_case_admission_or_scan"))

    cases.append(listing(6, "report_list", [
        {"report_sha256": ARTIFACT, "format": "md", "language": "es", "artifact_bytes": 1234}]))
    cases.append(read(6, "report_preview", {"preview_sha256": PREVIEW, "facts": "Synthetic cited fact",
                                           "limitations": "One partial Sigma run", "clipped": False},
                      case_id=CASE, head=HEAD, format="md", language="es"))
    report_args = {"format": "md", "language": "es", "preview_sha256": PREVIEW}
    cases.append(reviewed(6, "report_publish", report_args, {"artifact_sha256": ARTIFACT},
                          {"report_sha256": ARTIFACT, "artifact_bytes": 1234}))
    cases.append(reviewed(6, "report_publish", report_args, {"artifact_sha256": ARTIFACT}, None,
                          terminal="stale", event="local_confirm_after_case_head_changed",
                          expected="no_report_published"))

    cases.append(reviewed(7, "case_seal", {}, {"inventory_sha256": AUX},
                          {"seal_sha256": ARTIFACT, "head": NEXT_HEAD}))
    cases.append(reviewed(7, "case_export", {"destination": "/synthetic/case.irmind", "include_originals": False},
                          {"seal_sha256": ARTIFACT, "destination_id_sha256": AUX},
                          {"sha256": SOURCE_HASH, "size_bytes": 4048}))
    cases.append(reviewed(7, "case_verify", {"source_root": None}, {"inventory_sha256": AUX},
                          {"verified": True, "head": HEAD, "notices": ["partial_sigma"]},
                          expected="verified_projection"))
    cases.append(reviewed(7, "case_export", {"destination": "/synthetic/case.irmind", "include_originals": True},
                          {"seal_sha256": ARTIFACT, "destination_id_sha256": AUX}, None,
                          terminal="stale", event="local_confirm_after_destination_parent_replaced",
                          expected="no_export_published"))

    view = {"head": HEAD, "allocated": BEFORE, "organization": CEILING, "effective": BEFORE,
            "usage": BUDGET_USAGE, "source_query": SOURCE_BUDGET}
    cases.append(read(8, "budget_status", view, case_id=CASE))
    updated = dict(view, head=NEXT_HEAD, allocated=AFTER, effective=AFTER)
    cases.append(reviewed(8, "budget_set", AFTER, {"previous": BEFORE, "organization": CEILING}, updated))
    cases.append(example(8, "budget_above_ceiling", [
        request(1, "action_prepare", case_id=CASE, head=HEAD, action="budget_set",
                arguments=dict(AFTER, model_tokens=CEILING["model_tokens"] + 1))], [fault(1, 3)],
        "no_budget_commit", {"organization": CEILING}))

    cases.append(listing(9, "subagent_list", [
        {"plan_sha256": PLAN, "task_id": TASK, "kind": "cloud", "state": "preview",
         "rounds": 0, "model_tokens": 0, "tool_calls": 0}]))
    totals = {"model_tokens": 25, "tool_calls": 1, "rounds": 1, "cloud_bytes": 0,
              "scan_bytes": 0, "retained_rows": 0, "retained_bytes": 0}
    for proposed, requires in ((25, False), (26, True)):
        reservation = dict(totals, model_tokens=proposed)
        task = {"task_id": TASK, "kind": "cloud", "objective": "Review the synthetic event",
                "local_source_hashes": [SOURCE_HASH], "query_source_ids": [], "remote_scope": None,
                "reservations": reservation, "skill_snapshot_sha256": None}
        cases.append(example(9, f"plan_{proposed}_of_100", [
            request(1, "subagent_preview", case_id=CASE, plan_sha256=PLAN),
            request(2, "subagent_seen", case_id=CASE, plan_sha256=PLAN, head=HEAD)], [
                reply(1, {"head": HEAD, "reservations": reservation, "tasks": [task],
                          "requires_analyst": requires}),
                reply(2, {"accepted": True})],
            "wait_for_signed_analyst_plan_decision" if requires else "may_start_after_broker_check",
            {"remaining_model_tokens": 100, "confirm_all": False, "other_dimensions_within_threshold": True}))
    cases.append(reviewed(9, "subagent_start", {"plan_sha256": PLAN},
                          {"plan_sha256": PLAN, "lease_sha256": AUX}, {"plan_sha256": PLAN},
                          expected="existing_signed_plan_started_once"))
    cases.append(example(9, "cancel_one_task", [
        request(1, "subagent_cancel", case_id=CASE, plan_sha256=PLAN, task_id=TASK)],
        [reply(1, {"accepted": True})], "cancelled_task_with_existing_broker_settlement"))

    launch_arguments = {
        "case_native": ["serve", CASE, "--protocol-version", "3", "--admission", "native"],
        "catalog_native": ["serve", "--catalog", "--protocol-version", "3", "--admission", "native"],
        "case_terminal": ["serve", CASE, "--protocol-version", "3", "--admission", "terminal"],
        "catalog_terminal": ["serve", "--catalog", "--protocol-version", "3", "--admission", "terminal"],
    }
    return {"schema": "irmind-proposed-gui-rpc-v3-vectors", "magic_hex": MAGIC.hex(),
            "launch_arguments": launch_arguments, "cases": cases}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    arguments = parser.parse_args()
    output = Path(__file__).with_name("vectors.json")
    data = json.dumps(build(), ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if arguments.check:
        if output.read_text(encoding="utf-8") != data:
            raise SystemExit("recomputed vectors differ")
    else:
        output.write_text(data, encoding="utf-8")


if __name__ == "__main__":
    main()
