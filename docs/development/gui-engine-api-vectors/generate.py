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
PREPARE_SECONDS = 60
REVIEW_AT = NOW + 30
REVIEW_SECONDS = 300
# Synthetic sentinel used only by the fixture vault.
FIXTURE_PHRASE_HEX = b"synthetic fixture only".hex()
WRONG_PHRASE_HEX = b"synthetic mismatch".hex()
OTHER_FINDING = "00000000-0000-4000-8000-000000000007"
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
    9: "Action presentation closed",
}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def raw_frame(body):
    return (struct.pack(">I", len(body)) + body).hex()


def frame(value):
    return raw_frame(canonical(value))


def request(number, method, /, **params):
    return frame({"id": number, "method": method, "params": params})


def reply(number, result):
    return frame({"error": None, "id": number, "result": result})


def fault(number, code):
    return frame({"error": {"code": code, "message": ERRORS[code]}, "id": number, "result": None})


def example(stage, name, requests, replies, expected, setup=None, timeline=None):
    return {
        "stage": stage, "name": name, "setup": setup or {},
        "requests_hex": requests, "replies_hex": replies,
        "timeline": timeline or [], "expected": expected,
    }


def read(stage, method, result, **params):
    return example(stage, method, [request(1, method, **params)], [reply(1, result)],
                   "authenticated_projection", {"admitted_case": CASE, "head": HEAD})


def page(rows, cursor=None, case=CASE, head=HEAD):
    return {"case_id": case, "head": head if case else None, "rows": rows, "next_cursor": cursor}


def listing(stage, method, rows, cursor=None, **extra):
    return read(stage, method, page(rows, cursor), case_id=CASE, cursor=None, limit=2, **extra)


def after(number, event, **details):
    return {"after_request": number, "event": event, **details}


def admission(purpose, case, phrase=FIXTURE_PHRASE_HEX):
    return frame({"case_id": case, "passphrase_hex": phrase, "purpose": purpose})


def review_view(action, arguments, context, case):
    view = {"action": action, "arguments": arguments, "case_id": case, "context": context,
            "effective_scope": "local", "expires_at": NOW + PREPARE_SECONDS,
            "head": HEAD if case else None}
    digest = hashlib.sha256(b"irmind-gui-case-action-view-v1\0" + canonical(view)).hexdigest()
    return view, digest


def reviewed(stage, action, arguments, context, result, *, case=CASE, terminal="committed",
             event="file_verifier_completed", expected="existing_effect_once",
             phrase=FIXTURE_PHRASE_HEX, pre_review_expired=False, review_replay=False):
    view, digest = review_view(action, arguments, context, case)
    prepared = {"presentation": PRESENTATION, "view": view, "view_sha256": digest}
    identify = {"case_id": case, "presentation": PRESENTATION}
    review = dict(identify, view_sha256=digest)
    requests = [request(1, "action_prepare", case_id=case, head=HEAD if case else None,
                        action=action, arguments=arguments)]
    replies = [reply(1, prepared)]
    timeline = []
    review_at = NOW + PREPARE_SECONDS if pre_review_expired else REVIEW_AT
    timeline.append(after(1, "advance_clocks", wall_time=review_at, monotonic_seconds=review_at - NOW))
    requests.append(request(2, "action_request_review", **review))

    if pre_review_expired:
        replies.append(fault(2, 9))
    else:
        deadline = review_at + REVIEW_SECONDS
        reviewing = {"state": "reviewing", "review_expires_at": deadline}
        replies.append(reply(2, reviewing))
        # Submission is later than the preparation deadline and within review.
        timeline.append(after(2, "advance_clocks", wall_time=NOW + 90, monotonic_seconds=90))
        if review_replay:
            requests.append(request(3, "action_request_review", **review))
            replies.append(reply(3, reviewing))
        submit_id = len(requests) + 1
        requests.append(request(submit_id, "action_submit", **review, passphrase_hex=phrase))
        replies.append(reply(submit_id, {"state": "reviewing"}))
        if terminal == "expired":
            # The wall clock still permits the attempt, but the monotonic deadline wins.
            timeline.append(after(submit_id, "advance_clocks",
                                  wall_time=deadline - 1, monotonic_seconds=deadline - NOW))
        timeline.append(after(submit_id, event))

    status_id = len(requests) + 1
    requests.append(request(status_id, "action_status", **identify))
    replies.append(reply(status_id, {"state": terminal, "result": result}))
    vector = example(stage, action + "_" + terminal, requests, replies, expected,
                     {"admitted_case": case, "head": HEAD if case else None, "now": NOW,
                      "keystore": "encrypted_file"}, timeline)
    vector["view_j_sha256"] = digest
    return vector


def append_cursor(stage, method, first, second, appended, **filters):
    # The first page saw positions 1 and 2 as eligible; the append adds position 3.
    params = {"case_id": CASE, "limit": 1, **filters}
    setup = {"admitted_case": CASE, "head": HEAD, "signed_sequence": 2,
             "initial_rows": [first, second], "seal": None}
    if method == "sigma_list":
        setup["package_installation_sequence"] = 2
    event = after(1, "append_signed_row", row=appended, head=NEXT_HEAD, signed_sequence=3)
    if method == "sigma_list":
        event = after(1, "append_signed_package_installation", row=appended,
                      package_installation_sequence=3)
    return example(stage, method + "_cursor_survives_append", [
        request(1, method, cursor=None, **params),
        request(2, method, cursor=CURSOR, **params),
    ], [reply(1, page([first], cursor=CURSOR)),
        reply(2, page([second], head=HEAD if method == "sigma_list" else NEXT_HEAD))],
        "continue_at_saved_position_and_keep_new_row_outside_cursor_membership", setup, [event])


def stale_cursor(stage, name, method, first, second, event, **filters):
    params = {"case_id": CASE, "limit": 1, **filters}
    return example(stage, name, [
        request(1, method, cursor=None, **params),
        request(2, method, cursor=CURSOR, **params),
    ], [reply(1, page([first], cursor=CURSOR)), fault(2, 6)],
        "restart_page", {"admitted_case": CASE, "head": HEAD, "signed_sequence": 2,
                         "initial_rows": [first, second], "seal": None}, [event])


def build():
    cases = []
    hello = request(1, "hello", client="irmind-gui", version=3)
    catalog_capabilities = ["action_cancel", "action_prepare", "action_request_review",
                            "action_status", "action_submit", "case_list"]
    catalog_hello = reply(1, {"session": SESSION, "purpose": "catalog", "case_id": None,
                              "capabilities": catalog_capabilities})
    cases.append(example(1, "admit_catalog_file_passphrase",
                         [admission("catalog", None), MAGIC.hex(), hello],
                         [MAGIC.hex(), catalog_hello], "catalog_only",
                         {"launch": "catalog_file_passphrase", "keystore": "encrypted_file"}))
    case_capabilities = sorted(catalog_capabilities[:-1] + [
        "approval_cancel", "approval_prepare", "approval_status", "approval_submit",
        "budget_status", "cancel", "case_status", "evidence_list", "finding_citations",
        "finding_list", "open_case", "report_list", "report_preview", "sigma_list", "start_turn",
        "subagent_cancel", "subagent_list", "subagent_preview", "subagent_seen", "subscribe",
    ])
    cases.append(example(1, "admit_case_file_passphrase",
                         [admission("case", CASE), MAGIC.hex(), hello], [
                             MAGIC.hex(), reply(1, {"session": SESSION, "purpose": "case",
                                                    "case_id": CASE, "capabilities": case_capabilities})],
                         "case_only_after_custody_and_lease",
                         {"launch": "case_file_passphrase", "keystore": "encrypted_file"}))
    cases.append(example(1, "admit_catalog_terminal", [MAGIC.hex(), hello],
                         [MAGIC.hex(), catalog_hello], "catalog_only",
                         {"launch": "catalog_terminal"}, [after(0, "terminal_admission_completed")]))
    for name, body in (
        ("wrong_startup_passphrase", admission("case", CASE, WRONG_PHRASE_HEX)),
        ("malformed_startup_passphrase", admission("case", CASE, "0z")),
        ("wrong_startup_case", admission("case", OTHER)),
        ("wrong_startup_purpose", admission("catalog", None)),
    ):
        cases.append(example(1, name, [body], [], "close_before_magic",
                             {"launch": "case_file_passphrase", "keystore": "encrypted_file"}))
    for name, event in (
        ("late_startup_verification", after(1, "file_verifier_completed", monotonic_seconds=60)),
        ("cancelled_startup_verification", after(1, "cancel_before_file_verifier_completed")),
    ):
        cases.append(example(1, name, [admission("case", CASE)], [], "close_before_magic",
                             {"launch": "case_file_passphrase", "keystore": "encrypted_file"}, [event]))
    cases.append(example(1, "os_keystore_startup_refused", [admission("case", CASE)], [],
                         "close_before_magic", {"launch": "case_file_passphrase", "keystore": "os"}))
    cases.append(example(1, "replacement_executable", [], [], "refuse_to_launch",
                         {"launch": "case_file_passphrase", "executable_identity_changed": True}))
    tool_view = {"action": "text_search", "args": {"query": "synthetic"}, "case_id": CASE,
                 "decision": "approve", "effective_scope": "local", "expires_at": NOW + 60,
                 "request_id": AUX}
    tool_digest = hashlib.sha256(b"irmind-gui-approval-view-v1\0" + canonical(tool_view)).hexdigest()
    nonce = "0" * 64
    code_input = {"nonce": nonce, "presentation": PRESENTATION, "session": SESSION,
                  "view_sha256": tool_digest}
    code = hashlib.sha256(b"irmind-gui-approval-code-v1\0" + canonical(code_input)).hexdigest()[:16]
    cases.append(example(1, "v2_tool_approval_transported_over_v3", [
        request(1, "approval_prepare", case_id=CASE, request_id=AUX, decision="approve"),
        request(2, "approval_submit", case_id=CASE, presentation=PRESENTATION,
                view_sha256=tool_digest, method="keystore_passphrase", passphrase_hex=FIXTURE_PHRASE_HEX),
        request(3, "approval_status", case_id=CASE, presentation=PRESENTATION),
    ], [reply(1, {"presentation": PRESENTATION, "view": tool_view, "view_sha256": tool_digest,
                  "code": code, "methods": ["keystore_passphrase"]}),
        reply(2, {"state": "authenticating"}), reply(3, {"state": "approved"})],
        "existing_tool_approval_appended_once_before_dispatch",
        {"admitted_case": CASE, "case_open": True, "keystore": "encrypted_file", "now": NOW,
         "protocol": 3, "session": SESSION, "tool_approval_nonce": nonce},
        [after(2, "file_verifier_completed")]))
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
    duplicate["requests_hex"].append(request(5, "action_request_review", case_id=None,
                                             presentation=PRESENTATION, view_sha256=duplicate["view_j_sha256"]))
    duplicate["replies_hex"].append(fault(5, 9))
    duplicate["expected"] = "case_created_once_and_closed_presentation_returns_9"
    cases.append(duplicate)
    os_keystore = reviewed(2, "case_create", {"title": "Synthetic triage", "severity": "high", "scope": "local"},
                           {"default_budget": BEFORE, "policy_sha256": AUX}, None)
    os_keystore["name"] = "case_create_os_keystore_handoff"
    os_keystore["setup"]["keystore"] = "os"
    os_keystore["setup"]["launch"] = "catalog_terminal"
    os_keystore["requests_hex"] = os_keystore["requests_hex"][:2]
    os_keystore["replies_hex"] = [os_keystore["replies_hex"][0], fault(2, 8)]
    os_keystore["timeline"] = os_keystore["timeline"][:1]
    os_keystore["expected"] = "review_in_tui_and_no_case_created_by_ipc"
    cases.append(os_keystore)

    evidence = {"receipt_sha256": SOURCE_RECEIPT, "label": "synthetic.json", "sha256": SOURCE_HASH,
                "size_bytes": 301, "event_count": 2, "status": "ingested"}
    other_evidence = dict(evidence, receipt_sha256="c" * 64, label="earlier.json")
    new_evidence = dict(evidence, receipt_sha256="d" * 64, label="appended.json")
    cases.append(listing(3, "evidence_list", [evidence]))
    cases.append(append_cursor(3, "evidence_list", evidence, other_evidence, new_evidence))
    cases.append(stale_cursor(3, "evidence_cursor_seal_changed", "evidence_list", evidence, other_evidence,
                              after(1, "seal_case", head=NEXT_HEAD, seal=ARTIFACT)))
    ingest_args = {"paths": ["/synthetic/windows.evtx"], "decoder": None}
    ingest_result = {"ingested": 1, "omitted": 0, "failed": 0,
                     "integrity_verified": 1, "integrity_mismatches": 0}
    cases.append(reviewed(3, "ingest_local", ingest_args, {"selection_sha256": AUX}, ingest_result))
    cases.append(reviewed(3, "ingest_local", ingest_args, {"selection_sha256": AUX}, None,
                          terminal="stale", event="file_verifier_completed_after_identity_replacement",
                          expected="no_file_opened_for_ingest_and_no_new_receipt"))

    finding = {"finding_id": FINDING, "status": "proposed", "title": "Synthetic match", "citation_count": 1}
    other_finding = dict(finding, finding_id=OTHER_FINDING)
    third_finding = dict(finding, finding_id="00000000-0000-4000-8000-000000000008")
    citation = {"source_sha256": SOURCE_HASH, "artifact_sha256": ARTIFACT, "row": 4}
    other_citation = dict(citation, row=9)
    cases.append(listing(4, "finding_list", [finding]))
    cases.append(listing(4, "finding_citations", [citation], finding_id=FINDING))
    cases.append(append_cursor(4, "finding_list", finding, other_finding, third_finding))
    cases.append(append_cursor(4, "finding_citations", citation, other_citation,
                               dict(citation, row=10), finding_id=FINDING))
    cases.append(stale_cursor(4, "finding_cursor_paginated_status_changed", "finding_list", finding,
                              other_finding, after(1, "change_paginated_row",
                                                   row=dict(finding, status="confirmed"), head=NEXT_HEAD)))
    cases.append(example(4, "citation_cursor_wrong_filter", [
        request(1, "finding_citations", case_id=CASE, finding_id=FINDING, cursor=None, limit=1),
        request(2, "finding_citations", case_id=CASE, finding_id=OTHER_FINDING, cursor=CURSOR, limit=1),
    ], [reply(1, page([citation], cursor=CURSOR)), fault(2, 2)],
        "no_projection_for_other_finding", {"admitted_case": CASE, "head": HEAD,
                                           "initial_rows": [citation, other_citation]}))
    for action, state in (("finding_confirm", "confirmed"), ("finding_dismiss", "dismissed")):
        cases.append(reviewed(4, action, {"finding_id": FINDING}, {"proposal_sha256": AUX},
                              {"finding_id": FINDING, "state": state}))
    cases.append(reviewed(4, "finding_confirm", {"finding_id": FINDING}, {"proposal_sha256": AUX}, None,
                          terminal="stale", event="file_verifier_completed_after_competing_decision",
                          expected="no_second_decision"))
    for name, options in (
        ("finding_confirm_prepare_phase_expired",
         {"terminal": "expired", "pre_review_expired": True, "expected": "no_new_decision"}),
        ("finding_confirm_review_phase_expired",
         {"terminal": "expired", "review_replay": True, "expected": "no_new_decision"}),
        ("finding_confirm_wrong_passphrase",
         {"terminal": "failed", "phrase": WRONG_PHRASE_HEX, "expected": "no_new_decision"}),
    ):
        elapsed = reviewed(4, "finding_confirm", {"finding_id": FINDING}, {"proposal_sha256": AUX}, None,
                           **options)
        elapsed["name"] = name
        cases.append(elapsed)

    pack = {"pack_sha256": PACK, "name": "Synthetic pack", "available": True, "coverage": "partial"}
    cases.append(listing(5, "sigma_list", [pack]))
    cases.append(append_cursor(5, "sigma_list", pack, dict(pack, pack_sha256="6" * 64),
                               dict(pack, pack_sha256="0" * 64)))
    cases.append(reviewed(5, "sigma_run", {"pack_sha256": PACK, "from": NOW - 3600, "to": NOW},
                          {"coverage_sha256": AUX}, {"run_sha256": ARTIFACT, "evaluated": 8,
                           "skipped": 2, "indeterminate": 1, "findings": 0}))
    cases.append(example(5, "backwards_sigma_interval", [
        request(1, "action_prepare", case_id=CASE, head=HEAD, action="sigma_run",
                arguments={"pack_sha256": PACK, "from": NOW, "to": NOW - 1})], [fault(1, 2)],
        "no_case_admission_or_scan"))

    report = {"report_sha256": ARTIFACT, "format": "md", "language": "es", "artifact_bytes": 1234}
    cases.append(listing(6, "report_list", [report]))
    cases.append(append_cursor(6, "report_list", report, dict(report, report_sha256=PREVIEW),
                               dict(report, report_sha256=AUX)))
    cases.append(read(6, "report_preview", {"preview_sha256": PREVIEW, "facts": "Synthetic cited fact",
                                           "limitations": "One partial Sigma run", "clipped": False},
                      case_id=CASE, head=HEAD, format="md", language="es"))
    report_args = {"format": "md", "language": "es", "preview_sha256": PREVIEW}
    cases.append(reviewed(6, "report_publish", report_args, {"artifact_sha256": ARTIFACT},
                          {"report_sha256": ARTIFACT, "artifact_bytes": 1234}))
    cases.append(reviewed(6, "report_publish", report_args, {"artifact_sha256": ARTIFACT}, None,
                          terminal="stale", event="file_verifier_completed_after_case_head_changed",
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
                          terminal="stale", event="file_verifier_completed_after_destination_parent_replaced",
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

    subagent = {"plan_sha256": PLAN, "task_id": TASK, "kind": "cloud", "state": "preview",
                "rounds": 0, "model_tokens": 0, "tool_calls": 0}
    cases.append(listing(9, "subagent_list", [subagent]))
    cases.append(append_cursor(9, "subagent_list", subagent, dict(subagent, plan_sha256=PREVIEW),
                               dict(subagent, plan_sha256=AUX)))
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
        "case_file_passphrase": ["serve", CASE, "--protocol-version", "3", "--admission", "file_passphrase"],
        "catalog_file_passphrase": ["serve", "--catalog", "--protocol-version", "3", "--admission", "file_passphrase"],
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
