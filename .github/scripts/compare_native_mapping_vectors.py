"""Execute the existing synthetic mapping suites and compare projection bytes.

The probe is applied in a temporary test checkout only. The signed release
executables are built and verified separately, from the unchanged candidate.
"""
import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

NATIVE = (
    "cloud-flow", "defender", "dfir", "ecs", "email", "entra", "evtx", "fdr",
    "gcp-audit", "google-workspace", "guardduty", "identity", "journald-compat",
    "json-compat", "linux", "macos", "network", "ocsf", "syslog", "udm",
)
PROBE_FILE = Path("crates/mapping-contracts/src/source_mapping/output.rs")
MARKER = b"IRMIND_MAPPING_VECTOR_BYTES:"
ORIGINAL = """        Ok(Self {
            record: CommonGraphRecord { indexed, common },
            partition,
            diagnostics,
        })
"""
INSTRUMENTED = """        let row = &indexed.record;
        let relations = row.relations.iter().map(|r| {
            (&r.from_kind, &r.from_value, &r.relation, &r.to_kind, &r.to_value)
        }).collect::<Vec<_>>();
        let output = serde_json::json!({
            "canonical": crate::encode_common_event(&common).unwrap(),
            "row": [serde_json::json!(row.index), serde_json::json!(row.at),
                serde_json::json!(row.event), serde_json::json!(row.text)],
            "time": indexed.time.map(|value| value.to_rfc3339()),
            "offset": indexed.source_offset,
            "entities": row.entities,
            "relations": relations,
            "partition": [format!("{:?}", partition.profile), partition.account.clone(),
                partition.region.clone(), partition.host.clone(), partition.cluster.clone()],
            "diagnostics": diagnostics.iter().map(|d| format!("{d:?}")).collect::<Vec<_>>(),
        });
        eprintln!("IRMIND_MAPPING_VECTOR_BYTES:{}", crate::hex(output.to_string().as_bytes()));
""" + ORIGINAL


def cargo_messages(checkout, env, *arguments):
    command = ["cargo", *arguments, "--locked", "--message-format", "json"]
    build = subprocess.run(command, cwd=checkout, env=env, stdout=subprocess.PIPE, check=False)
    items = [json.loads(line) for line in build.stdout.splitlines()]
    if build.returncode:
        for item in items:
            if item.get("reason") == "compiler-message":
                print(item["message"]["rendered"] or item["message"]["message"])
        raise SystemExit(build.returncode)
    return items


def run_tests(checkout, target):
    probe = checkout / PROBE_FILE
    source = probe.read_text(encoding="utf-8")
    if source.count(ORIGINAL) != 1:
        raise RuntimeError("The projection byte probe does not match the implementation")
    probe.write_text(source.replace(ORIGINAL, INSTRUMENTED), encoding="utf-8")

    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL="0")
    helper_build = cargo_messages(checkout, env, "build", "--manifest-path",
                                  "helpers/evtx/Cargo.toml", "--bin", "irmind-evtx")
    helpers = [item["executable"] for item in helper_build
               if item.get("reason") == "compiler-artifact" and item.get("executable")
               and item["target"]["name"] == "irmind-evtx"]
    if len(helpers) != 1:
        raise RuntimeError("The checkout did not produce exactly one EVTX helper")
    test_env = dict(env, IRMIND_EVTX_HELPER_TEST=helpers[0], GITHUB_ACTIONS="true")
    command = ["test", "--no-run"]
    for package in NATIVE:
        command.extend(["-p", f"irmind-mod-mapping-{package}"])

    captured = defaultdict(list)
    for item in cargo_messages(checkout, env, *command):
        if item.get("reason") != "compiler-artifact" or not item.get("executable"):
            continue
        if not item["profile"]["test"]:
            continue
        unit = item["target"]
        relative = Path(unit["src_path"]).relative_to(checkout)
        if relative.parts[:2] != ("crates", "modules"):
            continue
        package = relative.parts[2].removeprefix("mapping-")
        if package not in NATIVE:
            continue
        result = subprocess.run([item["executable"], "--nocapture", "--test-threads=1"],
                                cwd=checkout / "crates" / "modules" / relative.parts[2],
                                env=test_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                check=False)
        if result.returncode:
            print("\n".join(line.decode("utf-8", "replace")
                            for line in result.stdout.splitlines() if MARKER not in line))
            raise RuntimeError(f"Synthetic mapping tests failed for {package}")
        for line in result.stdout.splitlines():
            if MARKER in line:
                captured[package].append(bytes.fromhex(line.split(MARKER, 1)[1].decode("ascii")))

    if set(captured) != set(NATIVE):
        raise RuntimeError(f"No emitted projection for: {', '.join(sorted(set(NATIVE) - set(captured)))}")
    return {package: sorted(records) for package, records in captured.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline")
    parser.add_argument("destination")
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.baseline):
        parser.error("baseline must be a full lowercase commit SHA")
    candidate = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if subprocess.run(["git", "cat-file", "-e", f"{args.baseline}^{{commit}}"]).returncode:
        subprocess.run(["git", "fetch", "--depth=1", "origin", args.baseline], check=True)
    git = ["git", "-c", "core.longpaths=true", "-c", "core.autocrlf=false"]
    with tempfile.TemporaryDirectory(prefix="irmind-map-", dir=os.environ.get("RUNNER_TEMP")) as tmp:
        area = Path(tmp).resolve()
        source = area / "source"
        subprocess.run([*git, "worktree", "add", "--detach", source, args.baseline], check=True)
        try:
            baseline_target = area / "baseline-target"
            baseline = run_tests(source, baseline_target)
            shutil.rmtree(baseline_target)
            subprocess.run([*git, "restore", "--", PROBE_FILE], cwd=source, check=True)
            subprocess.run([*git, "checkout", "--detach", candidate], cwd=source, check=True)
            actual = run_tests(source, area / "candidate-target")
        finally:
            subprocess.run([*git, "worktree", "remove", "--force", source], check=True)

    differences = [name for name in NATIVE if baseline[name] != actual[name]]
    if differences:
        raise RuntimeError(f"Different projection bytes: {', '.join(differences)}")
    rows = {
        name: {
            "vectors": len(actual[name]),
            "sha256": hashlib.sha256(b"\n".join(actual[name])).hexdigest(),
        } for name in NATIVE
    }
    receipt = {"baseline": args.baseline, "candidate": candidate,
               "destination": args.destination, "mappings": rows}
    args.receipt.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(f"{args.destination}: identical projection bytes for {len(rows)} native mapping packages")


if __name__ == "__main__":
    main()
