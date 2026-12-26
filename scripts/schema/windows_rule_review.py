"""Check the reviewed EVTX documentation against the active table definitions."""

import argparse
import json
from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parents[2]
WINDOWS = ROOT / "crates/modules/mapping-evtx/src/tables"
SUPPLEMENT = ROOT / "crates/bin/src/startup/registration/mapping/evtx"
REVIEW = ROOT / "docs/development/windows-event-rules.md"
ADDITIONAL_REVIEW = ROOT / "docs/development/windows-additional-event-rules.md"
ECS = json.loads((Path(__file__).parent / "ecs-9.5.0.json").read_text(encoding="utf-8"))
# These published classifications carry an earlier meaning. Changing them
# would alter the Windows compatibility projection for unrelated events.
PUBLISHED_TABLE_EXCEPTIONS = {
    ("security-5379.toml", "iam", "access"),  # Credential Manager reading.
    ("wmi-failure-5858.toml", "api", "error"),  # WMI failure.
}
PUBLISHED_OPERATION_EXCEPTIONS = {
    ("200", "configuration", "start"),  # Scheduled action start.
    ("201", "configuration", "end"),  # Scheduled action completion.
}
METADATA = {
    "4647": ('`EventData.SubjectLogonId` → `winlog.logon.id` (subject, V2)',),
    "4778": ('`EventData.LogonID` → `winlog.logon.id` (subject, V2)',),
    "4779": ('`EventData.LogonID` → `winlog.logon.id` (subject, V2)',),
    "7034": ('`EventData.param1` → `winlog.event_data.ServiceName` (subject, V2)',),
    "7040": ('`EventData.param4` → `winlog.event_data.ServiceName` (subject, V2)',),
    **{str(i): ('`EventData.TaskName` → `winlog.event_data.TaskName` (subject, V2)',)
       for i in range(4698, 4703)},
}
ACTIONS = {
    "23": "session-logoff",
    "24": "session-disconnect",
    "25": "session-reconnect",
    "39": "session-disconnect",
    "40": "session-disconnect",
    "4647": "session-logoff-request",
    "4778": "session-reconnect",
    "4779": "session-disconnect",
}


def classifications():
    return {
        (path.name, category, event_type)
        for path in (*WINDOWS.rglob("*.toml"), *SUPPLEMENT.glob("*.toml"))
        if not path.stem.endswith(("-retired", "-v1"))
        for rule in tomllib.loads(path.read_text(encoding="utf-8"))["rules"]
        for category in rule["categories"]
        for event_type in rule["types"]
        if event_type not in ECS["category_types"][category]
    }


def native_operation_exceptions():
    source = (WINDOWS.parent / "operations.rs").read_text(encoding="utf-8")
    definitions = source.split("const EVENTS:", 1)[1].split("pub struct", 1)[0]
    assert "CategorySet::new([EventCategory::Configuration])" in source
    return {
        (event_id, "configuration", event_type.lower())
        for event_id, event_type in re.findall(
            r'"(\d+)",\s*(?:None|Some\("[^"]+"\)),\s*EventType::(\w+)', definitions)
        if event_type.lower() not in ECS["category_types"]["configuration"]
    }


def render_review(document, directory="windows"):
    tables = [tomllib.loads(p.read_text(encoding="utf-8")) for p in (WINDOWS / directory).glob("*.toml")]
    proposed = {table["native_type"]: table for table in tables}
    if len(proposed) != len(tables):
        raise ValueError(f"Duplicate EventID within {directory}")
    seen = set()
    output = []
    for line in document.splitlines():
        match = re.fullmatch(r"\| (\d+) \| .*? \| .*? \| .*? \| (.*) \|", line)
        if match and (event_id := match[1]) in proposed:
            if event_id in seen:
                raise ValueError(f"Duplicate review row for event {event_id}")
            seen.add(event_id)
            rule = proposed[event_id]
            fields = []
            for field in rule["fields"]:
                role = field.get("observation", {}).get("role", "context")
                path = ".".join(field["source"][1:])
                fields.append(f"`{path}` → `{field['target']}` ({role})")
                if field["target"] in {"user.name", "user.target.name"} and role == "context":
                    raise ValueError(f"Unobserved account in event {event_id}")
            assert ("`System.Computer` → `host.name` (observer)") in fields
            if directory == "windows":
                fields.extend(METADATA.get(event_id, ()))
            if event_id == "4740":
                fields.append("`EventData.TargetDomainName` retains the caller computer in the original; no account domain is inferred")
            summaries = []
            for classification in rule["rules"]:
                category = ", ".join(classification["categories"]) or "unclassified"
                event_type = ", ".join(classification["types"])
                outcome = classification["outcome"]
                conditions = [f"{c['path'][-1]} is {c['predicate']['value']}" for c in classification.get("when", ())]
                qualifier = f" ({', '.join(conditions)})" if conditions else ""
                summaries.append(f"{category} / {event_type} / {outcome}{qualifier}")
            action = f"<br>Action `{ACTIONS[event_id]}`" if directory == "windows" and event_id in ACTIONS else ""
            if event_id == "40":
                action += " when the reason establishes a disconnect without a replacement or logoff"
            line = (f"| {event_id} | `{rule['channel']}` / `{rule['provider']}` | "
                    f"{'<br>'.join(fields)} | {'<br>'.join(summaries)}{action} | {match[2]} |")
        output.append(line)
    if seen != set(proposed):
        raise ValueError("The review does not cover every proposed Windows event")
    return "\n".join(output) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for document, directory in ((REVIEW, "windows"), (ADDITIONAL_REVIEW, "windows-additional")):
        original = document.read_text(encoding="utf-8")
        generated = render_review(original, directory)
        if args.write:
            document.write_text(generated, encoding="utf-8")
        elif original != generated:
            parser.exit(1, f"The Windows review table in {document.name} differs from the active rules.\n")


if __name__ == "__main__":
    main()
