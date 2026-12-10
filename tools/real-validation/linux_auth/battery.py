#!/usr/bin/env python3
"""Generate and score a self-contained synthetic Linux investigation battery."""

import argparse
import dataclasses
import datetime as dt
import hashlib
import json
from pathlib import Path
import re


@dataclasses.dataclass(frozen=True)
class Record:
    source: str
    time: str
    program: str
    message: str

    def line(self) -> str:
        return f"{self.time} exam-host {self.program}: {self.message}\n"


AUTH = "auth.log"
OLDER = "auth.log.1"
SYSTEM = "syslog"
DAY = "2026-03-08"
DAY_BEFORE = "2026-03-07"


def row(source, at, program, message, day=DAY):
    return Record(source, f"{day}T{at}Z", program, message)


RECORDS = {
    "older_login": row(OLDER, "23:52:01", "sshd[102]", "Accepted password for isabel from 192.0.2.24 port 41000 ssh2", DAY_BEFORE),
    "new_login": row(AUTH, "00:07:39", "sshd[203]", "Accepted password for isabel from 192.0.2.24 port 41003 ssh2"),
    "earlier_key": row(AUTH, "00:02:31", "sshd[201]", "Accepted publickey for isabel from 198.51.100.40 port 41001 ssh2"),
    "latest_key": row(AUTH, "00:09:24", "sshd[205]", "Accepted publickey for isabel from 198.51.100.40 port 41004 ssh2"),
    "new_user": row(AUTH, "00:21:09", "useradd[301]", "new user: name=nora, UID=1007, GID=1007, home=/home/nora, shell=/bin/bash"),
    "changed_user": row(AUTH, "00:22:05", "usermod[302]", "change user 'nora' shell"),
    "other_created": row(AUTH, "00:23:54", "useradd[303]", "new user: name=clara, UID=1008, GID=1008, home=/home/clara, shell=/bin/bash"),
    "sudo_success": row(AUTH, "00:31:06", "sudo[351]", "nora : TTY=pts/0 ; PWD=/home/nora ; USER=root ; COMMAND=/usr/bin/id"),
    "sudo_other": row(AUTH, "00:32:11", "sudo[352]", "clara : TTY=pts/0 ; PWD=/home/clara ; USER=root ; COMMAND=/usr/bin/true"),
    "sudo_denied": row(AUTH, "00:33:34", "sudo[353]", "clara : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/clara ; USER=root ; COMMAND=/usr/bin/whoami"),
    "cron": row(SYSTEM, "00:41:52", "CRON[401]", "(nora) CMD (/usr/bin/true)"),
    "service": row(SYSTEM, "00:42:19", "systemd[1]", "Started Example Scheduler Service."),
    "service_stop": row(SYSTEM, "00:47:25", "systemd[1]", "Stopped Example Scheduler Service."),
    "last_ip": row(SYSTEM, "00:48:17", "example-agent[61]", "Health check succeeded for 192.0.2.24"),
    "fail_one": row(AUTH, "01:01:02", "sshd[501]", "Failed password for sample from 203.0.113.72 port 46001 ssh2"),
    "fail_two": row(AUTH, "01:02:05", "sshd[502]", "Failed password for sample from 203.0.113.72 port 46002 ssh2"),
    "fail_three": row(AUTH, "01:04:07", "sshd[503]", "Failed password for sample from 203.0.113.72 port 46003 ssh2"),
    "fail_four": row(AUTH, "01:09:28", "sshd[504]", "Failed password for sample from 203.0.113.72 port 46004 ssh2"),
    "other_fail_one": row(AUTH, "01:02:11", "sshd[505]", "Failed password for sample from 203.0.113.51 port 46011 ssh2"),
    "other_fail_two": row(AUTH, "01:12:04", "sshd[506]", "Failed password for sample from 203.0.113.51 port 46012 ssh2"),
    "other_method": row(AUTH, "01:13:52", "sshd[507]", "Failed publickey for isabel from 203.0.113.51 port 46013 ssh2"),
    "later_success": row(AUTH, "01:30:27", "sshd[508]", "Accepted password for sample from 198.51.100.52 port 46014 ssh2"),
}


@dataclasses.dataclass(frozen=True)
class Question:
    name: str
    prompt: str
    facts: tuple[str, ...]
    witnesses: tuple[str, ...]


def at(key):
    return RECORDS[key].time


QUESTIONS = (
    Question("ssh-first-password", "When was isabel's earliest successful SSH login using a password?", (at("older_login"),), ("older_login",)),
    Question("ssh-last-key", "When was isabel's latest successful SSH login using a public key?", (at("latest_key"),), ("latest_key",)),
    Question("first-ip", "When did 192.0.2.24 first appear anywhere in the admitted logs?", (at("older_login"),), ("older_login",)),
    Question("last-ip", "When did 192.0.2.24 last appear anywhere in the admitted logs?", (at("last_ip"),), ("last_ip",)),
    Question("sudo-command", "What command did nora successfully run through sudo?", ("/usr/bin/id",), ("sudo_success",)),
    Question("sudo-denial", "Which account was explicitly denied sudo because it was not in sudoers, and when?", ("clara", at("sudo_denied")), ("sudo_denied",)),
    Question("account-created", "When was the local account nora created?", (at("new_user"),), ("new_user",)),
    Question("cron-command", "Which command did cron run as nora, and when?", ("/usr/bin/true", at("cron")), ("cron",)),
    Question("service-start", "When did systemd report that Example Scheduler Service started?", (at("service"),), ("service",)),
    Question("brute-force-source", "Between 01:00 and 01:15 UTC on 8 March, which source IP had the most failed SSH password attempts, and how many did it have?", ("203.0.113.72", "4"), ("fail_one", "fail_two", "fail_three", "fail_four")),
    Question("brute-force-account", "Which account did 203.0.113.72 try to authenticate as using SSH passwords?", ("sample",), ("fail_one",)),
    Question("brute-force-interval", "When were the first and last failed SSH password attempts from 203.0.113.72?", (at("fail_one"), at("fail_four")), ("fail_one", "fail_four")),
)

PROMPT_SUFFIX = " Cite the source SHA-256 and exact zero-based record index for each assertion. Use UTC for times."
CITATION = re.compile(r"\[([a-f0-9]{64})#([0-9]{1,20})\]", re.IGNORECASE)


def generate(root):
    """Write fixture bytes and the independent answer key in separate directories."""
    evidence = root / "evidence"
    evidence.mkdir(parents=True, exist_ok=False)
    coordinates = {}
    for name in sorted({record.source for record in RECORDS.values()}):
        rows = sorted((record.time, key, record) for key, record in RECORDS.items() if record.source == name)
        content = "".join(record.line() for _, _, record in rows).encode("utf-8")
        (evidence / name).write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        for index, (_, key, _) in enumerate(rows):
            coordinates[key] = (digest, index)
    # The answer key stays outside the evidence directory admitted to IRMind.
    manifest = {
        "format": "irmind-synthetic-linux-question-battery-v1",
        "coordinates": coordinates,
        "questions": [dataclasses.asdict(question) for question in QUESTIONS],
    }
    (root / "answer-key.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return coordinates


def found_fact(value, text):
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value):
        day, time = value[:-1].split("T")
        display_day = dt.date.fromisoformat(day).strftime("%B %d, %Y").replace(" 0", " ")
        if re.search(rf"{day}[ T]{time}(?:\.0+)?(?:Z| ?UTC|\+00:00|\b)", text, re.I):
            return True
        human = rf"(?:{re.escape(display_day)}.{{0,20}}{time}|{time}.{{0,20}}{re.escape(display_day)})"
        return bool(re.search(human, text, re.I | re.S))
    if value == "4":
        return bool(re.search(r"(?<!\d)(?:4|four)\s+(?:failed\s+|invalid\s+|password\s+|SSH\s+)*(?:attempts?|failures?|logins?|times)\b", text, re.I))
    return bool(re.search(rf"(?<![\w./-]){re.escape(value)}(?![\w./-])", text, re.I))


def score(question, answer, coordinates):
    # Ignore the verifier's own copied citations in the untrusted model answer's header.
    _, separator, model = answer.partition("Model answer (unverified text)")
    text = model if separator else answer
    cited = {(digest.lower(), int(ordinal)) for digest, ordinal in CITATION.findall(text)}
    known = set(coordinates.values())
    required = {coordinates[name] for name in question.witnesses}
    matches = all(found_fact(value, CITATION.sub("", text)) for value in question.facts)
    # Any equally probative row can substantiate the targeted account claim.
    support = (bool(cited & {coordinates[f"fail_{i}"] for i in ("one", "two", "three", "four")})
               if question.name == "brute-force-account" else required <= cited)
    return {
        "correct": matches,
        "correct_and_supported": matches and support,
        "citations": len(cited),
        "exact": len(cited & known),
        "supporting": len(cited & required),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    generate(args.destination)
    print(f"{len(RECORDS)} records, {len(QUESTIONS)} questions")


if __name__ == "__main__":
    main()
