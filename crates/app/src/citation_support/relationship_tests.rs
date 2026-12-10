//! Synthetic controls from the reviewed citation-support follow-ups.
use super::{CitationEvidence, review_answer};
use crate::EvtxFields;
use irmind_domain::IndexedTime;
use serde_json::{Value, json};

const HASH: &str = "000000000000000000000000000000000000000000000000000000000000002a";
const DEFENDER: &str = "Microsoft-Windows-Windows Defender";
const DEFENDER_CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";
const DETECTION: &str = "{9cf41a00-44c9-4adf-8408-6abac8ef8301}";
const TIME: &str = "2026-01-02T03:04:05+02:00";

fn evidence(
    id: u16,
    provider: &str,
    channel: &str,
    host: &str,
    fields: &Value,
) -> CitationEvidence {
    let row = json!({"Event": {"System": {
        "Provider":{"#attributes":{"Name":provider}}, "Channel":channel,
        "EventID":id, "Computer":host, "TimeCreated":{"#attributes":{"SystemTime":TIME}}
    }, "EventData":fields}});
    CitationEvidence::Evtx(EvtxFields::parse(&row.to_string()).unwrap())
}

fn review(claim: &str, expected: &str, mut rows: Vec<Option<CitationEvidence>>) {
    let mut answer = claim.to_owned();
    for ordinal in 0..rows.len() {
        use std::fmt::Write as _;
        let _ = write!(answer, " [{HASH}#{ordinal}]");
    }
    let checked = review_answer(&answer, |_, index| {
        Ok(rows[usize::try_from(index).unwrap()].take())
    });
    assert!(
        checked.starts_with(&format!("IRMind citation review\nLine 1: {expected} [")),
        "{checked}"
    );
}

fn windows(id: u16, fields: &Value) -> CitationEvidence {
    evidence(id, super::SECURITY_PROVIDER, "Security", "example", fields)
}

#[test]
fn exact_4624_target_type_ip_and_time_support_logon() {
    let claim = "Windows account example-user logged on with type 3 from 192.0.2.10 at 2026-01-02T01:04:05Z.";
    let logon = json!({"TargetUserName":"example-user", "LogonType":"3", "IpAddress":"192.0.2.10"});
    review(claim, "supported", vec![Some(windows(4624, &logon))]);
    let mut contradictory = logon.clone();
    contradictory["SubjectUserName"] = json!("example-user");
    contradictory["TargetUserName"] = json!("different-user");
    review(
        claim,
        "unsupported",
        vec![Some(windows(4624, &contradictory))],
    );
    let mut missing = logon;
    missing["IpAddress"] = json!("-");
    review(claim, "not checkable", vec![Some(windows(4624, &missing))]);
}

#[test]
fn ssh_requires_a_password_success_for_the_exact_account_and_time() {
    let claim = "SSH password authentication for example-user succeeded from 192.0.2.10 at 2026-01-02T01:04:05Z.";
    let source = |verb, method, user, inferred| {
        let payload = json!({"attributes":{"syslog":{"appname":"sshd","timestamp":TIME},
            "sshd":{"user":user,"from":"192.0.2.10","verb":verb,"method":method}}});
        CitationEvidence::linux_authentication(
            &payload.to_string(),
            IndexedTime::from_rfc3339(TIME, inferred).unwrap(),
        )
    };
    review(
        claim,
        "supported",
        vec![source("Accepted", "password", "example-user", false)],
    );
    for (verb, method, account) in [
        ("Failed", "password", "example-user"),
        ("Accepted", "publickey", "example-user"),
        ("Accepted", "password", "Example-User"),
    ] {
        review(
            claim,
            "unsupported",
            vec![source(verb, method, account, false)],
        );
    }
    review(
        claim,
        "not checkable",
        vec![source("Accepted", "password", "example-user", true)],
    );
    review(
        "Account example-user was created at 2026-01-02T01:04:05Z.",
        "unsupported",
        vec![source("Accepted", "password", "example-user", false)],
    );
}

#[test]
fn registered_task_requires_command_and_arguments_in_one_inert_exec() {
    let claim = "Task ExampleBackup was registered with example.exe --version.";
    let task = |content| {
        windows(
            4698,
            &json!({"TaskName":"ExampleBackup","TaskContent":content}),
        )
    };
    let prefix = r#"<?xml version="1.0"?><Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions>"#;
    let fragments = [
        (
            "<Exec><Command>example.exe</Command><Arguments>--version</Arguments></Exec>",
            "supported",
        ),
        (
            "<Exec><Command>example.exe</Command></Exec><Exec><Command>other.exe</Command><Arguments>--version</Arguments></Exec>",
            "unsupported",
        ),
        (
            "<Exec><Command>example.exe</Command><Arguments><![CDATA[--version]]></Arguments></Exec>",
            "not checkable",
        ),
        (
            "<Exec><Command>example.exe</Command><Arguments>--version</Arguments><Arguments>--different</Arguments></Exec>",
            "not checkable",
        ),
    ];
    for (fragment, expected) in fragments {
        review(
            claim,
            expected,
            vec![Some(task(format!("{prefix}{fragment}</Actions></Task>")))],
        );
    }
}

#[test]
fn defender_detection_and_successful_quarantine_remain_distinct() {
    let threat = "Trojan:Win32/Synthetic.A";
    let detection = |host, id| {
        Some(evidence(
            1116,
            DEFENDER,
            DEFENDER_CHANNEL,
            host,
            &json!({"Detection ID":id,"Threat Name":threat,"Path":"file:_C:\\example.bin"}),
        ))
    };
    let action = |host, name, result| {
        Some(evidence(
            1117,
            DEFENDER,
            DEFENDER_CHANNEL,
            host,
            &json!({"Detection ID":DETECTION,"Threat Name":threat,"Action Name":name,"Error Code":result}),
        ))
    };
    let detected =
        format!("Defender detection {DETECTION} for {threat} was observed at C:\\example.bin.");
    let quarantined =
        format!("Defender detection {DETECTION} for {threat} was successfully quarantined.");
    let joined =
        format!("Defender detection {DETECTION} for {threat} was detected and quarantined.");
    review(
        &detected,
        "supported",
        vec![detection("example", DETECTION)],
    );
    review(
        &detected,
        "unsupported",
        vec![detection(
            "example",
            "{9cf41a00-44c9-4adf-8408-6abac8ef8302}",
        )],
    );
    review(
        &quarantined,
        "supported",
        vec![action("example", "Quarantine", "0x00000000")],
    );
    review(
        &quarantined,
        "unsupported",
        vec![detection("example", DETECTION)],
    );
    review(
        &quarantined,
        "unsupported",
        vec![action("example", "Allow", "0x00000000")],
    );
    review(
        &quarantined,
        "unsupported",
        vec![action("example", "Quarantine", "0x80070005")],
    );
    review(
        &joined,
        "supported",
        vec![
            detection("EXAMPLE", DETECTION),
            action("example", "Quarantine", "0x00000000"),
        ],
    );
    review(
        &joined,
        "unsupported",
        vec![
            detection("other", DETECTION),
            action("example", "Quarantine", "0x00000000"),
        ],
    );
}
