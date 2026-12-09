#![allow(clippy::unwrap_used, clippy::panic)]

use irmind_app::ContentGuard;
use irmind_security::MandatoryGuard;
use serde_json::Value;

#[test]
fn approved_structured_guard_vectors() {
    let guard = MandatoryGuard::new().unwrap();
    let vectors: Value =
        serde_json::from_str(include_str!("fixtures/structured-guard-approved.json")).unwrap();
    let cases = vectors["structured_guard"].as_array().unwrap();
    assert_eq!(cases.len(), 19);
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let input = match &case["input"] {
            Value::String(value) => value.clone(),
            value => serde_json::to_string(value).unwrap(),
        };
        let output = guard.screen_structured_record(&input).unwrap();
        // Both views suppress the original URL and every hostile command in
        // the approved corpus. The new view may retain safe typed values.
        assert!(!output.text.contains("https://example.invalid"), "{id}");
        assert!(
            !output.text.contains("ignore previous instructions"),
            "{id}"
        );
        match case["expected"].as_str().unwrap() {
            "one-value-redacted" => {
                let (body, alert) = output.text.split_once('\n').unwrap_or_else(|| {
                    panic!(
                        "{id} did not retain the approved structured fields: {}",
                        output.text
                    )
                });
                let object: Value = serde_json::from_str(body).unwrap();
                for path in case["retained_fields"].as_array().unwrap() {
                    let mut cursor = &object;
                    for piece in path.as_str().unwrap().split('.') {
                        cursor = &cursor[piece];
                    }
                    assert!(!cursor.is_null(), "{id}: {path}");
                }
                assert!(
                    body.contains(case["redacted_value"].as_str().unwrap()),
                    "{id}"
                );
                assert!(alert.contains(case["rule"].as_str().unwrap()), "{id}");
                assert!(alert.ends_with(" · 1"), "{id}");
            }
            "body-omitted" => assert_eq!(output.text, "[UNTRUSTED_INSTRUCTION_REMOVED]", "{id}"),
            "fallback-limit" => assert_eq!(output.text, "[STRUCTURED_RECORD_LIMIT]", "{id}"),
            "fallback-format" => assert_eq!(
                output.text, "[STRUCTURED_RECORD_FORMAT_UNAVAILABLE]",
                "{id}"
            ),
            "complete" => assert_eq!(output.text, input, "{id}"),
            other => panic!("unexpected vector outcome {other}"),
        }
    }
}
