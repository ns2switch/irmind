use super::*;
use std::io::Cursor;
struct Broken;
impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }
}

#[test]
fn original_record_bytes_and_offsets_match_roots_arrays_and_wrapped_documents() {
    let first = r#"{"x":"\u00e9","raw":9007199254740993}"#;
    let second = r#"{"y":[true,null,"a\\b"]}"#;
    for source in [
        format!(" \n{first}\n {second}"),
        format!("[ {first},\n{second} ]"),
        format!(r#"{{"metadata":"original","Records":[{first},{second}],"after":true}}"#),
    ] {
        let cancel = CancellationToken::new();
        let mut input = Cursor::new(source.as_bytes());
        let mut frames = JsonFrames::new(&mut input, &cancel);
        for expected in [first, second] {
            let frame = frames.next_frame().unwrap().unwrap();
            assert_eq!(frame.bytes(), expected.as_bytes());
            assert_eq!(frame.offset(), source.find(expected).unwrap() as u64);
            assert!(!frame.oversized());
        }
        assert!(frames.next_frame().unwrap().is_none());
    }
}

#[test]
fn oversized_record_retains_a_bounded_prefix_and_the_next_record_is_not_consumed() {
    let source = format!(
        "{{\"message\":\"{}\"}}\n{{\"next\":true}}",
        "x".repeat(MAX_RECORD + 8192)
    );
    let cancel = CancellationToken::new();
    let mut input = Cursor::new(source.as_bytes());
    let mut frames = JsonFrames::new(&mut input, &cancel);
    let first = frames.next_frame().unwrap().unwrap();
    assert!(first.oversized());
    assert_eq!(first.bytes().len(), MAX_RECORD + 1);
    let next = frames.next_frame().unwrap().unwrap();
    assert_eq!(next.bytes(), b"{\"next\":true}");
    assert_eq!(next.offset(), source.find("{\"next\"").unwrap() as u64);
}

#[test]
fn quote_escape_and_nesting_survive_buffer_boundaries() {
    let wrapper = r#"{"Records":["#;
    let start = r#"{"message":""#;
    let tail = r#"\"}[]\\text","inner":{"items":[1,2]}}"#;
    let second = r#"{"following":true}"#;
    let cancel = CancellationToken::new();
    for boundary in [4096, 8192] {
        let padding = "x".repeat(boundary - wrapper.len() - start.len() - 1);
        let first = format!("{start}{padding}{tail}");
        let source = format!("{wrapper}{first},{second}]}}");
        assert_eq!(&source.as_bytes()[boundary - 1..=boundary], br#"\""#);
        assert!(serde_json::from_str::<serde_json::Value>(&source).is_ok());
        let mut input = Cursor::new(source.as_bytes());
        let mut frames = JsonFrames::new(&mut input, &cancel);
        for expected in [first.as_str(), second] {
            let frame = frames.next_frame().unwrap().unwrap();
            assert_eq!(frame.bytes(), expected.as_bytes());
            assert_eq!(frame.offset(), source.find(expected).unwrap() as u64);
        }
        assert!(frames.next_frame().unwrap().is_none());
    }
}

#[test]
fn scanning_a_buffered_record_still_checks_cancellation_between_chunks() {
    struct CancelsOnRead<'a> {
        source: &'a [u8],
        cancel: &'a CancellationToken,
    }
    impl Read for CancelsOnRead<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let count = self.source.read(buf)?;
            self.cancel.cancel();
            Ok(count)
        }
    }

    let cancel = CancellationToken::new();
    let source = format!("{{\"text\":\"{}\"}}", "x".repeat(8192));
    let mut input = CancelsOnRead {
        source: source.as_bytes(),
        cancel: &cancel,
    };
    let mut frames = JsonFrames::new(&mut input, &cancel);
    assert!(matches!(frames.value_frame(), Err(AppError::Cancelled)));
    assert_eq!(frames.position, CANCEL_INTERVAL);
}

#[test]
fn duplicate_wrapper_metadata_and_truncated_frames_remain_errors() {
    for input in [
        r#"{"metadata":1,"metadata":2,"Records":[{"x":1}]}"#,
        r#"{"Records":[],"Records":[]}"#,
        r#"{"Records":[{"x":1}],"tail":{"x":1,"x":2}}"#,
        r#"{"unterminated":"x"#,
    ] {
        let cancel = CancellationToken::new();
        let mut input = Cursor::new(input.as_bytes());
        let mut frames = JsonFrames::new(&mut input, &cancel);
        let rejected = loop {
            match frames.next_frame() {
                Err(_) => break true,
                Ok(Some(_)) => {}
                Ok(None) => break false,
            }
        };
        assert!(rejected);
    }
}

#[test]
fn cancellation_and_io_failure_are_not_successful_empty_input() {
    let cancel = CancellationToken::new();
    cancel.cancel();
    let mut empty = std::io::empty();
    assert!(matches!(
        JsonFrames::new(&mut empty, &cancel).next_frame(),
        Err(AppError::Cancelled)
    ));

    assert!(
        JsonFrames::new(&mut Broken, &CancellationToken::new())
            .next_frame()
            .is_err()
    );
}

#[test]
fn source_specific_array_keys_preserve_nested_events_and_reject_duplicate_envelopes() {
    let cancel = CancellationToken::new();
    let mut input =
        std::io::Cursor::new(br#"{"items":[{"events":[{"name":"original"}],"actor":"alice"}]}"#);
    let mut frames = JsonFrames::new(&mut input, &cancel)
        .with_record_array_keys(&["items"])
        .unwrap();
    let frame = frames.next_frame().unwrap().unwrap();
    assert!(
        std::str::from_utf8(frame.bytes())
            .unwrap()
            .contains("actor")
    );
    assert!(frames.next_frame().unwrap().is_none());
    let mut input = std::io::Cursor::new(br#"{"Findings":[],"Findings":[]}"#);
    let mut frames = JsonFrames::new(&mut input, &cancel)
        .with_record_array_keys(&["Findings"])
        .unwrap();
    assert!(frames.next_frame().is_err());
    let mut input = std::io::Cursor::new(b"[]");
    assert!(
        JsonFrames::new(&mut input, &cancel)
            .with_record_array_keys(&["bad/key"])
            .is_err()
    );
}
