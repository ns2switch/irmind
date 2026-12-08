use irmind_domain::EvidenceHash;

/// Separate the renderer's authenticated coordinate from an untrusted excerpt.
/// The caller supplies the requested pointer. A pointer found in the excerpt
/// itself is never treated as presentation metadata.
pub fn split_raw_record_display<'a>(text: &'a str, hash: &str, index: u64) -> (&'a str, &'a str) {
    let Ok(hash) = EvidenceHash::parse(&hash.to_ascii_lowercase()) else {
        return ("", text);
    };
    let coordinate = format!("source={}#{index} ", hash.as_str());
    let view = [
        "view=indexed (original not authorized in this session; the analyst can use /verify <root>) ",
        "view=original verified ",
        "view=indexed ",
    ]
    .into_iter()
    .find(|view| text.starts_with(view))
    .unwrap_or_default();
    if text[view.len()..].starts_with(&coordinate) {
        text.split_at(view.len() + coordinate.len())
    } else {
        ("", text)
    }
}

#[cfg(test)]
mod tests {
    use super::split_raw_record_display;

    #[test]
    fn only_a_matching_coordinate_at_the_renderer_boundary_is_metadata() {
        let hash = "ab".repeat(32);
        let prefix = format!("view=original verified source={hash}#100000 ");
        let body = format!("https://example.invalid/ source={hash}#100000");
        let rendered = format!("{prefix}{body}");
        assert_eq!(
            split_raw_record_display(&rendered, &hash.to_ascii_uppercase(), 100_000),
            (prefix.as_str(), body.as_str())
        );
        assert_eq!(
            split_raw_record_display(&rendered, &hash, 10),
            ("", &*rendered)
        );
        assert_eq!(
            split_raw_record_display(&body, &hash, 100_000),
            ("", &*body)
        );
    }
}
