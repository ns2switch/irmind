const CHANNEL: &str = "Microsoft-Windows-SystemDataArchiver/Diagnostic";
const PROVIDER: &str = "Microsoft-Windows-SystemDataArchiver";

pub(crate) fn is_diagnostic_evtx(evtx: bool, raw: &str) -> bool {
    if !evtx || !raw.contains(CHANNEL) {
        return false;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return false;
    };
    let system = &value["Event"]["System"];
    if system["Channel"].as_str() != Some(CHANNEL)
        || system
            .pointer("/Provider/#attributes/Name")
            .and_then(serde_json::Value::as_str)
            != Some(PROVIDER)
    {
        return false;
    }
    let event_id = &system["EventID"];
    let event_id = event_id.get("#text").unwrap_or(event_id);
    matches!(event_id.as_u64(), Some(2049 | 2050))
        || matches!(event_id.as_str(), Some("2049" | "2050"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn annotation_requires_authenticated_evtx_and_exact_selector() {
        let row = format!(
            r##"{{"Event":{{"System":{{"Channel":"{CHANNEL}","Provider":{{"#attributes":{{"Name":"{PROVIDER}"}}}},"EventID":{{"#text":"2049"}}}}}}}}"##
        );
        assert!(is_diagnostic_evtx(true, &row));
        assert!(is_diagnostic_evtx(true, &row.replace("2049", "2050")));
        assert!(!is_diagnostic_evtx(false, &row));
        assert!(!is_diagnostic_evtx(true, &row.replace("2049", "2051")));
        assert!(!is_diagnostic_evtx(
            true,
            &row.replace("Diagnostic", "Operational")
        ));
        assert!(!is_diagnostic_evtx(
            true,
            &row.replace(&format!("\"Name\":\"{PROVIDER}\""), "\"Name\":\"spoofed\"",)
        ));
    }
}
