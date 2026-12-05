#![forbid(unsafe_code)]
use irmind_domain::EvtxIngestSummaryV1;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[test]
fn approved_evtx_receipt_payloads_have_exact_bytes_and_digests()
-> Result<(), Box<dyn std::error::Error>> {
    let vectors: Vec<Value> = serde_json::from_str(include_str!(
        "../../../docs/development/evtx-ingest-summary-vectors.json"
    ))?;
    assert_eq!(vectors.len(), 13);
    for vector in vectors {
        let name = vector["name"].as_str().ok_or("missing vector name")?;
        let payload = vector["payload_hex"].as_str().ok_or("missing payload")?;
        let bytes = hex::decode(payload)?;
        let hash = hex::encode(Sha256::digest(&bytes));
        assert_eq!(
            hash,
            vector["payload_sha256"].as_str().ok_or("missing digest")?,
            "{name}"
        );
        let parsed = EvtxIngestSummaryV1::decode(payload);
        if name == "invalid_boolean" {
            assert!(parsed.is_err(), "{name}");
        } else {
            let receipt = parsed.map_err(|_| "invalid approved vector")?;
            assert_eq!(
                receipt
                    .encode()
                    .map_err(|_| "approved vector failed to encode")?,
                payload,
                "{name}"
            );
        }
    }
    Ok(())
}
