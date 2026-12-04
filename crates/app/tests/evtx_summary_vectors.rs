#![forbid(unsafe_code)]
use irmind_domain::EvtxIngestSummaryV1;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[test]
fn approved_evtx_receipt_payloads_have_exact_bytes_and_digests() {
    let vectors: Vec<Value> = serde_json::from_str(include_str!(
        "../../../docs/development/evtx-ingest-summary-vectors.json"
    ))
    .unwrap();
    assert_eq!(vectors.len(), 13);
    for vector in vectors {
        let name = vector["name"].as_str().unwrap();
        let payload = vector["payload_hex"].as_str().unwrap();
        let bytes = hex::decode(payload).unwrap();
        let hash = hex::encode(Sha256::digest(&bytes));
        assert_eq!(hash, vector["payload_sha256"].as_str().unwrap(), "{name}");
        let parsed = EvtxIngestSummaryV1::decode(payload);
        if name == "invalid_boolean" {
            assert!(parsed.is_err(), "{name}");
        } else {
            assert_eq!(parsed.unwrap().encode().unwrap(), payload, "{name}");
        }
    }
}
