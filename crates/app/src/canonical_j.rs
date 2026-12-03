use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::io;

pub(crate) const MAX_DEPTH: usize = 16;
pub(crate) const MAX_NODES: usize = 4096;

pub(crate) fn encode(value: &mut Value) -> io::Result<Vec<u8>> {
    let mut nodes = 0;
    sort(value, 1, &mut nodes)?;
    serde_json::to_vec(value).map_err(|_| invalid())
}

pub(crate) fn typed_body(value: &impl Serialize, max: usize) -> io::Result<Vec<u8>> {
    let mut value = serde_json::to_value(value).map_err(|_| invalid())?;
    let bytes = encode(&mut value)?;
    if bytes.len() > max {
        return Err(invalid());
    }
    Ok(bytes)
}

pub(crate) fn payload(domain: &str, value: &impl Serialize, max: usize) -> io::Result<String> {
    Ok(format!("{domain}:{}", hex::encode(typed_body(value, max)?)))
}

pub(crate) fn read_payload<T: DeserializeOwned + Serialize>(
    domain: &str,
    payload: &str,
    max: usize,
) -> io::Result<T> {
    let (label, value) = payload.split_once(':').ok_or_else(invalid)?;
    if label != domain || value.len() > max.saturating_mul(2) {
        return Err(invalid());
    }
    let decoded = hex::decode(value).map_err(|_| invalid())?;
    let item = serde_json::from_slice(&decoded).map_err(|_| invalid())?;
    if hex::encode(typed_body(&item, max)?) != value {
        return Err(invalid());
    }
    Ok(item)
}

fn sort(value: &mut Value, depth: usize, nodes: &mut usize) -> io::Result<()> {
    *nodes += 1;
    if depth > MAX_DEPTH || *nodes > MAX_NODES {
        return Err(invalid());
    }
    match value {
        Value::Array(array) => {
            for item in array {
                sort(item, depth + 1, nodes)?;
            }
        }
        Value::Object(object) => {
            object.sort_keys();
            for item in object.values_mut() {
                sort(item, depth + 1, nodes)?;
            }
        }
        Value::Number(number) if number.as_u64().is_none() => return Err(invalid()),
        _ => (),
    }
    Ok(())
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid bounded canonical JSON")
}
