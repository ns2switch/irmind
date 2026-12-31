use super::{CaptureScope, Observation, Packet, Value, json};
use irmind_app::IndexedTime;
use serde::Deserialize;
use std::{collections::BTreeMap, net::IpAddr};

const MAX_NAMES: usize = 2_048;

#[derive(Deserialize)]
pub(super) struct Answer {
    name: String,
    #[serde(rename = "type")]
    record_type: u16,
    ttl: Option<u32>,
    value: Option<String>,
}

type Lookup = (CaptureScope, IpAddr, IpAddr);

struct Name {
    host: String,
    response: Observation,
    expires_micros: i64,
}

#[derive(Default)]
pub(super) struct Names {
    observed: BTreeMap<Lookup, Name>,
    pub(super) limited: bool,
}

impl Names {
    pub(super) fn observe(&mut self, packet: &Packet, response: Observation, scope: CaptureScope) {
        let Some(dns) = packet
            .dns
            .as_ref()
            .filter(|dns| dns.response && dns.rcode == 0)
        else {
            return;
        };
        let Some((client, time)) = packet.destination_ip.zip(response.at) else {
            return;
        };
        for answer in &dns.answers {
            let Some((address, ttl)) = address_answer(answer, &dns.name) else {
                continue;
            };
            let key = (scope, client, address);
            if let Some(old) = self.observed.get(&key) {
                if old.response.key() >= response.key() {
                    continue;
                }
            } else if self.observed.len() == MAX_NAMES {
                self.limited = true;
                continue;
            }
            self.observed.insert(
                key,
                Name {
                    host: answer.name.clone(),
                    response,
                    expires_micros: time.instant().unix_micros() + i64::from(ttl) * 1_000_000,
                },
            );
        }
    }

    pub(super) fn before(
        &self,
        scope: CaptureScope,
        client: IpAddr,
        peer: IpAddr,
        start: IndexedTime,
    ) -> Option<Value> {
        let name = self.observed.get(&(scope, client, peer))?;
        let observed = name.response.at?;
        (observed.instant() < start.instant() && start.instant().unix_micros() < name.expires_micros)
            .then(|| json!({"name":name.host,"packet":name.response.point.display(),"observed":observed.to_rfc3339()}))
    }
}

fn address_answer(answer: &Answer, question: &str) -> Option<(IpAddr, u32)> {
    if !answer.name.eq_ignore_ascii_case(question) || answer.name.len() > 253 {
        return None;
    }
    let address: IpAddr = answer.value.as_ref()?.parse().ok()?;
    if !matches!(
        (address, answer.record_type),
        (IpAddr::V4(_), 1) | (IpAddr::V6(_), 28)
    ) {
        return None;
    }
    Some((address, answer.ttl.filter(|ttl| *ttl != 0)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_the_observed_client_only_until_the_dns_answer_expires()
    -> Result<(), Box<dyn std::error::Error>> {
        let client = "192.0.2.10".parse()?;
        let peer = "198.51.100.10".parse()?;
        let scope = CaptureScope {
            hash: [1; 32],
            section: 0,
            interface: 0,
            vlan: [None; 2],
        };
        let time = |value| {
            IndexedTime::from_rfc3339(value, false).map_err(|_| "invalid synthetic timestamp")
        };
        let response = Observation {
            at: Some(time("2026-03-19T00:00:00Z")?),
            point: super::super::CapturePoint {
                hash: scope.hash,
                ordinal: 4,
                offset: 44,
            },
        };
        let packet = serde_json::from_value(json!({
            "record_kind":"packet", "packet_index":4, "decoded_offset":"0x2c", "section":0,
            "interface":0, "original_length":100, "source_ip":"192.0.2.53",
            "destination_ip":client, "dns":{
                "name":"observed.example", "response":true, "rcode":0, "answers":[
                    {"name":"observed.example", "type":1, "ttl":15, "value":peer},
                    {"name":"unrelated.example", "type":1, "ttl":15, "value":"198.51.100.11"}
                ]
            }
        }))?;
        let mut names = Names::default();
        names.observe(&packet, response, scope);
        let within_ttl = time("2026-03-19T00:00:14Z")?;
        let linked = names
            .before(scope, client, peer, within_ttl)
            .ok_or("missing DNS observation")?;
        assert_eq!(linked["name"], "observed.example");
        assert_eq!(linked["packet"], response.point.display());
        assert!(
            names
                .before(scope, client, peer, time("2026-03-19T00:00:15Z")?)
                .is_none()
        );
        assert!(
            names
                .before(scope, "192.0.2.11".parse()?, peer, within_ttl)
                .is_none()
        );
        assert!(
            names
                .before(scope, client, "198.51.100.11".parse()?, within_ttl)
                .is_none()
        );
        Ok(())
    }
}
