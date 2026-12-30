mod dns;
mod http;
mod tls;

pub use dns::{DnsAnswer, DnsMessage};
pub use http::HttpRequest;
pub use tls::TlsClientHello;

use crate::Transport;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplicationMetadata<'a> {
    Dns(DnsMessage),
    Tls(TlsClientHello<'a>),
    Http(HttpRequest<'a>),
}

pub(crate) fn inspect(transport: Transport, data: &[u8]) -> Option<ApplicationMetadata<'_>> {
    match transport {
        Transport::Udp {
            source_port: 53, ..
        }
        | Transport::Udp {
            destination_port: 53,
            ..
        } => dns::from_message(data).map(ApplicationMetadata::Dns),
        Transport::Tcp {
            source_port,
            destination_port,
            ..
        } => {
            if (source_port == 53 || destination_port == 53)
                && let Some(message) = dns::from_tcp(data)
            {
                return Some(ApplicationMetadata::Dns(message));
            }
            tls::client_hello(data)
                .map(ApplicationMetadata::Tls)
                .or_else(|| http::from_request(data).map(ApplicationMetadata::Http))
        }
        _ => None,
    }
}

fn word(bytes: &[u8], start: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*bytes.get(start..)?.first_chunk()?))
}

fn visible_ascii(bytes: &[u8]) -> Option<&str> {
    (!bytes.is_empty() && bytes.iter().all(|b| (0x21..=0x7e).contains(b)))
        .then(|| std::str::from_utf8(bytes).ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::{ApplicationMetadata, Transport, dns, http, inspect, tls};

    #[test]
    fn http_exposes_selected_fields_only_and_requires_a_complete_request() {
        let request = b"POST /synthetic HTTP/1.1\r\nHost: a.example.test\r\nAuthorization: synthetic_header_marker\r\nContent-Length: 21\r\n\r\nsynthetic_body_marker";
        let transport = Transport::Tcp {
            source_port: 12345,
            destination_port: 80,
            flags: 16,
            sequence: 0,
        };
        let observed = inspect(transport, request);
        assert!(matches!(
            observed,
            Some(ApplicationMetadata::Http(http::HttpRequest {
                host: Some("a.example.test"),
                uri: "/synthetic",
                method: "POST",
            })),
        ));
        let view = format!("{observed:?}");
        assert!(!view.contains("synthetic_header_marker"));
        assert!(!view.contains("synthetic_body_marker"));
        assert!(inspect(transport, b"GET / HTTP/1.1\r\nHost: a.example.test\r\n").is_none());
        assert!(
            inspect(
                transport,
                b"GET / HTTP/1.1\r\nHost: a.example.test\r\nHost: b.example.test\r\n\r\n"
            )
            .is_none()
        );
        let target_is_too_long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(2048));
        assert!(inspect(transport, target_is_too_long.as_bytes()).is_none());
    }

    #[test]
    fn dns_resource_records_remain_bounded_and_do_not_project_unknown_rdata() {
        let mut reply = vec![0, 1, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        reply.extend(b"\x01a\x07example\x04test\x00\x00\x01\x00\x01");
        reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        reply.extend([0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 5]);
        reply.extend(b"\x04test");
        assert!(matches!(
            dns::from_message(&reply),
            Some(message) if message.name == "a.example.test"
                && message.response
                && message.rcode == 0
                && message.answers.len() == 2
                && message.answers[0].value.as_deref() == Some("192.0.2.1")
                && message.answers[1].value.is_none()
        ));
        assert!(dns::from_message(&reply[..reply.len() - 1]).is_none());
        reply[12] = 0xc0;
        reply[13] = 12;
        assert!(dns::from_message(&reply).is_none());
    }

    #[test]
    fn tls_incomplete_or_contradictory_lengths_never_expose_handshake_metadata() {
        let mut data = vec![22, 3, 3, 0, 70, 1, 0, 0, 66, 3, 3];
        data.resize(43, 0);
        data.extend([0, 0, 2, 0x13, 1, 1, 0, 0, 0]);
        assert!(tls::client_hello(&data).is_none());
        data[4] = u8::try_from(data.len() - 5).unwrap_or_default();
        assert!(tls::client_hello(&data).is_none());
    }
}
