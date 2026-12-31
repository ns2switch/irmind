use super::visible_ascii;

const MAX_INSPECTED_BYTES: usize = 8192;
const MAX_URI: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpRequest<'a> {
    pub method: &'a str,
    pub uri: &'a str,
    pub host: Option<&'a str>,
}

pub(super) fn from_request(bytes: &[u8]) -> Option<HttpRequest<'_>> {
    let inspected = &bytes[..bytes.len().min(MAX_INSPECTED_BYTES)];
    let end = inspected.windows(4).position(|w| w == b"\r\n\r\n")?;
    let request_headers = std::str::from_utf8(&bytes[..end]).ok()?;
    let mut lines = request_headers.split("\r\n");
    let mut request = lines.next()?.split(' ');
    let method = request.next()?;
    let target = request.next()?;
    let uri = safe_target(target)?;
    if method.is_empty()
        || method.len() > 32
        || !method.bytes().all(|c| c.is_ascii_uppercase())
        || target.len() > MAX_URI
        || visible_ascii(target.as_bytes()).is_none()
        || !matches!(request.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        || request.next().is_some()
    {
        return None;
    }
    let mut host = None;
    let mut length = None;
    for header in lines {
        let (name, value) = header.split_once(':')?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        } else if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            length = Some(value.parse::<usize>().ok()?);
        } else if name.eq_ignore_ascii_case("host") {
            if host.is_some() {
                return None;
            }
            host = Some(authority(value)?);
        }
    }
    let remaining = bytes.len().checked_sub(end + 4)?;
    (remaining >= length.unwrap_or_default()).then_some(HttpRequest { method, uri, host })
}

// Never retain query parameters, fragments or an authority with userinfo.
// Encoded path segments remain tainted and pass through ContentGuard at read time.
fn safe_target(target: &str) -> Option<&str> {
    let target = target.split(['?', '#']).next()?;
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        authority(rest.split('/').next()?)?;
    } else if (target.starts_with("//") || !target.starts_with('/')) && target != "*" {
        return None;
    }
    (!target.is_empty()).then_some(target)
}

fn authority(value: &str) -> Option<&str> {
    (!value.is_empty()
        && value.len() <= 253
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b':' | b'[' | b']')
        }))
    .then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn omits_sensitive_url_components_and_never_uses_headers_as_payload() {
        let request = b"GET /reports/item?token=example#part HTTP/1.1\r\nHost: example.invalid\r\nCookie: session=fixture\r\nAuthorization: Basic fixture\r\nContent-Length: 4\r\n\r\nbody";
        let result = from_request(request);
        assert_eq!(
            result.map(|value| (value.method, value.uri, value.host)),
            Some(("GET", "/reports/item", Some("example.invalid")))
        );
        assert!(safe_target("https://analyst:example@example.invalid/path").is_none());
        assert!(from_request(&request[..request.len() - 1]).is_none());
    }
}
