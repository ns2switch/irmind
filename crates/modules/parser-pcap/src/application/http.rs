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
    let bytes = &bytes[..bytes.len().min(MAX_INSPECTED_BYTES)];
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    let request_headers = std::str::from_utf8(&bytes[..end]).ok()?;
    let mut lines = request_headers.split("\r\n");
    let mut request = lines.next()?.split(' ');
    let method = request.next()?;
    let uri = request.next()?;
    if method.is_empty()
        || method.len() > 32
        || !method.bytes().all(|c| c.is_ascii_uppercase())
        || uri.len() > MAX_URI
        || visible_ascii(uri.as_bytes()).is_none()
        || !matches!(request.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        || request.next().is_some()
    {
        return None;
    }
    let mut host = None;
    for header in lines {
        let (name, value) = header.split_once(':')?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return None;
        }
        if name.eq_ignore_ascii_case("host") {
            if host.is_some() {
                return None;
            }
            let value = value.trim_matches([' ', '\t']);
            if value.len() > 253 {
                return None;
            }
            host = Some(visible_ascii(value.as_bytes())?);
        }
    }
    Some(HttpRequest { method, uri, host })
}
