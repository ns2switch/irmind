use super::{visible_ascii, word};

const MAX_INSPECTED_BYTES: usize = 16 * 1024;
const MAX_EXTENSIONS: usize = 64;
const MAX_ALPN: usize = 8;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsClientHello<'a> {
    pub sni: Option<&'a str>,
    pub alpn: Vec<&'a str>,
}

pub(super) fn client_hello(data: &[u8]) -> Option<TlsClientHello<'_>> {
    let data = &data[..data.len().min(MAX_INSPECTED_BYTES)];
    let &[22, 3, 0..=4, _, _] = data.first_chunk::<5>()? else {
        return None;
    };
    let record = section(data.get(3..)?)?;
    let &[1, high, mid, low] = record.first_chunk::<4>()? else {
        return None;
    };
    let size = usize::try_from(u32::from_be_bytes([0, high, mid, low])).ok()?;
    let hello = record.get(4..4 + size)?;
    if *hello.first()? != 3 {
        return None;
    }
    // Legacy version, random and session ID precede the cipher suites.
    let mut remaining = skip_u8_section(hello.get(34..)?)?;
    let suites = section(remaining)?;
    if suites.is_empty() || suites.len() % 2 != 0 {
        return None;
    }
    remaining = skip_u8_section(remaining.get(2 + suites.len()..)?)?;
    let mut metadata = TlsClientHello {
        sni: None,
        alpn: Vec::new(),
    };
    if remaining.is_empty() {
        return Some(metadata);
    }
    let mut extensions = section(remaining)?;
    if extensions.len() + 2 != remaining.len() {
        return None;
    }
    let mut alpn_seen = false;
    let mut sni_seen = false;
    for _ in 0..MAX_EXTENSIONS {
        if extensions.is_empty() {
            return Some(metadata);
        }
        let kind = word(extensions, 0)?;
        let content = section(extensions.get(2..)?)?;
        match kind {
            0 if !sni_seen => {
                metadata.sni = Some(server_name(content)?);
                sni_seen = true;
            }
            16 if !alpn_seen => {
                metadata.alpn = alpn(content)?;
                alpn_seen = true;
            }
            0 | 16 => return None,
            _ => {}
        }
        extensions = extensions.get(4 + content.len()..)?;
    }
    extensions.is_empty().then_some(metadata)
}

fn section(bytes: &[u8]) -> Option<&[u8]> {
    let len = usize::from(word(bytes, 0)?);
    bytes.get(2..2 + len)
}

fn skip_u8_section(bytes: &[u8]) -> Option<&[u8]> {
    bytes.get(1 + usize::from(*bytes.first()?)..)
}

fn server_name(bytes: &[u8]) -> Option<&str> {
    let mut list = section(bytes)?;
    if list.len() + 2 != bytes.len() {
        return None;
    }
    let mut server = None;
    while let Some(&kind) = list.first() {
        let entry = section(list.get(1..)?)?;
        if kind == 0 {
            if server.is_some() || entry.len() > 253 {
                return None;
            }
            server = Some(visible_ascii(entry)?);
        }
        list = list.get(3 + entry.len()..)?;
    }
    server
}

fn alpn(bytes: &[u8]) -> Option<Vec<&str>> {
    let mut list = section(bytes)?;
    if list.is_empty() || list.len() + 2 != bytes.len() {
        return None;
    }
    let mut protocols = Vec::new();
    while let Some(&size) = list.first() {
        let end = usize::from(size) + 1;
        let protocol = visible_ascii(list.get(1..end)?)?;
        if protocols.len() < MAX_ALPN {
            protocols.push(protocol);
        }
        list = list.get(end..)?;
    }
    Some(protocols)
}
