use std::net::{Ipv4Addr, Ipv6Addr};

use super::word;

const MAX_LABEL_HOPS: usize = 16;
const MAX_NAME: usize = 253;
const MAX_QUESTIONS: u16 = 16;
const MAX_RESOURCE_RECORDS: u32 = 64;
const MAX_ANSWERS: usize = 16;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsMessage {
    pub name: String,
    pub question_type: u16,
    pub response: bool,
    pub rcode: u8,
    pub answers: Vec<DnsAnswer>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsAnswer {
    pub name: String,
    pub record_type: u16,
    pub ttl: u32,
    pub value: Option<String>,
}

pub(super) fn from_tcp(data: &[u8]) -> Option<DnsMessage> {
    let len = usize::from(word(data, 0)?);
    from_message(data.get(2..2 + len)?)
}

pub(super) fn from_message(data: &[u8]) -> Option<DnsMessage> {
    let flags = word(data, 2)?;
    let questions = word(data, 4)?;
    let answers = word(data, 6)?;
    let counted = u32::from(answers) + u32::from(word(data, 8)?) + u32::from(word(data, 10)?);
    if flags & 0x0040 != 0
        || !(1..=MAX_QUESTIONS).contains(&questions)
        || counted > MAX_RESOURCE_RECORDS
    {
        return None;
    }
    let mut pos = 12;
    let question = name(data, &mut pos)?;
    let question_type = word(data, pos)?;
    pos += 4;
    for _ in 1..questions {
        name(data, &mut pos)?;
        pos += 4;
    }

    let mut message = DnsMessage {
        name: question,
        question_type,
        response: flags & 0x8000 != 0,
        rcode: (flags & 15).try_into().ok()?,
        answers: Vec::new(),
    };
    for index in 0..counted {
        let owner = name(data, &mut pos)?;
        let record_type = word(data, pos)?;
        let ttl = u32::from_be_bytes(*data.get(pos + 4..)?.first_chunk()?);
        let size = usize::from(word(data, pos + 8)?);
        pos += 10;
        let end = pos + size;
        let bytes = data.get(pos..end)?;
        if index < u32::from(answers) && message.answers.len() < MAX_ANSWERS {
            let value = match record_type {
                1 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).to_string()),
                28 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).to_string()),
                2 | 5 | 12 | 15 => {
                    let mut rdata = pos + 2 * usize::from(record_type == 15);
                    let host = name(data, &mut rdata)?;
                    if rdata != end {
                        return None;
                    }
                    Some(host)
                }
                _ => None, // Keep the type. The unknown RDATA never leaves this parser.
            };
            message.answers.push(DnsAnswer {
                name: owner,
                record_type,
                ttl,
                value,
            });
        }
        pos = end;
    }
    (pos == data.len()).then_some(message)
}

fn name(message: &[u8], pos: &mut usize) -> Option<String> {
    let mut result = String::new();
    let mut cursor = *pos;
    let mut next = None;
    let mut hops = 0;
    loop {
        let size = *message.get(cursor)?;
        match size {
            0 => {
                *pos = next.unwrap_or(cursor + 1);
                if result.is_empty() {
                    result.push('.');
                }
                return Some(result);
            }
            1..=63 => {
                let end = cursor + 1 + usize::from(size);
                let label = message.get(cursor + 1..end)?;
                let valid = label
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
                if !valid || result.len() + usize::from(!result.is_empty()) + label.len() > MAX_NAME
                {
                    return None;
                }
                if !result.is_empty() {
                    result.push('.');
                }
                result.push_str(std::str::from_utf8(label).ok()?);
                cursor = end;
            }
            192..=255 => {
                let target = usize::from(word(message, cursor)? & 0x3fff);
                if target < 12 || target >= cursor || hops == MAX_LABEL_HOPS {
                    return None;
                }
                next.get_or_insert(cursor + 2);
                cursor = target;
                hops += 1;
            }
            _ => return None,
        }
    }
}
