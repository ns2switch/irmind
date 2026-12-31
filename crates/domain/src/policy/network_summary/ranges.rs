use std::net::IpAddr;

const DEFAULT_RANGES: &str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7";
const MAX_RANGES: usize = 32;

#[derive(Clone, Copy)]
pub struct Cidr {
    network: IpAddr,
    prefix: u32,
}

impl Cidr {
    pub fn label(self) -> String {
        format!("{}/{}", self.network, self.prefix)
    }

    fn parse(value: &str) -> Option<Self> {
        let (network, prefix) = value.split_once('/')?;
        let network = network.parse().ok()?;
        let prefix: u32 = prefix.parse().ok()?;
        let (value, bits) = bits(network);
        let mask = mask(bits, prefix)?;
        (value & mask == value).then_some(Self { network, prefix })
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        let (value, width) = bits(ip);
        let (network, network_width) = bits(self.network);
        width == network_width
            && mask(width, self.prefix).is_some_and(|mask| value & mask == network)
    }

    pub fn is_directed_broadcast(self, ip: IpAddr) -> bool {
        let IpAddr::V4(ip) = ip else { return false };
        if !self.network.is_ipv4() || self.prefix > 30 || !self.contains(ip.into()) {
            return false;
        }
        let host_bits = 32 - self.prefix;
        let hosts = (1_u64 << host_bits) - 1;
        u64::from(u32::from(ip)) & hosts == hosts
    }
}

fn bits(ip: IpAddr) -> (u128, u32) {
    match ip {
        IpAddr::V4(ip) => (u32::from(ip).into(), 32),
        IpAddr::V6(ip) => (ip.into(), 128),
    }
}

fn mask(width: u32, prefix: u32) -> Option<u128> {
    if prefix > width {
        return None;
    }
    if prefix == 0 {
        return Some(0);
    }
    Some((u128::MAX >> (128 - prefix)) << (width - prefix))
}

pub fn parse_ranges(text: Option<&str>) -> Option<Vec<Cidr>> {
    let text = text.unwrap_or(DEFAULT_RANGES);
    let mut ranges = Vec::new();
    for entry in text.split(',') {
        if ranges.len() == MAX_RANGES {
            return None;
        }
        ranges.push(Cidr::parse(entry.trim())?);
    }
    Some(ranges)
}
