use std::net::IpAddr;

const DEFAULT_RANGES: &str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7";
const MAX_RANGES: usize = 32;

#[derive(Clone, Copy)]
struct Cidr {
    network: IpAddr,
    prefix: u32,
}

impl Cidr {
    fn parse(value: &str) -> Option<Self> {
        let (network, prefix) = value.split_once('/')?;
        let network = network.parse().ok()?;
        let prefix: u32 = prefix.parse().ok()?;
        let (value, bits) = bits(network);
        let mask = mask(bits, prefix)?;
        (value & mask == value).then_some(Self { network, prefix })
    }

    fn contains(self, ip: IpAddr) -> bool {
        let (value, width) = bits(ip);
        let (network, network_width) = bits(self.network);
        width == network_width
            && mask(width, self.prefix).is_some_and(|mask| value & mask == network)
    }

    fn is_directed_broadcast(self, ip: IpAddr) -> bool {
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Side {
    Internal,
    External,
    Local,
    Unknown,
}

pub(super) struct InternalNetworks(Vec<Cidr>);

impl InternalNetworks {
    pub(super) fn parse(text: Option<&str>) -> Option<Self> {
        let text = text.unwrap_or(DEFAULT_RANGES);
        let mut ranges = Vec::new();
        for entry in text.split(',') {
            if ranges.len() == MAX_RANGES {
                return None;
            }
            ranges.push(Cidr::parse(entry.trim())?);
        }
        Some(Self(ranges))
    }

    pub(super) fn labels(&self) -> impl Iterator<Item = String> + '_ {
        self.0
            .iter()
            .map(|range| format!("{}/{}", range.network, range.prefix))
    }

    pub(super) fn side(&self, ip: IpAddr) -> Side {
        if ip.is_unspecified() {
            return Side::Unknown;
        }
        let local = ip.is_multicast()
            || ip.is_loopback()
            || match ip {
                IpAddr::V4(ip) => {
                    ip.is_link_local()
                        || ip.is_broadcast()
                        || self
                            .0
                            .iter()
                            .any(|range| range.is_directed_broadcast(ip.into()))
                }
                IpAddr::V6(ip) => ip.is_unicast_link_local(),
            };
        if local {
            return Side::Local;
        }
        if self.0.iter().any(|range| range.contains(ip)) {
            Side::Internal
        } else {
            Side::External
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_local_addresses_and_custom_networks() -> Result<(), Box<dyn std::error::Error>>
    {
        let defaults = InternalNetworks::parse(None).ok_or("invalid default CIDRs")?;
        let specific = InternalNetworks::parse(Some("192.0.2.0/24,2001:db8:1::/48"))
            .ok_or("invalid synthetic CIDRs")?;
        for (addr, left, right) in [
            ("10.0.0.1", Side::Internal, Side::External),
            ("fc01::2", Side::Internal, Side::External),
            ("192.0.2.1", Side::External, Side::Internal),
            ("2001:db8:1::2", Side::External, Side::Internal),
            ("192.0.2.255", Side::External, Side::Local),
            ("169.254.1.1", Side::Local, Side::Local),
            ("fe80::2", Side::Local, Side::Local),
            ("ff02::1", Side::Local, Side::Local),
            ("0.0.0.0", Side::Unknown, Side::Unknown),
        ] {
            let ip = addr.parse()?;
            assert!(defaults.side(ip) == left);
            assert!(specific.side(ip) == right);
        }
        assert!(InternalNetworks::parse(Some("192.0.2.10/24")).is_none());
        assert_eq!(specific.labels().count(), 2);
        Ok(())
    }
}
