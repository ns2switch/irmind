use std::net::IpAddr;

use irmind_domain::network_summary::{Cidr, parse_ranges};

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
        parse_ranges(text).map(Self)
    }

    pub(super) fn labels(&self) -> impl Iterator<Item = String> + '_ {
        self.0.iter().copied().map(Cidr::label)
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
