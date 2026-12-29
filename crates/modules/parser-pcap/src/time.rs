use crate::framing::{ByteOrder, CaptureError};

const NANOS_PER_SECOND: i128 = 1_000_000_000;
// Restrict the projection to the four-digit years supported by the time index.
const MIN_SECONDS: i128 = -62_135_596_800;
const MAX_SECONDS_EXCLUSIVE: i128 = 253_402_300_800;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockScale {
    Decimal(u8),
    Binary(u8),
}

impl ClockScale {
    fn denominator(self) -> Option<i128> {
        match self {
            Self::Decimal(n) => 10_i128.checked_pow(u32::from(n)),
            Self::Binary(n) if n < 127 => Some(1_i128 << n),
            Self::Binary(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureTime {
    Absent,
    Invalid {
        ticks: u64,
        scale: ClockScale,
        offset_seconds: i64,
    },
    Observed {
        ticks: u64,
        scale: ClockScale,
        offset_seconds: i64,
        unix_ns: i128,
    },
}

impl CaptureTime {
    pub fn unix_ns(self) -> Option<i128> {
        match self {
            Self::Observed { unix_ns, .. } => Some(unix_ns),
            Self::Absent | Self::Invalid { .. } => None,
        }
    }

    pub(crate) fn classic(seconds: u32, fraction: u32, digits: u8) -> Self {
        let scale = ClockScale::Decimal(digits);
        let factor = 10_u64.pow(u32::from(digits));
        if u64::from(fraction) >= factor {
            return Self::Invalid {
                ticks: u64::from(fraction),
                scale,
                offset_seconds: i64::from(seconds),
            };
        }
        Clock {
            scale,
            offset_seconds: 0,
        }
        .time(u64::from(seconds) * factor + u64::from(fraction))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Clock {
    scale: ClockScale,
    offset_seconds: i64,
}

impl Default for Clock {
    fn default() -> Self {
        Self {
            scale: ClockScale::Decimal(6),
            offset_seconds: 0,
        }
    }
}

impl Clock {
    pub(crate) fn time(self, ticks: u64) -> CaptureTime {
        let Self {
            scale,
            offset_seconds,
        } = self;
        if let Some(denominator) = scale.denominator() {
            let unix_ns = i128::from(offset_seconds) * NANOS_PER_SECOND
                + i128::from(ticks) * NANOS_PER_SECOND / denominator;
            let seconds = unix_ns.div_euclid(NANOS_PER_SECOND);
            if (MIN_SECONDS..MAX_SECONDS_EXCLUSIVE).contains(&seconds) {
                return CaptureTime::Observed {
                    ticks,
                    scale,
                    offset_seconds,
                    unix_ns,
                };
            }
        }
        CaptureTime::Invalid {
            ticks,
            scale,
            offset_seconds,
        }
    }

    pub(crate) fn from_options(bytes: &[u8], endian: ByteOrder) -> Result<Self, CaptureError> {
        let mut clock = Self::default();
        let mut resolution_seen = false;
        let mut offset_seen = false;
        crate::framing::options(bytes, endian, |kind, value| {
            match (kind, value) {
                (9, [resolution]) if !resolution_seen => {
                    resolution_seen = true;
                    clock.scale = if resolution & 0x80 == 0 {
                        ClockScale::Decimal(*resolution)
                    } else {
                        ClockScale::Binary(resolution & 0x7f)
                    };
                }
                (14, [_, _, _, _, _, _, _, _]) if !offset_seen => {
                    offset_seen = true;
                    clock.offset_seconds = endian.i64(value)?;
                }
                (9 | 14, _) => return Err(CaptureError::InvalidFraming),
                _ => {}
            }
            Ok(())
        })?;
        Ok(clock)
    }
}
