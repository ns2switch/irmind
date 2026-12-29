use std::fmt;
use std::io::{self, Read};

pub(crate) const MAX_FRAME: usize = 1024 * 1024;
pub(crate) const MAX_OPTIONS: u32 = 256;
pub(crate) const SECTION: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureFormat {
    Pcap,
    PcapNg,
}

impl CaptureFormat {
    pub fn detect(prefix: &[u8]) -> Option<Self> {
        match prefix.first_chunk::<4>()? {
            &SECTION => Some(Self::PcapNg),
            magic => Classic::magic(*magic).map(|_| Self::Pcap),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureLimit {
    FrameLength,
    Interfaces,
    Options,
    PacketCount,
    ControlBlockCount,
    Offset,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureError {
    InvalidHeader,
    InvalidFraming,
    Limit(CaptureLimit),
    Read(io::ErrorKind),
}

impl fmt::Display for CaptureError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidHeader => "The capture header is invalid.",
            Self::InvalidFraming => "A capture record has invalid framing.",
            Self::Limit(CaptureLimit::PacketCount) => {
                "The capture exceeds 10,000,000 packets. Use editcap -c 10000000 to split it into derivatives and ingest the parts. The original capture is unchanged."
            }
            Self::Limit(CaptureLimit::FrameLength) => {
                "A capture packet, snapshot length or block exceeds the size limit."
            }
            Self::Limit(CaptureLimit::Interfaces) => "A capture section has too many interfaces.",
            Self::Limit(CaptureLimit::Options) => "A capture block has too many options.",
            Self::Limit(CaptureLimit::ControlBlockCount) => "The capture has too many control blocks.",
            Self::Limit(CaptureLimit::Offset) => "The capture exceeds the byte offset limit.",
            Self::Read(_) => "The capture could not be read.",
        })
    }
}

impl std::error::Error for CaptureError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ByteOrder {
    Big,
    Little,
}

impl ByteOrder {
    pub(crate) fn section(magic: [u8; 4]) -> Result<Self, CaptureError> {
        match magic {
            [0x1a, 0x2b, 0x3c, 0x4d] => Ok(Self::Big),
            [0x4d, 0x3c, 0x2b, 0x1a] => Ok(Self::Little),
            _ => Err(CaptureError::InvalidFraming),
        }
    }

    pub(crate) fn u16(self, bytes: &[u8]) -> Result<u16, CaptureError> {
        let bytes = field(bytes)?;
        Ok(match self {
            Self::Big => u16::from_be_bytes(bytes),
            Self::Little => u16::from_le_bytes(bytes),
        })
    }

    pub(crate) fn u32(self, bytes: &[u8]) -> Result<u32, CaptureError> {
        let bytes = field(bytes)?;
        Ok(match self {
            Self::Big => u32::from_be_bytes(bytes),
            Self::Little => u32::from_le_bytes(bytes),
        })
    }

    pub(crate) fn i64(self, bytes: &[u8]) -> Result<i64, CaptureError> {
        let bytes = field(bytes)?;
        Ok(match self {
            Self::Big => i64::from_be_bytes(bytes),
            Self::Little => i64::from_le_bytes(bytes),
        })
    }
}

pub(crate) fn field<const N: usize>(bytes: &[u8]) -> Result<[u8; N], CaptureError> {
    bytes
        .first_chunk::<N>()
        .copied()
        .ok_or(CaptureError::InvalidFraming)
}

#[derive(Clone, Copy)]
pub(crate) struct Classic {
    pub(crate) endian: ByteOrder,
    pub(crate) digits: u8,
    pub(crate) snaplen: u32,
    pub(crate) link_type: u16,
}

impl Classic {
    fn magic(magic: [u8; 4]) -> Option<(ByteOrder, u8)> {
        match magic {
            [0xd4, 0xc3, 0xb2, 0xa1] => Some((ByteOrder::Little, 6)),
            [0xa1, 0xb2, 0xc3, 0xd4] => Some((ByteOrder::Big, 6)),
            [0x4d, 0x3c, 0xb2, 0xa1] => Some((ByteOrder::Little, 9)),
            [0xa1, 0xb2, 0x3c, 0x4d] => Some((ByteOrder::Big, 9)),
            _ => None,
        }
    }

    pub(crate) fn header(magic: [u8; 4], header: &[u8; 20]) -> Result<Self, CaptureError> {
        let (endian, digits) = Self::magic(magic).ok_or(CaptureError::InvalidHeader)?;
        if endian.u16(header)? != 2 || endian.u16(&header[2..])? != 4 {
            return Err(CaptureError::InvalidHeader);
        }
        let snaplen = endian.u32(&header[12..])?;
        if snaplen == 0 {
            return Err(CaptureError::InvalidHeader);
        }
        check_size(snaplen)?;
        let link = endian.u32(&header[16..])?;
        if link & 0x0bff_0000 != 0 {
            return Err(CaptureError::InvalidHeader);
        }
        // The remaining upper bits describe FCS information.
        let link_type = u16::try_from(link & 0xffff).map_err(|_| CaptureError::InvalidHeader)?;
        Ok(Self {
            endian,
            digits,
            snaplen,
            link_type,
        })
    }
}

pub(crate) fn check_size(length: u32) -> Result<usize, CaptureError> {
    let length =
        usize::try_from(length).map_err(|_| CaptureError::Limit(CaptureLimit::FrameLength))?;
    if length > MAX_FRAME {
        return Err(CaptureError::Limit(CaptureLimit::FrameLength));
    }
    Ok(length)
}

pub(crate) fn resize_frame(frame: &mut Vec<u8>, length: usize) {
    // All callers have already enforced the frame budget. Grow geometrically
    // without letting the grow step exceed that budget.
    if frame.capacity() < length {
        frame.reserve_exact(length.next_power_of_two() - frame.len());
    }
    frame.resize(length, 0);
}

pub(crate) struct Input<R> {
    pub(crate) reader: R,
    pub(crate) offset: u64,
}

impl<R: Read> Input<R> {
    pub(crate) fn fill(&mut self, buf: &mut [u8]) -> Result<usize, CaptureError> {
        let mut read = 0;
        while read < buf.len() {
            match self.reader.read(&mut buf[read..]) {
                Ok(0) => break,
                Ok(n) => {
                    // Defend the slice arithmetic even if a custom Read implementation
                    // returns a length inconsistent with the buffer it received.
                    if n > buf.len() - read {
                        return Err(CaptureError::Read(io::ErrorKind::InvalidData));
                    }
                    read += n;
                    let n =
                        u64::try_from(n).map_err(|_| CaptureError::Limit(CaptureLimit::Offset))?;
                    self.offset = self
                        .offset
                        .checked_add(n)
                        .ok_or(CaptureError::Limit(CaptureLimit::Offset))?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(CaptureError::Read(error.kind())),
            }
        }
        Ok(read)
    }

    pub(crate) fn skip(&mut self, mut count: usize) -> Result<bool, CaptureError> {
        let mut chunk = [0; 8192];
        while count != 0 {
            let len = count.min(chunk.len());
            if self.fill(&mut chunk[..len])? != len {
                return Ok(false);
            }
            count -= len;
        }
        Ok(true)
    }
}

pub(crate) fn align4(length: usize) -> Result<usize, CaptureError> {
    Ok(length.checked_add(3).ok_or(CaptureError::InvalidFraming)? & !3)
}

pub(crate) fn options(
    mut bytes: &[u8],
    endian: ByteOrder,
    mut take: impl FnMut(u16, &[u8]) -> Result<(), CaptureError>,
) -> Result<(), CaptureError> {
    let mut count = 0;
    while !bytes.is_empty() {
        let [kind_a, kind_b, len_a, len_b] = field(bytes)?;
        let kind = endian.u16(&[kind_a, kind_b])?;
        let length = usize::from(endian.u16(&[len_a, len_b])?);
        bytes = &bytes[4..];
        if kind == 0 {
            return if length == 0 && bytes.is_empty() {
                Ok(())
            } else {
                Err(CaptureError::InvalidFraming)
            };
        }
        count += 1;
        if count > MAX_OPTIONS {
            return Err(CaptureError::Limit(CaptureLimit::Options));
        }
        let value = bytes.get(..length).ok_or(CaptureError::InvalidFraming)?;
        take(kind, value)?;
        bytes = bytes
            .get(align4(length)?..)
            .ok_or(CaptureError::InvalidFraming)?;
    }
    Ok(())
}
