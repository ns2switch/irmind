use std::io::Read;
use std::ops::Range;

use crate::framing::{
    ByteOrder, CaptureError, CaptureLimit, Classic, Input, SECTION, check_size, resize_frame,
};
use crate::pcapng::Section;
use crate::time::CaptureTime;

const MAX_PACKETS: u64 = 10_000_000;
pub(crate) const MAX_CONTROL_BLOCKS: u64 = 1_000_000;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CaptureStats {
    pub packets: u64,
    pub control_blocks: u64,
    pub unknown_control_blocks: u64,
    pub incomplete_tail: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketHeader {
    pub index: u64,
    pub offset: u64,
    pub section: u32,
    pub interface: u32,
    pub link_type: u16,
    pub captured_length: u32,
    pub original_length: u32,
    pub byte_order: ByteOrder,
    pub time: CaptureTime,
    pub time_regressed: bool,
}

impl PacketHeader {
    pub fn snapshot_truncated(&self) -> bool {
        self.captured_length < self.original_length
    }
}

pub struct Packet<'a> {
    pub header: PacketHeader,
    // Inspect these bytes locally and retain only the bounded projection.
    pub data: &'a [u8],
}

pub(crate) struct FramedPacket {
    pub(crate) offset: u64,
    pub(crate) section: u32,
    pub(crate) interface: u32,
    pub(crate) link_type: u16,
    pub(crate) captured_length: u32,
    pub(crate) original_length: u32,
    pub(crate) byte_order: ByteOrder,
    pub(crate) time: CaptureTime,
    pub(crate) data: Range<usize>,
}

pub(crate) enum NextPacket {
    Packet(FramedPacket),
    Incomplete,
    End,
}

enum Layout {
    Classic(Classic),
    Ng(Section),
}

pub struct CaptureReader<R> {
    input: Input<R>,
    layout: Layout,
    frame: Vec<u8>,
    stats: CaptureStats,
    last_time: Option<i128>,
    finished: bool,
}

impl<R: Read> CaptureReader<R> {
    pub fn new(reader: R) -> Result<Self, CaptureError> {
        let mut input = Input { reader, offset: 0 };
        let mut magic = [0; 4];
        if input.fill(&mut magic)? != magic.len() {
            return Err(CaptureError::InvalidHeader);
        }
        let mut frame = Vec::new();
        let mut stats = CaptureStats::default();
        let layout = if magic == SECTION {
            let section = Section::first(&mut input, &mut frame)?;
            stats.control_blocks = 1;
            Layout::Ng(section)
        } else {
            let mut fields = [0; 20];
            if input.fill(&mut fields)? != fields.len() {
                return Err(CaptureError::InvalidHeader);
            }
            Layout::Classic(Classic::header(magic, &fields)?)
        };
        Ok(Self {
            input,
            layout,
            frame,
            stats,
            last_time: None,
            finished: false,
        })
    }

    pub const fn bytes_read(&self) -> u64 {
        self.input.offset
    }

    pub fn stats(&self) -> CaptureStats {
        self.stats
    }

    /// Return the next complete packet. A short physical tail is noted in
    /// stats. Structural and I/O errors are terminal for this reader.
    pub fn next_packet(&mut self) -> Result<Option<Packet<'_>>, CaptureError> {
        if self.finished {
            return Ok(None);
        }
        let next = match &mut self.layout {
            Layout::Classic(classic) => classic.next(&mut self.input, &mut self.frame),
            Layout::Ng(section) => section.next(&mut self.input, &mut self.frame, &mut self.stats),
        };
        let packet = match next {
            Ok(NextPacket::Packet(packet)) => packet,
            Ok(NextPacket::Incomplete) => {
                self.stats.incomplete_tail = true;
                self.finished = true;
                return Ok(None);
            }
            Ok(NextPacket::End) => {
                self.finished = true;
                return Ok(None);
            }
            Err(error) => {
                self.finished = true;
                return Err(error);
            }
        };
        let index = self.stats.packets;
        if index == MAX_PACKETS {
            self.finished = true;
            return Err(CaptureError::Limit(CaptureLimit::PacketCount));
        }
        let time_regressed = packet
            .time
            .unix_ns()
            .is_some_and(|time| self.last_time.is_some_and(|last_time| time < last_time));
        self.last_time = packet.time.unix_ns().or(self.last_time);
        self.stats.packets += 1;
        Ok(Some(Packet {
            header: PacketHeader {
                index,
                offset: packet.offset,
                section: packet.section,
                interface: packet.interface,
                link_type: packet.link_type,
                captured_length: packet.captured_length,
                original_length: packet.original_length,
                byte_order: packet.byte_order,
                time: packet.time,
                time_regressed,
            },
            data: &self.frame[packet.data],
        }))
    }
}

impl Classic {
    fn next(
        self,
        input: &mut Input<impl Read>,
        frame: &mut Vec<u8>,
    ) -> Result<NextPacket, CaptureError> {
        let offset = input.offset;
        let mut record = [0; 16];
        match input.fill(&mut record)? {
            0 => return Ok(NextPacket::End),
            16 => {}
            _ => return Ok(NextPacket::Incomplete),
        }
        let captured_length = self.endian.u32(&record[8..])?;
        let original_length = self.endian.u32(&record[12..])?;
        let length = check_size(captured_length)?;
        if captured_length > original_length || captured_length > self.snaplen {
            return Err(CaptureError::InvalidFraming);
        }
        resize_frame(frame, length);
        if input.fill(frame)? != length {
            return Ok(NextPacket::Incomplete);
        }
        let time = CaptureTime::classic(
            self.endian.u32(&record)?,
            self.endian.u32(&record[4..])?,
            self.digits,
        );
        Ok(NextPacket::Packet(FramedPacket {
            offset,
            section: 0,
            interface: 0,
            link_type: self.link_type,
            captured_length,
            original_length,
            byte_order: self.endian,
            time,
            data: 0..length,
        }))
    }
}
