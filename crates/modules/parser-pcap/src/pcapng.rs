use std::io::Read;

use crate::capture::{CaptureStats, FramedPacket, MAX_CONTROL_BLOCKS, NextPacket};
use crate::framing::{
    ByteOrder, CaptureError, CaptureLimit, Input, SECTION, align4, check_size, field, options,
    resize_frame,
};
use crate::time::{CaptureTime, Clock};

const MAX_INTERFACES: usize = 256;

#[derive(Clone, Copy)]
struct Interface {
    link_type: u16,
    snaplen: u32,
    clock: Clock,
}

pub(crate) struct Section {
    order: ByteOrder,
    interfaces: Vec<Interface>,
    number: u32,
    end: Option<u64>,
}

#[derive(Clone, Copy)]
struct Block {
    order: ByteOrder,
    length: u32,
    minimum: usize,
}

impl Block {
    fn length(self) -> Result<usize, CaptureError> {
        let length = check_size(self.length)?;
        if length < self.minimum || length % 4 != 0 {
            return Err(CaptureError::InvalidFraming);
        }
        Ok(length)
    }

    fn read_tail(
        self,
        input: &mut Input<impl Read>,
        used: usize,
        frame: &mut Vec<u8>,
        retain: bool,
    ) -> Result<bool, CaptureError> {
        let body = self.length()? - used - 4;
        if retain {
            resize_frame(frame, body);
            if input.fill(frame)? != body {
                return Ok(false);
            }
        } else if !input.skip(body)? {
            return Ok(false);
        }
        let mut trailer = [0; 4];
        if input.fill(&mut trailer)? != trailer.len() {
            return Ok(false);
        }
        if self.order.u32(&trailer)? != self.length {
            return Err(CaptureError::InvalidFraming);
        }
        Ok(true)
    }
}

impl Section {
    pub(crate) fn first(
        input: &mut Input<impl Read>,
        frame: &mut Vec<u8>,
    ) -> Result<Self, CaptureError> {
        let mut length = [0; 4];
        if input.fill(&mut length)? != length.len() {
            return Err(CaptureError::InvalidHeader);
        }
        match Self::read(input, &length, frame, 0) {
            Ok(Some(section)) => Ok(section),
            Ok(None) | Err(CaptureError::InvalidFraming) => Err(CaptureError::InvalidHeader),
            Err(error) => Err(error),
        }
    }

    fn read(
        input: &mut Input<impl Read>,
        length: &[u8],
        frame: &mut Vec<u8>,
        number: u32,
    ) -> Result<Option<Self>, CaptureError> {
        let mut magic = [0; 4];
        if input.fill(&mut magic)? != magic.len() {
            return Ok(None);
        }
        let order = ByteOrder::section(magic)?;
        let block = Block {
            order,
            length: order.u32(length)?,
            minimum: 28,
        };
        if !block.read_tail(input, 12, frame, true)? {
            return Ok(None);
        }
        if order.u16(frame)? != 1 || !matches!(order.u16(&frame[2..])?, 0 | 2) {
            return Err(CaptureError::InvalidFraming);
        }
        let length = order.i64(&frame[4..])?;
        let end = match length {
            -1 => None,
            n if n >= 0 && n % 4 == 0 => {
                let length = u64::try_from(n).map_err(|_| CaptureError::InvalidFraming)?;
                Some(
                    input
                        .offset
                        .checked_add(length)
                        .ok_or(CaptureError::Limit(CaptureLimit::Offset))?,
                )
            }
            _ => return Err(CaptureError::InvalidFraming),
        };
        options(&frame[12..], order, |_, _| Ok(()))?;
        Ok(Some(Self {
            order,
            interfaces: Vec::new(),
            number,
            end,
        }))
    }

    pub(crate) fn next(
        &mut self,
        input: &mut Input<impl Read>,
        frame: &mut Vec<u8>,
        stats: &mut CaptureStats,
    ) -> Result<NextPacket, CaptureError> {
        loop {
            let offset = input.offset;
            let mut prefix = [0; 8];
            match input.fill(&mut prefix)? {
                0 => return Ok(NextPacket::End),
                8 => {}
                _ => return Ok(NextPacket::Incomplete),
            }
            let magic = field(&prefix)?;
            if magic == SECTION {
                if self.end.is_some_and(|end| offset != end) {
                    return Err(CaptureError::InvalidFraming);
                }
                let Some(section) = Self::read(input, &prefix[4..], frame, self.number + 1)? else {
                    return Ok(NextPacket::Incomplete);
                };
                count_control(stats, false)?;
                *self = section;
                continue;
            }

            let kind = self.order.u32(&prefix)?;
            let minimum = match kind {
                1 => 20, // IDB
                3 => 16, // SPB
                6 => 32, // EPB
                _ => 12,
            };
            let block = Block {
                order: self.order,
                length: self.order.u32(&prefix[4..])?,
                minimum,
            };
            let block_end = offset
                .checked_add(u64::from(block.length))
                .ok_or(CaptureError::Limit(CaptureLimit::Offset))?;
            if self.end.is_some_and(|end| block_end > end) {
                return Err(CaptureError::InvalidFraming);
            }
            if !block.read_tail(input, 8, frame, matches!(kind, 1 | 3 | 6))? {
                return Ok(NextPacket::Incomplete);
            }
            match kind {
                1 => {
                    self.add_interface(frame)?;
                    count_control(stats, false)?;
                }
                3 | 6 => return self.packet(kind, frame, offset).map(NextPacket::Packet),
                _ => count_control(stats, true)?,
            }
        }
    }

    fn add_interface(&mut self, frame: &[u8]) -> Result<(), CaptureError> {
        if self.interfaces.len() == MAX_INTERFACES {
            return Err(CaptureError::Limit(CaptureLimit::Interfaces));
        }
        let snaplen = self.order.u32(&frame[4..])?;
        check_size(snaplen)?;
        self.interfaces.push(Interface {
            link_type: self.order.u16(frame)?,
            snaplen,
            clock: Clock::from_options(&frame[8..], self.order)?,
        });
        Ok(())
    }

    fn packet(&self, kind: u32, frame: &[u8], offset: u64) -> Result<FramedPacket, CaptureError> {
        let order = self.order;
        let simple = kind == 3;
        let interface = if simple { 0 } else { order.u32(frame)? };
        let iface = usize::try_from(interface)
            .ok()
            .and_then(|id| self.interfaces.get(id))
            .ok_or(CaptureError::InvalidFraming)?;
        let original_length = order.u32(if simple { frame } else { &frame[16..] })?;
        let effective_snaplen = if iface.snaplen == 0 {
            original_length
        } else {
            original_length.min(iface.snaplen)
        };
        let captured_length = if simple {
            effective_snaplen
        } else {
            order.u32(&frame[12..])?
        };
        let length = check_size(captured_length)?;
        if captured_length > effective_snaplen {
            return Err(CaptureError::InvalidFraming);
        }
        let data_start = if simple { 4 } else { 20 };
        let data_end = data_start + align4(length)?;
        let trailing = frame.get(data_end..).ok_or(CaptureError::InvalidFraming)?;
        let time = if simple {
            if !trailing.is_empty() {
                return Err(CaptureError::InvalidFraming);
            }
            CaptureTime::Absent
        } else {
            options(trailing, order, |_, _| Ok(()))?;
            let high = u64::from(order.u32(&frame[4..])?);
            let low = u64::from(order.u32(&frame[8..])?);
            iface.clock.time(high << 32 | low)
        };
        Ok(FramedPacket {
            offset,
            section: self.number,
            interface,
            link_type: iface.link_type,
            captured_length,
            original_length,
            byte_order: order,
            time,
            data: data_start..data_start + length,
        })
    }
}

fn count_control(stats: &mut CaptureStats, unknown: bool) -> Result<(), CaptureError> {
    if stats.control_blocks == MAX_CONTROL_BLOCKS {
        return Err(CaptureError::Limit(CaptureLimit::ControlBlockCount));
    }
    stats.control_blocks += 1;
    if unknown {
        stats.unknown_control_blocks += 1;
    }
    Ok(())
}
