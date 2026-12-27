//! AccessoryPacket framing (mirrors the packet layer used by both the stock
//! PC client and phone app): big-endian header, seq-numbered DATA/ACK/NAK.

use crate::Result;
use std::collections::VecDeque;

pub const START_TAG: u16 = 0xFBFC;
pub const END_TAG: u16 = 0xFDFA;
pub const PAD_END_TAG: u16 = 0xFEDD;
pub const HEADER_LEN: usize = 16;
pub const TYPE_DATA: u16 = 1;
pub const TYPE_ACK: u16 = 2;
pub const TYPE_NAK: u16 = 4;
/// Receiver buffer size used by the phone app.
pub const MAX_PACKET: usize = 307_272;

#[derive(Debug, Clone, PartialEq)]
pub struct Packet {
    pub typ: u16,
    pub seq: u32,
    pub data: Vec<u8>,
}

pub fn next_seq(seq: u32) -> u32 {
    if seq >= i32::MAX as u32 {
        1
    } else {
        seq + 1
    }
}

pub fn build_packet(data: &[u8], typ: u16, seq: u32) -> Vec<u8> {
    let mut total = data.len() + 18;
    let has_padding = if total % 512 == 0 {
        total += 2;
        1u16
    } else {
        0u16
    };
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&START_TAG.to_be_bytes());
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(&has_padding.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&END_TAG.to_be_bytes());
    if has_padding == 1 {
        out.extend_from_slice(&PAD_END_TAG.to_be_bytes());
    }
    debug_assert_eq!(out.len(), total);
    out
}

/// Incremental parser for the USB bulk stream (reads may split/coalesce packets).
#[derive(Default)]
pub struct StreamParser {
    buf: Vec<u8>,
    queue: VecDeque<Packet>,
}

impl StreamParser {
    pub fn feed(&mut self, chunk: &[u8]) -> Result<()> {
        self.buf.extend_from_slice(chunk);
        loop {
            if self.buf.len() < 12 {
                return Ok(());
            }
            let start = u16::from_be_bytes([self.buf[0], self.buf[1]]);
            if start != START_TAG {
                return Err(format!("bad packet start tag 0x{start:04x}").into());
            }
            let total = u32::from_be_bytes([self.buf[8], self.buf[9], self.buf[10], self.buf[11]]) as usize;
            if !(18..=MAX_PACKET).contains(&total) {
                return Err(format!("bad packet total size {total}").into());
            }
            if self.buf.len() < total {
                return Ok(());
            }
            let raw: Vec<u8> = self.buf.drain(..total).collect();
            self.queue.push_back(parse_packet(&raw)?);
        }
    }

    pub fn next_packet(&mut self) -> Option<Packet> {
        self.queue.pop_front()
    }
}

pub fn parse_packet(raw: &[u8]) -> Result<Packet> {
    if raw.len() < 18 {
        return Err("packet too short".into());
    }
    let start = u16::from_be_bytes([raw[0], raw[1]]);
    if start != START_TAG {
        return Err(format!("bad start tag 0x{start:04x}").into());
    }
    let typ = u16::from_be_bytes([raw[2], raw[3]]);
    let seq = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let total = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let has_padding = u16::from_be_bytes([raw[12], raw[13]]);
    if total != raw.len() {
        return Err(format!("total {total} != buffer {}", raw.len()).into());
    }
    let data_len = total - 18 - if has_padding != 0 { 2 } else { 0 };
    let end_tag = u16::from_be_bytes([raw[16 + data_len], raw[17 + data_len]]);
    if end_tag != END_TAG {
        return Err(format!("bad end tag 0x{end_tag:04x}").into());
    }
    Ok(Packet {
        typ,
        seq,
        data: raw[HEADER_LEN..HEADER_LEN + data_len].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_seq_wraps_at_i32_max_to_one() {
        assert_eq!(next_seq(1), 2);
        assert_eq!(next_seq(i32::MAX as u32 - 1), i32::MAX as u32);
        assert_eq!(next_seq(i32::MAX as u32), 1);
        assert_eq!(next_seq(0), 1);
    }

    #[test]
    fn roundtrip() {
        let pkt = build_packet(b"hello", TYPE_DATA, 7);
        let p = parse_packet(&pkt).unwrap();
        assert_eq!(p.typ, TYPE_DATA);
        assert_eq!(p.seq, 7);
        assert_eq!(p.data, b"hello");
    }

    #[test]
    fn padding_when_total_is_512_multiple() {
        // 494 payload bytes + 18 header/end = 512 -> must pad to 514.
        let data = vec![0xABu8; 494];
        let pkt = build_packet(&data, TYPE_DATA, 1);
        assert_eq!(pkt.len(), 514);
        assert_eq!(parse_packet(&pkt).unwrap().data, data);
    }

    #[test]
    fn parser_handles_split_and_coalesced() {
        let a = build_packet(b"one", TYPE_DATA, 1);
        let b = build_packet(b"two", TYPE_DATA, 2);
        let mut parser = StreamParser::default();
        parser.feed(&a[..3]).unwrap();
        assert!(parser.next_packet().is_none());
        let mut rest = a[3..].to_vec();
        rest.extend_from_slice(&b);
        parser.feed(&rest).unwrap();
        assert_eq!(parser.next_packet().unwrap().data, b"one");
        assert_eq!(parser.next_packet().unwrap().data, b"two");
    }

    #[test]
    fn rejects_bad_tags() {
        let mut pkt = build_packet(b"x", TYPE_DATA, 1);
        pkt[0] = 0;
        assert!(parse_packet(&pkt).is_err());
    }
}
