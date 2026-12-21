//! Reliable packet session over a byte transport: stop-and-wait DATA with
//! ACK/NAK retransmit (compatible with the phone's queued sender), ordered
//! reassembly of peer DATA, and JSON message framing on the byte stream.

use crate::packet::*;
use crate::Result;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

pub trait Transport: Send {
    fn write_all(&mut self, data: &[u8]) -> Result<()>;
    /// Returns bytes read; Err with kind TimedOut on timeout.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize>;
}

pub struct ReliableSession<T: Transport> {
    pub transport: T,
    pub packet_size: usize,
    pub timeout: Duration,
    next_send_seq: u32,
    expected_seq: u32,
    parser: StreamParser,
    reorder: BTreeMap<u32, Vec<u8>>,
    stream_buf: Vec<u8>,
    last_ack: Option<u32>,
    last_nak: Option<u32>,
}

impl<T: Transport> ReliableSession<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            packet_size: 32767,
            timeout: Duration::from_secs(5),
            next_send_seq: 1,
            expected_seq: 1,
            parser: StreamParser::default(),
            reorder: BTreeMap::new(),
            stream_buf: Vec::new(),
            last_ack: None,
            last_nak: None,
        }
    }

    fn timed_out() -> Box<dyn std::error::Error + Send + Sync> {
        Box::new(io::Error::new(io::ErrorKind::TimedOut, "packet timeout"))
    }

    pub fn send_packet_once(&mut self, data: &[u8], typ: u16, seq: u32) -> Result<()> {
        self.transport.write_all(&build_packet(data, typ, seq))
    }

    fn read_one_packet(&mut self) -> Result<Packet> {
        loop {
            if let Some(p) = self.parser.next_packet() {
                return Ok(p);
            }
            let mut buf = vec![0u8; 65536];
            let n = self.transport.read(&mut buf)?;
            if n == 0 {
                return Err(Self::timed_out());
            }
            self.parser.feed(&buf[..n])?;
        }
    }

    /// Read and route one packet: ACK/NAK recorded, DATA ACKed and queued in-order.
    fn pump_one(&mut self) -> Result<()> {
        let pkt = self.read_one_packet()?;
        match pkt.typ {
            TYPE_ACK => self.last_ack = Some(pkt.seq),
            TYPE_NAK => self.last_nak = Some(pkt.seq),
            TYPE_DATA => {
                let seq = pkt.seq;
                if seq >= self.expected_seq && !self.reorder.contains_key(&seq) {
                    self.reorder.insert(seq, pkt.data);
                }
                // ACK even duplicates (peer may have missed our first ACK).
                self.send_packet_once(&[], TYPE_ACK, seq)?;
                while let Some(data) = self.reorder.remove(&self.expected_seq) {
                    self.stream_buf.extend_from_slice(&data);
                    self.expected_seq = next_seq(self.expected_seq);
                }
            }
            other => return Err(format!("unknown packet type {other}").into()),
        }
        Ok(())
    }

    pub fn send_message(&mut self, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(self.packet_size.max(1)) {
            let seq = self.next_send_seq;
            let mut attempts = 0;
            'wait_ack: loop {
                attempts += 1;
                if attempts > 5 {
                    return Err(format!("no ACK for seq {seq} after retries").into());
                }
                self.send_packet_once(chunk, TYPE_DATA, seq)?;
                self.last_ack = None;
                self.last_nak = None;
                loop {
                    match self.pump_one() {
                        Ok(()) => {
                            if self.last_ack == Some(seq) {
                                break 'wait_ack;
                            }
                            if self.last_nak == Some(seq) {
                                break; // resend
                            }
                        }
                        Err(e) if e.downcast_ref::<io::Error>().map(|io| io.kind()) == Some(io::ErrorKind::TimedOut) => break, // resend
                        Err(e) => return Err(e),
                    }
                }
            }
            self.next_send_seq = next_seq(seq);
        }
        Ok(())
    }

    /// Receive one JSON value from the byte stream (handles split/coalesced JSON).
    pub fn recv_json(&mut self) -> Result<Value> {
        loop {
            let mut de = serde_json::Deserializer::from_slice(&self.stream_buf).into_iter::<Value>();
            match de.next() {
                Some(Ok(value)) => {
                    let offset = de.byte_offset();
                    self.stream_buf.drain(..offset);
                    return Ok(value);
                }
                Some(Err(e)) if e.is_eof() => {}
                Some(Err(e)) => return Err(Box::new(e)),
                None => {}
            }
            self.pump_one()?;
        }
    }

    /// Single raw packet (negotiation uses seq 0, before the session starts).
    pub fn recv_single_packet(&mut self) -> Result<Packet> {
        self.read_one_packet()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct FakeTransport {
        inbound: VecDeque<Vec<u8>>,
        written: Vec<u8>,
    }

    impl FakeTransport {
        fn new(chunks: Vec<Vec<u8>>) -> Self {
            Self {
                inbound: chunks.into(),
                written: Vec::new(),
            }
        }
        fn scripted(packets: Vec<Vec<u8>>) -> Self {
            Self::new(packets)
        }
    }

    impl Transport for FakeTransport {
        fn write_all(&mut self, data: &[u8]) -> Result<()> {
            self.written.extend_from_slice(data);
            Ok(())
        }
        fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            match self.inbound.pop_front() {
                Some(chunk) => {
                    let n = chunk.len().min(buf.len());
                    buf[..n].copy_from_slice(&chunk[..n]);
                    Ok(n)
                }
                None => Err(Box::new(io::Error::new(io::ErrorKind::TimedOut, "empty fake"))),
            }
        }
    }

    #[test]
    fn send_waits_for_ack() {
        let ack = build_packet(&[], TYPE_ACK, 1);
        let mut s = ReliableSession::new(FakeTransport::scripted(vec![ack]));
        s.send_message(b"hello").unwrap();
        let sent = parse_packet(&s.transport.written).unwrap();
        assert_eq!(sent.typ, TYPE_DATA);
        assert_eq!(sent.seq, 1);
        assert_eq!(sent.data, b"hello");
    }

    #[test]
    fn recv_json_acks_data() {
        let reply = br#"{"command":"check_version","code":1,"version":"377502130"}"#;
        let data_pkt = build_packet(reply, TYPE_DATA, 1);
        let mut s = ReliableSession::new(FakeTransport::scripted(vec![data_pkt]));
        let v = s.recv_json().unwrap();
        assert_eq!(v["version"], "377502130");
        let ack = parse_packet(&s.transport.written).unwrap();
        assert_eq!(ack.typ, TYPE_ACK);
        assert_eq!(ack.seq, 1);
    }
}
