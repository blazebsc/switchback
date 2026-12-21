//! SSM session layer: negotiation handshake + JSON command dispatch.
//! Mirrors the phone's OtgClientCommandHandler / w.java command table.

use crate::packet::*;
use crate::session::{ReliableSession, Transport};
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Negotiation {
    pub acc_ver: u32,
    pub acc_type: u32,
    pub acc_app_ver: String,
    pub acc_support_ver: u32,
    pub acc_device_type: String,
    pub acc_packet_size: u32,
    pub acc_status: String,
    #[serde(default)]
    pub acc_sub_status: Option<String>,
    #[serde(default)]
    pub acc_auth_message: Option<String>,
    #[serde(default)]
    pub acc_hmac: Option<String>,
}

impl Negotiation {
    pub fn ours() -> Self {
        Self {
            acc_ver: 1,
            acc_type: 1,
            acc_app_ver: env!("CARGO_PKG_VERSION").to_string(),
            acc_support_ver: 2,
            // Phone treats only Window/Mac device types as PC connections.
            acc_device_type: "Window".to_string(),
            acc_packet_size: 32767,
            acc_status: "Success".to_string(),
            acc_sub_status: Some("Unknown".to_string()),
            acc_auth_message: None,
            acc_hmac: None,
        }
    }
}

pub struct SsmClient<T: Transport> {
    pub session: ReliableSession<T>,
    next_code: i64,
    pub codec_errors: usize,
}

impl<T: Transport> SsmClient<T> {
    pub fn new(session: ReliableSession<T>) -> Self {
        Self {
            session,
            next_code: 1,
            codec_errors: 0,
        }
    }

    /// Send our negotiation (seq 0 DATA packet) and read the phone's.
    pub fn negotiate(&mut self) -> Result<Negotiation> {
        let ours = Negotiation::ours();
        let bytes = serde_json::to_vec(&ours)?;
        self.session.send_packet_once(&bytes, TYPE_DATA, 0)?;
        let pkt = self.session.recv_single_packet()?;
        if pkt.typ != TYPE_DATA {
            return Err(format!("expected negotiation DATA packet, got type {}", pkt.typ).into());
        }
        let peer: Negotiation = serde_json::from_slice(&pkt.data)?;
        if (512..=1_000_000).contains(&peer.acc_packet_size) {
            self.session.packet_size = peer.acc_packet_size as usize;
        }
        Ok(peer)
    }

    pub fn request(&mut self, command: &str, extra: Value) -> Result<Value> {
        let code = self.next_code;
        self.next_code += 1;
        let mut obj = json!({ "command": command, "code": code });
        if let Value::Object(fields) = extra {
            obj.as_object_mut().unwrap().extend(fields);
        }
        self.session.send_message(&serde_json::to_vec(&obj)?)?;
        let reply = self.session.recv_json()?;
        if reply.get("command").and_then(Value::as_str) != Some(command) {
            self.codec_errors += 1;
        }
        Ok(reply)
    }

    pub fn check_version(&mut self) -> Result<Value> {
        // Phone compares against its own versionCode; 0 = "just tell me yours".
        self.request("check_version", json!({ "version": "0" }))
    }

    pub fn share_dummy(&mut self, dummy: &str) -> Result<Value> {
        self.request("share_dummy", json!({ "dummy_mine": dummy }))
    }

    pub fn check_app_status(&mut self) -> Result<Value> {
        self.request("check_app_status", json!({}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::ReliableSession;
    use std::collections::VecDeque;
    use std::io;

    struct FakeTransport {
        inbound: VecDeque<Vec<u8>>,
        written: Vec<u8>,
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
    fn mock_check_version() {
        let ack = build_packet(&[], TYPE_ACK, 1);
        let reply = build_packet(
            br#"{"command":"check_version","code":1,"version":"377502130","type":"SEP"}"#,
            TYPE_DATA,
            1,
        );
        let transport = FakeTransport {
            inbound: vec![ack, reply].into(),
            written: Vec::new(),
        };
        let mut client = SsmClient::new(ReliableSession::new(transport));
        let v = client.check_version().unwrap();
        assert_eq!(v["version"], "377502130");
        assert_eq!(v["type"], "SEP");
        assert_eq!(client.codec_errors, 0);
    }
}
