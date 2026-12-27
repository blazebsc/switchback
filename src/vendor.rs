#![allow(clippy::chunks_exact_to_as_chunks)]
//! Samsung MTP vendor-extension channel (ops 0x9501/0x9502/0x9503).
//!
//! Wire format recovered from stock captures + DeviceCenter disassembly:
//! - 0x9503 (control): params = opParams (e.g. [2], [3]); data phase =
//!   272 zero bytes in captured session initiation.
//! - 0x9501 (data): no params; data phase = Base64 text (76-char lines)
//!   of AES-128-CBC(plaintext || NUL, PKCS7) where plaintext is an SSM
//!   JSON command (optionally wrapped in {"header":{tot,cur,off},
//!   "payload":"<inner json>"} for file-transfer commands).
//! - 0x9502 (recv/poll): no params, no data phase in captures (device
//!   response container only); responses with data follow the same
//!   encrypted-Base64 format in the opposite direction.
//!
//! Keys are the obfuscated `Secured` constants in KMBase (XOR 0x5A
//! blobs), hex-decoded: key "imissyouhangeena", IV from MTPSerialIV hex.

use crate::mtp::MtpClient;
use crate::session::Transport;
use crate::Result;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

pub const OP_VENDOR_SEND_DATA: u16 = 0x9501;
pub const OP_VENDOR_RECV: u16 = 0x9502;
pub const OP_VENDOR_SEND_CONTROL: u16 = 0x9503;

const KEY_HEX: &str = "696d697373796f7568616e6765656e61";
const IV_HEX: &str = "26c7d1d26c142de0a3b82f7e8f90860a";

fn key_bytes() -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&KEY_HEX[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn iv_bytes() -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&IV_HEX[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

/// Encrypt one chunk: plaintext || NUL, PKCS7-pad, AES-128-CBC, Base64
/// with 76-char lines and trailing newline (MIME style, LF only).
pub fn encrypt_chunk(plaintext: &[u8]) -> Vec<u8> {
    let mut data = plaintext.to_vec();
    data.push(0);
    let pad = 16 - (data.len() % 16);
    data.extend(std::iter::repeat_n(pad as u8, pad));
    let cipher = Aes128::new((&key_bytes()).into());
    let mut prev = iv_bytes();
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks_exact(16) {
        let mut b = *aes::Block::from_slice(block);
        for (x, y) in b.iter_mut().zip(prev.iter()) {
            *x ^= y;
        }
        cipher.encrypt_block(&mut b);
        prev.copy_from_slice(&b);
        out.extend_from_slice(&b);
    }
    let b64 = B64.encode(&out);
    let mut text = Vec::with_capacity(b64.len() + b64.len() / 76 + 1);
    let bytes = b64.as_bytes();
    for chunk in bytes.chunks(76) {
        text.extend_from_slice(chunk);
        text.push(b'\n');
    }
    text
}

/// Inverse of encrypt_chunk. Tolerates whitespace in the Base64 text.
pub fn decrypt_chunk(base64_text: &[u8]) -> Result<Vec<u8>> {
    let cleaned: Vec<u8> = base64_text.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
    let raw = B64.decode(&cleaned)?;
    let ct_len = raw.len() / 16 * 16;
    if ct_len == 0 {
        return Err("vendor chunk too short".into());
    }
    let cipher = Aes128::new((&key_bytes()).into());
    let mut prev = iv_bytes();
    let mut out = Vec::with_capacity(ct_len);
    for block in raw[..ct_len].chunks_exact(16) {
        let mut b = *aes::Block::from_slice(block);
        cipher.decrypt_block(&mut b);
        for (x, y) in b.iter_mut().zip(prev.iter()) {
            *x ^= y;
        }
        prev.copy_from_slice(block);
        out.extend_from_slice(&b);
    }
    let pad = *out.last().unwrap() as usize;
    if (1..=16).contains(&pad) && out.ends_with(&vec![pad as u8; pad]) {
        out.truncate(out.len() - pad);
    }
    while out.last() == Some(&0) {
        out.pop();
    }
    Ok(out)
}

impl<T: Transport> MtpClient<T> {
    /// 0x9503 control transaction: params are the opParams array, data
    /// phase is the zeroed parameter struct (272 bytes in captures).
    pub fn vendor_send_control(&mut self, op_params: &[u32]) -> Result<()> {
        // Capture: 9503 control 2 sends a 272-byte data buffer whose first
        // u32 is 8; control 3 sends first u32 1. The rest is zero padding.
        let mut descriptor = [0u8; 272];
        if let Some(param) = op_params.first() {
            let lead = match *param { 2 => 8u32, 3 => 1u32, _ => 0u32 };
            descriptor[..4].copy_from_slice(&lead.to_le_bytes());
        }
        self.transact(OP_VENDOR_SEND_CONTROL, op_params, Some(&descriptor))?;
        Ok(())
    }

    /// 0x9501: send one encrypted+Base64 SSM JSON chunk.
    pub fn vendor_send_json(&mut self, json_bytes: &[u8]) -> Result<()> {
        let chunk = encrypt_chunk(json_bytes);
        self.transact(OP_VENDOR_SEND_DATA, &[], Some(&chunk))?;
        Ok(())
    }

    /// 0x9502 poll: returns any data-phase bytes the device sent back
    /// (encrypted Base64 in later phases; empty in session initiation).
    pub fn vendor_recv(&mut self) -> Result<Vec<u8>> {
        let (data, resp) = self.transact(OP_VENDOR_RECV, &[], None)?;
        if !data.is_empty() {
            // Data container payload from live phone: it contains
            // [status u32=1][length u32=N][N payload bytes].
            let mut out = data;
            if out.len() >= 8 {
                let len = u32::from_le_bytes([out[4], out[5], out[6], out[7]]) as usize;
                if len > 0 && 8 + len <= out.len() {
                    out = out[8..8 + len].to_vec();
                }
            }
            return Ok(out);
        }
        // Stock 9502 wire framing: first u32 is status/data length then
        // payload begins immediately. 4-byte 0x00000003 is "no data yet".
        let mut out = resp.params.iter().flat_map(|p| p.to_le_bytes()).collect::<Vec<u8>>();
        if out.len() >= 8 {
            let len = u32::from_le_bytes([out[4], out[5], out[6], out[7]]) as usize;
            if len > 0 && 8 + len <= out.len() {
                out = out[8..8 + len].to_vec();
            }
        }
        Ok(out)
    }

    /// Discard any pending vendor responses (e.g. from a previous aborted
    /// request) until the channel goes quiet for several polls.
    pub fn vendor_drain_pending(&mut self) -> Result<usize> {
        let mut discarded = 0usize;
        let mut empty_streak = 0;
        for _ in 0..100 {
            let data = self.vendor_recv()?;
            if data.is_empty() {
                empty_streak += 1;
                if empty_streak >= 5 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            } else {
                discarded += data.len();
                empty_streak = 0;
            }
        }
        Ok(discarded)
    }

    /// Send one SSM JSON request encrypted over the vendor channel and
    /// wait (polling 0x9502, retrying on DeviceBusy 0x2019) for the
    /// encrypted JSON response. Header-wrapped responses
    /// ({"header":{"tot":..,"cur":..,"off":..},"payload":"<inner>"})
    /// are reassembled across polls before parsing.
    pub fn vendor_request_json(&mut self, json_bytes: &[u8]) -> Result<serde_json::Value> {
        self.vendor_request_json_polls(json_bytes, 600)
    }

    pub fn vendor_request_json_polls(&mut self, json_bytes: &[u8], max_polls: usize) -> Result<serde_json::Value> {
        let mut sent = false;
        for _ in 0..10 {
            match self.vendor_send_json(json_bytes) {
                Ok(()) => {
                    sent = true;
                    break;
                }
                Err(e) if e.to_string().contains("0x2019") => {
                    let _ = self.vendor_recv();
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                Err(e) => return Err(e),
            }
        }
        if !sent {
            return Err("vendor send kept returning DeviceBusy (0x2019)".into());
        }
        let mut assembled = String::new();
        let mut assembled_total: Option<usize> = None;
        for poll in 0..max_polls {
            let data = self.vendor_recv()?;
            if data.len() < 16 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
            if std::env::var_os("SAMSWITCH_DEBUG").is_some() {
                let snippet: String = data.iter().take(48).map(|b| format!("{b:02x}")).collect();
                eprintln!("vendor poll {poll}: {} bytes hex={}...", data.len(), snippet);
            }
            let Ok(plain) = decrypt_chunk(&data) else {
                if std::env::var_os("SAMSWITCH_DEBUG").is_some() {
                    eprintln!("vendor poll {poll}: decrypt failed");
                }
                continue;
            };
            let Ok(text) = String::from_utf8(plain) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                continue;
            };
            if let (Some(header), Some(payload)) =
                (value.get("header"), value.get("payload").and_then(|p| p.as_str()))
            {
                let tot = header.get("tot").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                assembled_total = Some(tot);
                assembled.push_str(payload);
                if assembled.len() >= tot {
                    return serde_json::from_str(&assembled).map_err(|e| e.into());
                }
                continue;
            }
            if let Some(total) = assembled_total {
                assembled.push_str(&text);
                if assembled.len() >= total {
                    if let Ok(v) = serde_json::from_str(&assembled) {
                        return Ok(v);
                    }
                }
                continue;
            }
            return Ok(value);
        }
        Err("vendor response timed out".into())
    }

    /// Wrap an inner SSM JSON string in the header/payload framing stock
    /// uses for file-transfer commands, then send it as one request.
    pub fn vendor_request_wrapped(&mut self, inner_json: &str) -> Result<serde_json::Value> {
        self.vendor_request_wrapped_polls(inner_json, 600)
    }

    pub fn vendor_request_wrapped_polls(&mut self, inner_json: &str, max_polls: usize) -> Result<serde_json::Value> {
        let outer = serde_json::json!({
            "header": {"tot": inner_json.len(), "cur": inner_json.len(), "off": 0},
            "payload": inner_json
        });
        self.vendor_request_json_polls(serde_json::to_string(&outer)?.as_bytes(), max_polls)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Captured from stock Smart Switch PC session (first 9501 chunk).
    const CAPTURED_B64: &[u8] = b"Qy6otbCZiz3Uq4qs5YaniaysZCAyB+OI3My6EHHbD+te10qHrPMJx/QyUiktG1z/YuqhH01q\nAvbXtnZP12pKdQ==\n";
    const CAPTURED_JSON: &[u8] = br#"{"command":"check_version","code":0,"version":"371001100"}"#;

    #[test]
    fn decrypt_captured_chunk() {
        assert_eq!(decrypt_chunk(CAPTURED_B64).unwrap(), CAPTURED_JSON);
    }

    #[test]
    fn encrypt_matches_captured_chunk() {
        // Ciphertext must match the capture exactly; Base64 line-wrap
        // placement may differ (decoders ignore whitespace).
        let strip = |b: &[u8]| -> Vec<u8> { b.iter().copied().filter(|c| !c.is_ascii_whitespace()).collect() };
        assert_eq!(strip(&encrypt_chunk(CAPTURED_JSON)), strip(CAPTURED_B64));
        assert_eq!(decrypt_chunk(&encrypt_chunk(CAPTURED_JSON)).unwrap(), CAPTURED_JSON);
    }
}
