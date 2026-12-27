#![allow(clippy::chunks_exact_to_as_chunks)]
//! Backup crypto + container (KMBase equivalent).
//! Chain: session dummy (random hex, exchanged via share_dummy)
//!   payload key = SHA256(dummy_hex)[..16], files = IV || AES-128-CBC(PKCS7)
//!   backupHistoryInfo.xml <Dummy> = AES-128-ECB(dummy, fixed key), hex.

use crate::Result;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;

pub const FIXED_DUMMY_ECB_KEY: &[u8; 16] = b"0b1e96db05d64ea4";

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16)?);
    }
    Ok(out)
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::getrandom(&mut buf).expect("OS RNG unavailable");
    buf
}

pub fn generate_dummy() -> String {
    hex_encode(&random_bytes(32)) // 64 hex chars
}

pub fn derive_key(dummy_hex: &str) -> [u8; 16] {
    let digest = Sha256::digest(dummy_hex.as_bytes());
    digest[..16].try_into().unwrap()
}

pub fn encrypt_dummy_ecb(dummy_hex: &str) -> String {
    let mut data = dummy_hex.as_bytes().to_vec();
    while data.len() % 16 != 0 {
        data.push(0);
    }
    let cipher = Aes128::new(FIXED_DUMMY_ECB_KEY.into());
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks_exact(16) {
        let mut b = *aes::Block::from_slice(block);
        cipher.encrypt_block(&mut b);
        out.extend_from_slice(&b);
    }
    hex_encode(&out)
}

pub fn decrypt_dummy_ecb(hex_ciphertext: &str) -> Result<String> {
    let ct = hex_decode(hex_ciphertext)?;
    if ct.is_empty() || ct.len() % 16 != 0 {
        return Err("dummy ciphertext not a multiple of 16".into());
    }
    let cipher = Aes128::new(FIXED_DUMMY_ECB_KEY.into());
    let mut out = Vec::with_capacity(ct.len());
    for block in ct.chunks_exact(16) {
        let mut b = *aes::Block::from_slice(block);
        cipher.decrypt_block(&mut b);
        out.extend_from_slice(&b);
    }
    while out.last() == Some(&0) {
        out.pop();
    }
    let text = String::from_utf8(out)?;
    if !(32..=128).contains(&text.len())
        || text.len() % 2 != 0
        || !text.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(format!("decrypted dummy has unexpected shape ({} chars)", text.len()).into());
    }
    Ok(text)
}

fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad = 16 - (data.len() % 16);
    let mut out = data.to_vec();
    out.extend(std::iter::repeat_n(pad as u8, pad));
    out
}

fn pkcs7_unpad(data: &mut Vec<u8>) -> Result<()> {
    let Some(&pad) = data.last() else { return Err("empty plaintext".into()) };
    let pad = pad as usize;
    if pad == 0 || pad > 16 || pad > data.len() || data[data.len() - pad..].iter().any(|&b| b as usize != pad) {
        // Some stock payloads are zero-padded instead of PKCS7; leave them intact.
        return Ok(());
    }
    data.truncate(data.len() - pad);
    Ok(())
}

pub fn encrypt_payload(data: &[u8], key: &[u8; 16]) -> Vec<u8> {
    let iv = random_bytes(16);
    let cipher = Aes128::new(key.into());
    let mut prev = iv.clone();
    let mut out = iv;
    for block in pkcs7_pad(data).chunks_exact(16) {
        let mut b = *aes::Block::from_slice(block);
        for (x, y) in b.iter_mut().zip(prev.iter()) {
            *x ^= y;
        }
        cipher.encrypt_block(&mut b);
        prev = b.to_vec();
        out.extend_from_slice(&b);
    }
    out
}

pub fn decrypt_payload(raw: &[u8], key: &[u8; 16]) -> Result<Vec<u8>> {
    if raw.len() < 32 {
        return Err("payload too small for IV + ciphertext".into());
    }
    let cipher = Aes128::new(key.into());
    let mut prev = raw[..16].to_vec();
    let aligned = (raw.len() - 16) / 16 * 16;
    let mut out = Vec::with_capacity(aligned);
    for block in raw[16..16 + aligned].chunks_exact(16) {
        let mut b = *aes::Block::from_slice(block);
        cipher.decrypt_block(&mut b);
        for (x, y) in b.iter_mut().zip(prev.iter()) {
            *x ^= y;
        }
        prev = block.to_vec();
        out.extend_from_slice(&b);
    }
    if aligned == raw.len() - 16 {
        pkcs7_unpad(&mut out)?;
    }
    Ok(out)
}

/// Current UTC time formatted as YYYY-MM-DDTHH:MM:SS (for backupHistoryInfo).
pub fn iso_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let tod = secs.rem_euclid(86400);
    let (h, mi, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}")
}

pub fn write_encrypted_file(path: &Path, data: &[u8], key: &[u8; 16]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut f = std::fs::File::create(path)?;
    f.write_all(&encrypt_payload(data, key))?;
    Ok(())
}

pub struct BackupSummary {
    pub model: String,
    pub dummy: String,
    pub key: [u8; 16],
    /// (category, files under it) sorted by category name.
    pub categories: Vec<(String, Vec<std::path::PathBuf>)>,
}

fn xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml.find(&close)?;
    Some(xml[start..end].to_string())
}

/// Load and validate a backup folder written by write_history_xml /
/// write_encrypted_file (or a stock Samsung backup with the same layout).
pub fn load_backup(dir: &Path) -> Result<BackupSummary> {
    let xml = std::fs::read_to_string(dir.join("backupHistoryInfo.xml"))?;
    let dummy_hex = xml_tag_text(&xml, "Dummy").ok_or("backupHistoryInfo.xml has no Dummy")?;
    let dummy = decrypt_dummy_ecb(dummy_hex.trim())?;
    let model = xml_tag_text(&xml, "ModelName").unwrap_or_default();
    let key = derive_key(&dummy);
    let mut categories = Vec::new();
    let mut dirs: Vec<_> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .collect();
    dirs.sort_by_key(|e| e.file_name());
    for d in dirs {
        let cat = d.file_name().to_string_lossy().to_string();
        let mut files = Vec::new();
        let mut stack = vec![d.path()];
        while let Some(p) = stack.pop() {
            for e in std::fs::read_dir(&p)?.filter_map(|e| e.ok()) {
                if e.path().is_dir() {
                    stack.push(e.path());
                } else {
                    files.push(e.path());
                }
            }
        }
        files.sort();
        categories.push((cat, files));
    }
    Ok(BackupSummary {
        model,
        dummy,
        key,
        categories,
    })
}

pub fn decrypt_backup_file(path: &Path, key: &[u8; 16]) -> Result<Vec<u8>> {
    decrypt_payload(&std::fs::read(path)?, key)
}

/// Build the ReqItemsInfo.json document stock PC sends before
/// RequestBackup: ListItems stripped to
/// {Type, ViewCount, Size, FileListCount:0, FileListSize:0}, filtered to
/// `categories` (empty = all), plus SecurityLevel from DeviceInfo.
/// Returns (json_string, item_count).
pub fn build_req_items_info(
    updated_items_inner_json: &str,
    device_info: &serde_json::Value,
    categories: &[String],
) -> Result<(String, usize)> {
    let inner: serde_json::Value = serde_json::from_str(updated_items_inner_json)?;
    let items = inner
        .get("ListItems")
        .and_then(|v| v.as_array())
        .ok_or("get_updated_items inner JSON has no ListItems array")?;
    let mut out_items = Vec::new();
    for it in items {
        let ty = it.get("Type").and_then(|v| v.as_str()).unwrap_or("");
        if ty.is_empty() || (!categories.is_empty() && !categories.iter().any(|c| c.eq_ignore_ascii_case(ty))) {
            continue;
        }
        out_items.push(serde_json::json!({
            "Type": ty,
            "ViewCount": it.get("ViewCount").cloned().unwrap_or(serde_json::json!(0)),
            "Size": it.get("Size").cloned().unwrap_or(serde_json::json!(0)),
            "FileListCount": 0,
            "FileListSize": 0,
        }));
    }
    let count = out_items.len();
    let doc = serde_json::json!({
        "ListItems": out_items,
        "SecurityLevel": device_info.get("SecurityLevel").cloned().unwrap_or(serde_json::json!("LEVEL_1")),
    });
    Ok((serde_json::to_string(&doc)?, count))
}

/// One content category from the phone's get_updated_items list, with
/// item count and size in bytes as reported by the phone.
pub struct ItemCategory {
    pub name: String,
    pub count: u64,
    pub bytes: u64,
}

fn json_u64(v: Option<&serde_json::Value>) -> u64 {
    match v {
        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(serde_json::Value::String(s)) => s.parse().unwrap_or(0),
        _ => 0,
    }
}

/// Parse the get_updated_items inner JSON into per-category totals,
/// aggregating duplicate Type entries in phone order.
pub fn parse_item_categories(updated_items_inner_json: &str) -> Result<Vec<ItemCategory>> {
    let inner: serde_json::Value = serde_json::from_str(updated_items_inner_json)?;
    let items = inner
        .get("ListItems")
        .and_then(|v| v.as_array())
        .ok_or("get_updated_items inner JSON has no ListItems array")?;
    let mut out: Vec<ItemCategory> = Vec::new();
    for it in items {
        let ty = it.get("Type").and_then(|v| v.as_str()).unwrap_or("");
        if ty.is_empty() {
            continue;
        }
        let count = json_u64(it.get("ViewCount"));
        let bytes = json_u64(it.get("Size"));
        if let Some(e) = out.iter_mut().find(|e| e.name == ty) {
            e.count += count;
            e.bytes += bytes;
        } else {
            out.push(ItemCategory { name: ty.to_string(), count, bytes });
        }
    }
    Ok(out)
}

pub fn write_history_xml(
    path: &Path,
    dummy_hex: &str,
    model: &str,
    device_name: &str,
    saved_time_iso: &str,
    file_size: u64,
    items: &[(String, u64)],
) -> Result<()> {
    let dummy = encrypt_dummy_ecb(dummy_hex);
    let mut batches = String::new();
    for (file_name, count) in items {
        batches.push_str(&format!(
            "<BatchInformation><FileName>{file_name}</FileName><ItemsCount>{count}</ItemsCount></BatchInformation>"
        ));
    }
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <BackupHistoryInfo xmlns=\"Kies.Common.Data\">\
         <BundleInfo>\
         <UserInputName>{device_name}</UserInputName>\
         <ModelName>{model}</ModelName>\
         <SavedTime>{saved_time_iso}</SavedTime>\
         <FileSize>{file_size}</FileSize>\
         <Dummy>{dummy}</Dummy>\
         </BundleInfo>{batches}</BackupHistoryInfo>"
    );
    std::fs::write(path, xml)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_key_matches_sha256_prefix() {
        // SHA256("abc") = ba7816bf 8f01cfea 414140de 5dae2223 ...
        assert_eq!(hex_encode(&derive_key("abc")), "ba7816bf8f01cfea414140de5dae2223");
    }

    #[test]
    fn dummy_ecb_roundtrip() {
        let dummy = generate_dummy();
        assert_eq!(dummy.len(), 64);
        assert_eq!(decrypt_dummy_ecb(&encrypt_dummy_ecb(&dummy)).unwrap(), dummy);
    }

    #[test]
    fn parse_item_categories_aggregates() {
        let inner = r#"{"ListItems":[
            {"Type":"ALARM","ViewCount":2,"Size":100},
            {"Type":"ALARM","ViewCount":1,"Size":"50"},
            {"Type":"PHOTO","ViewCount":3,"Size":1000},
            {"Type":"","ViewCount":9,"Size":9}
        ]}"#;
        let cats = parse_item_categories(inner).unwrap();
        assert_eq!(cats.len(), 2);
        assert_eq!(cats[0].name, "ALARM");
        assert_eq!(cats[0].count, 3);
        assert_eq!(cats[0].bytes, 150);
        assert_eq!(cats[1].name, "PHOTO");
        assert_eq!(cats[1].bytes, 1000);
    }

    #[test]
    fn iso_now_epoch() {
        // 1700000000 = 2023-11-14T22:13:20Z; verify via the formatter's math by
        // checking shape only (now-dependent), plus epoch logic indirectly:
        let s = iso_now();
        assert_eq!(s.len(), 19);
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[13..14], ":");
    }

    #[test]
    fn load_backup_roundtrip() {
        let dir = std::env::temp_dir().join(format!("switchback-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("ALARM")).unwrap();
        let dummy = generate_dummy();
        let key = derive_key(&dummy);
        write_encrypted_file(&dir.join("ALARM/ALARM.zip"), b"PK\x03\x04hello", &key).unwrap();
        write_history_xml(
            &dir.join("backupHistoryInfo.xml"),
            &dummy,
            "SM-S911B",
            "S67",
            "2026-12-20T00:00:00",
            9,
            &[("ALARM/ALARM.zip".to_string(), 1)],
        )
        .unwrap();
        let summary = load_backup(&dir).unwrap();
        assert_eq!(summary.model, "SM-S911B");
        assert_eq!(summary.dummy, dummy);
        assert_eq!(summary.categories.len(), 1);
        let pt = decrypt_backup_file(&summary.categories[0].1[0], &summary.key).unwrap();
        assert_eq!(pt, b"PK\x03\x04hello");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_req_items_info_filter_and_strip() {
        let inner = r#"{"ListItems":[{"Type":"CONTACT","ViewCount":34,"ContentCount":34,"Size":522240,"FileListSize":0},{"Type":"ALARM","ViewCount":1,"ContentCount":1,"Size":99,"FileListSize":5}],"CategoryInfoExtra":[]}"#;
        let device = serde_json::json!({"SecurityLevel":"LEVEL_1"});
        let (text, n) = build_req_items_info(inner, &device, &["alarm".to_string()]).unwrap();
        assert_eq!(n, 1);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["ListItems"][0]["Type"], "ALARM");
        assert_eq!(v["ListItems"][0]["FileListCount"], 0);
        assert_eq!(v["SecurityLevel"], "LEVEL_1");
        let (all_text, all_n) = build_req_items_info(inner, &device, &[]).unwrap();
        assert_eq!(all_n, 2);
        assert!(all_text.contains("CONTACT"));
    }

    #[test]
    fn payload_roundtrip() {
        let key = derive_key("0123456789abcdef0123456789abcdef");
        for data in [&b""[..], b"x", b"hello smart switch", &vec![7u8; 1000][..]] {
            let ct = encrypt_payload(data, &key);
            assert_eq!(decrypt_payload(&ct, &key).unwrap(), data);
        }
    }
}
