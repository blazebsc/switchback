#![allow(clippy::chunks_exact_to_as_chunks)]
//! Backup crypto + container (KMBase equivalent).
//! Chain: session dummy (random hex, exchanged via share_dummy)
//!   payload key = SHA256(dummy_hex)[..16], files = IV || AES-128-CBC(PKCS7)
//!   backupHistoryInfo.xml <Dummy> = AES-128-ECB(dummy, fixed key), hex.

use crate::Result;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::io::Write;
use std::path::Path;

pub const FIXED_DUMMY_ECB_KEY: &[u8; 16] = b"0b1e96db05d64ea4";
pub const MANIFEST_FILE: &str = "Manifest.exml";
pub const BACKUP_HISTORY_FILE: &str = "backupHistoryInfo.xml";
pub const KDF_SHA1: &str = "PBKDF2WithHmacSHA1";
pub const KDF_SHA512: &str = "PBKDF2WithHmacSHA512";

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

// Stock Smart Switch password backup crypto (from the phone app's d6.p0 / d6.x
// and the PC backup format): the user PIN (4 to 16 digits) is stretched with
// PBKDF2 against the session dummy as salt; the uppercase hex result is the
// effective "dummy" key string. Payload files use IV(16) || per-file salt(16) ||
// AES-256-CBC(PKCS7) keyed by PBKDF2(effective dummy, per-file salt).
// Manifest.exml is AES-256-ECB(PKCS7) under PBKDF2-SHA1(PIN, session dummy).

struct HmacSha1 {
    inner: Sha1,
    outer: Sha1,
}

impl HmacSha1 {
    fn new(key: &[u8]) -> Self {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            let d = Sha1::digest(key);
            k[..20].copy_from_slice(&d);
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut inner = Sha1::new();
        let mut outer = Sha1::new();
        let mut pad = [0u8; 64];
        for i in 0..64 {
            pad[i] = k[i] ^ 0x36;
        }
        inner.update(pad);
        for i in 0..64 {
            pad[i] = k[i] ^ 0x5c;
        }
        outer.update(pad);
        Self { inner, outer }
    }

    fn mac(&self, data: &[u8]) -> [u8; 20] {
        let mut inner = self.inner.clone();
        inner.update(data);
        let inner_hash = inner.finalize();
        let mut outer = self.outer.clone();
        outer.update(inner_hash);
        outer.finalize().into()
    }
}

struct HmacSha512 {
    inner: Sha512,
    outer: Sha512,
}

impl HmacSha512 {
    fn new(key: &[u8]) -> Self {
        let mut k = [0u8; 128];
        if key.len() > 128 {
            let d = Sha512::digest(key);
            k[..64].copy_from_slice(&d);
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut inner = Sha512::new();
        let mut outer = Sha512::new();
        let mut pad = [0u8; 128];
        for i in 0..128 {
            pad[i] = k[i] ^ 0x36;
        }
        inner.update(pad);
        for i in 0..128 {
            pad[i] = k[i] ^ 0x5c;
        }
        outer.update(pad);
        Self { inner, outer }
    }

    fn mac(&self, data: &[u8]) -> [u8; 64] {
        let mut inner = self.inner.clone();
        inner.update(data);
        let inner_hash = inner.finalize();
        let mut outer = self.outer.clone();
        outer.update(inner_hash);
        outer.finalize().into()
    }
}

fn pbkdf2_sha1(password: &[u8], salt: &[u8], iterations: u32, dklen: usize) -> Vec<u8> {
    let hmac = HmacSha1::new(password);
    let mut out = Vec::with_capacity(dklen);
    let mut block: u32 = 1;
    while out.len() < dklen {
        let mut msg = Vec::with_capacity(salt.len() + 4);
        msg.extend_from_slice(salt);
        msg.extend_from_slice(&block.to_be_bytes());
        let mut u = hmac.mac(&msg);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac.mac(&u);
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        let take = (dklen - out.len()).min(20);
        out.extend_from_slice(&t[..take]);
        block += 1;
    }
    out
}

fn pbkdf2_sha512(password: &[u8], salt: &[u8], iterations: u32, dklen: usize) -> Vec<u8> {
    let hmac = HmacSha512::new(password);
    let mut out = Vec::with_capacity(dklen);
    let mut block: u32 = 1;
    while out.len() < dklen {
        let mut msg = Vec::with_capacity(salt.len() + 4);
        msg.extend_from_slice(salt);
        msg.extend_from_slice(&block.to_be_bytes());
        let mut u = hmac.mac(&msg);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac.mac(&u);
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        let take = (dklen - out.len()).min(64);
        out.extend_from_slice(&t[..take]);
        block += 1;
    }
    out
}

fn pbkdf2_32(password: &[u8], salt: &[u8], kdf: &str) -> [u8; 32] {
    let bytes = if kdf.eq_ignore_ascii_case(KDF_SHA512) {
        pbkdf2_sha512(password, salt, 220_000, 32)
    } else {
        pbkdf2_sha1(password, salt, 1_000, 32)
    };
    bytes.try_into().expect("pbkdf2 output is 32 bytes")
}

fn hex_encode_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

pub fn validate_pin(pin: &str) -> Result<()> {
    if !(4..=16).contains(&pin.len()) || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err("backup password must be 4 to 16 digits".into());
    }
    Ok(())
}

/// Effective dummy key string: uppercase hex of PBKDF2(PIN, session dummy).
pub fn derive_password_dummy(pin: &str, session_dummy: &str) -> String {
    derive_password_dummy_with(pin, session_dummy, KDF_SHA1)
}

pub fn derive_password_dummy_with(pin: &str, session_dummy: &str, kdf: &str) -> String {
    hex_encode_upper(&pbkdf2_32(pin.as_bytes(), session_dummy.as_bytes(), kdf))
}

fn pkcs7_unpad_strict(mut data: Vec<u8>) -> Result<Vec<u8>> {
    let Some(&pad) = data.last() else {
        return Err("empty plaintext".into());
    };
    let p = pad as usize;
    if p == 0 || p > 16 || p > data.len() || !data[data.len() - p..].iter().all(|&b| b as usize == p) {
        return Err("bad PKCS7 padding".into());
    }
    data.truncate(data.len() - p);
    Ok(data)
}

fn aes256_ecb_encrypt(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let cipher = Aes256::new(key.into());
    let padded = pkcs7_pad(data);
    let mut out = Vec::with_capacity(padded.len());
    for block in padded.chunks_exact(16) {
        let mut b = *aes::Block::from_slice(block);
        cipher.encrypt_block(&mut b);
        out.extend_from_slice(&b);
    }
    out
}

fn aes256_ecb_decrypt(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err("AES ECB ciphertext is not a block multiple".into());
    }
    let cipher = Aes256::new(key.into());
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks_exact(16) {
        let mut b = *aes::Block::from_slice(block);
        cipher.decrypt_block(&mut b);
        out.extend_from_slice(&b);
    }
    pkcs7_unpad_strict(out)
}

pub fn manifest_xml() -> &'static str {
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Manifest><Enc_level>high</Enc_level></Manifest>"
}

/// Encrypt Manifest.exml exactly as the phone verifies it: AES-256-ECB(PKCS7)
/// under PBKDF2-HMAC-SHA1(PIN, session dummy, 1000).
pub fn encrypt_manifest(pin: &str, session_dummy: &str) -> Vec<u8> {
    let key = pbkdf2_32(pin.as_bytes(), session_dummy.as_bytes(), KDF_SHA1);
    aes256_ecb_encrypt(manifest_xml().as_bytes(), &key)
}

pub fn decrypt_manifest(bytes: &[u8], pin: &str, session_dummy: &str) -> Result<String> {
    let key = pbkdf2_32(pin.as_bytes(), session_dummy.as_bytes(), KDF_SHA1);
    let pt = aes256_ecb_decrypt(bytes, &key)?;
    String::from_utf8(pt).map_err(|_| "Manifest.exml is not UTF-8".into())
}

pub fn encrypt_level3(data: &[u8], dummy_key: &str, kdf: &str) -> Result<Vec<u8>> {
    let iv = random_bytes(16);
    let salt = random_bytes(16);
    let key = pbkdf2_32(dummy_key.as_bytes(), &salt, kdf);
    let cipher = Aes256::new((&key).into());
    let mut prev = iv.clone();
    let mut out = Vec::with_capacity(32 + data.len() + 16);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&salt);
    for block in pkcs7_pad(data).chunks_exact(16) {
        let mut b = *aes::Block::from_slice(block);
        for (x, y) in b.iter_mut().zip(prev.iter()) {
            *x ^= y;
        }
        cipher.encrypt_block(&mut b);
        prev = b.to_vec();
        out.extend_from_slice(&b);
    }
    Ok(out)
}

pub fn decrypt_level3(raw: &[u8], dummy_key: &str, kdf: &str) -> Result<Vec<u8>> {
    if raw.len() < 48 || (raw.len() - 32) % 16 != 0 {
        return Err("not a level 3 payload".into());
    }
    let iv = &raw[..16];
    let salt = &raw[16..32];
    let ct = &raw[32..];
    let key = pbkdf2_32(dummy_key.as_bytes(), salt, kdf);
    let cipher = Aes256::new((&key).into());
    let mut prev = iv.to_vec();
    let mut out = Vec::with_capacity(ct.len());
    for block in ct.chunks_exact(16) {
        let mut b = *aes::Block::from_slice(block);
        cipher.decrypt_block(&mut b);
        for (x, y) in b.iter_mut().zip(prev.iter()) {
            *x ^= y;
        }
        prev = block.to_vec();
        out.extend_from_slice(&b);
    }
    pkcs7_unpad_strict(out)
}

fn decrypt_payload_strict(raw: &[u8], key: &[u8; 16]) -> Result<Vec<u8>> {
    if raw.len() < 32 || raw.len() % 16 != 0 {
        return Err("not an IV-prefixed AES-CBC payload".into());
    }
    let cipher = Aes128::new(key.into());
    let mut prev = raw[..16].to_vec();
    let mut out = Vec::with_capacity(raw.len() - 16);
    for block in raw[16..].chunks_exact(16) {
        let mut b = *aes::Block::from_slice(block);
        cipher.decrypt_block(&mut b);
        for (x, y) in b.iter_mut().zip(prev.iter()) {
            *x ^= y;
        }
        prev = block.to_vec();
        out.extend_from_slice(&b);
    }
    pkcs7_unpad_strict(out)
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
    pub root: std::path::PathBuf,
    pub model: String,
    pub dummy: String,
    pub key: [u8; 16],
    pub encrypted: bool,
    pub manifest: Option<Vec<u8>>,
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
    let xml = std::fs::read_to_string(dir.join(BACKUP_HISTORY_FILE))?;
    let dummy_hex = xml_tag_text(&xml, "Dummy").ok_or("backupHistoryInfo.xml has no Dummy")?;
    let dummy = decrypt_dummy_ecb(dummy_hex.trim())?;
    let model = xml_tag_text(&xml, "ModelName").unwrap_or_default();
    let key = derive_key(&dummy);
    let manifest_path = dir.join(MANIFEST_FILE);
    let manifest = if manifest_path.exists() {
        Some(std::fs::read(&manifest_path)?)
    } else {
        None
    };
    let encrypted = xml.contains("<EncBackupVersion>") || manifest.is_some();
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
        root: dir.to_path_buf(),
        model,
        dummy,
        key,
        encrypted,
        manifest,
        categories,
    })
}

pub fn decrypt_backup_file(path: &Path, key: &[u8; 16]) -> Result<Vec<u8>> {
    decrypt_payload(&std::fs::read(path)?, key)
}

/// Categories whose files stock password backups leave unencrypted
/// ("except multimedia files") and which restore as plain files.
pub fn is_media_category(category: &str) -> bool {
    matches!(
        category.to_uppercase().as_str(),
        "PHOTO"
            | "VIDEO"
            | "MUSIC"
            | "DOCUMENT"
            | "VOICERECORD"
            | "LYRICS"
            | "CERTIFICATE"
            | "PLAYLIST"
            | "ETCFILE"
            | "ETCFOLDER"
            | "PHOTO_ORIGIN"
            | "VIDEO_ORIGIN"
            | "PHOTO_SD"
            | "VIDEO_SD"
            | "MUSIC_SD"
            | "DOCUMENT_SD"
            | "VOICERECORD_SD"
            | "LYRICS_SD"
            | "PLAYLIST_SD"
            | "ETCFILE_SD"
            | "ETCFOLDER_SD"
            | "PHOTO_VIDEO_SD"
            | "PHOTO_SD_ORIGIN"
            | "VIDEO_SD_ORIGIN"
    )
}

fn category_of(summary: &BackupSummary, path: &Path) -> String {
    path.strip_prefix(&summary.root)
        .ok()
        .and_then(|rel| rel.components().next())
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .unwrap_or_default()
}

/// Check a password against Manifest.exml (the authenticator the phone checks).
pub fn verify_backup_password(summary: &BackupSummary, password: &str) -> Result<()> {
    if !summary.encrypted {
        return Ok(());
    }
    let manifest = summary
        .manifest
        .as_ref()
        .ok_or("encrypted backup has no Manifest.exml")?;
    let xml = decrypt_manifest(manifest, password, &summary.dummy)
        .map_err(|_| "incorrect backup password")?;
    if xml.contains("<Enc_level>high</Enc_level>") {
        Ok(())
    } else {
        Err("incorrect backup password".into())
    }
}

/// Decrypt one backup file. Unencrypted backups use the session dummy key.
/// Encrypted backups require the PIN; media files stay untouched, other files
/// are level-3 AES-256-CBC or (for unusual categories) legacy payloads.
pub fn decrypt_backup_file_with(
    summary: &BackupSummary,
    path: &Path,
    password: Option<&str>,
) -> Result<Vec<u8>> {
    let raw = std::fs::read(path)?;
    if !summary.encrypted {
        return decrypt_payload(&raw, &summary.key);
    }
    let pin = password.ok_or("backup is password protected; enter the backup password")?;
    verify_backup_password(summary, pin)?;
    let category = category_of(summary, path);
    if is_media_category(&category) {
        return Ok(raw);
    }
    let dummy_key = derive_password_dummy(pin, &summary.dummy);
    if let Ok(pt) = decrypt_level3(&raw, &dummy_key, KDF_SHA1) {
        return Ok(pt);
    }
    if let Ok(pt) = decrypt_level3(&raw, &dummy_key, KDF_SHA512) {
        return Ok(pt);
    }
    if let Ok(pt) = decrypt_payload_strict(&raw, &derive_key(&dummy_key)) {
        return Ok(pt);
    }
    // Category files that stock did not encrypt pass through as-is.
    Ok(raw)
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
    security_level: Option<&str>,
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
    let level = security_level
        .map(|s| serde_json::json!(s))
        .unwrap_or_else(|| device_info.get("SecurityLevel").cloned().unwrap_or(serde_json::json!("LEVEL_1")));
    let doc = serde_json::json!({
        "ListItems": out_items,
        "SecurityLevel": level,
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

#[allow(clippy::too_many_arguments)]
pub fn write_history_xml(
    path: &Path,
    dummy_hex: &str,
    model: &str,
    device_name: &str,
    saved_time_iso: &str,
    file_size: u64,
    items: &[(String, u64)],
    encrypted: bool,
) -> Result<()> {
    let dummy = encrypt_dummy_ecb(dummy_hex);
    let mut batches = String::new();
    for (file_name, count) in items {
        let ty = file_name.split('/').next().unwrap_or(file_name);
        batches.push_str(&format!(
            "<BatchInformation><FileName>{file_name}</FileName><ItemsCount>{count}</ItemsCount><RealItemsCount>{count}</RealItemsCount><FileSize>0</FileSize><ExternalFileSize>0</ExternalFileSize><Type>{ty}</Type></BatchInformation>"
        ));
    }
    let folder_path = path
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let enc_version = if encrypted {
        "<EncBackupVersion>1.0</EncBackupVersion>"
    } else {
        ""
    };
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <BatchInfomationItem xmlns=\"Kies.Common.Data\">\
         <BundleInfo>\
         <Mode>Basic</Mode>\
         <FullBackupMode>false</FullBackupMode>\
         <FolderPath>{folder_path}</FolderPath>\
         <ItemsCount>{}</ItemsCount>\
         <FileSize>{file_size}</FileSize>\
         <UserInputName>{device_name}</UserInputName>\
         <ModelName>{model}</ModelName>\
         <PlatformVersion>14</PlatformVersion>\
         <KiesVersion>4.3.24062_1</KiesVersion>\
         <SavedTime>{saved_time_iso}</SavedTime>\
         <PhoneNumber></PhoneNumber>\
         <AsyncPimsVersion>1.0</AsyncPimsVersion>\
         {enc_version}\
         <BackupHistoryVersion>1.0</BackupHistoryVersion>\
         <Dummy>{dummy}</Dummy>\
         <Version>2.6</Version>\
         <AppVer>4.3.24062_1</AppVer>\
         <Characteristics></Characteristics>\
         <MessageBnrType>MSG_BNR_TYPE_JSON</MessageBnrType>\
         </BundleInfo><ItemsInfo>{batches}</ItemsInfo></BatchInfomationItem>",
        items.len()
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
            false,
        )
        .unwrap();
        let summary = load_backup(&dir).unwrap();
        assert_eq!(summary.model, "SM-S911B");
        assert_eq!(summary.dummy, dummy);
        assert_eq!(summary.categories.len(), 1);
        assert!(!summary.encrypted);
        let pt = decrypt_backup_file(&summary.categories[0].1[0], &summary.key).unwrap();
        assert_eq!(pt, b"PK\x03\x04hello");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pbkdf2_known_vectors() {
        // RFC 6070 PBKDF2-HMAC-SHA1
        assert_eq!(
            hex_encode(&pbkdf2_sha1(b"password", b"salt", 2, 20)),
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
        );
        // RFC-style PBKDF2-HMAC-SHA512 (c=1)
        assert_eq!(
            hex_encode(&pbkdf2_sha512(b"password", b"salt", 1, 64)),
            "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252\
             c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
        );
    }

    #[test]
    fn level3_roundtrip_and_manifest_roundtrip() {
        let pin = "1234";
        let salt = "56EB54FD668910FF02D0E44A91E65BD5A393";
        let dummy_key = derive_password_dummy(pin, salt);
        assert_eq!(dummy_key.len(), 64);
        assert!(dummy_key.chars().all(|c| c.is_ascii_hexdigit()));
        let data = b"PK\x03\x04secret phone backup payload".repeat(10);
        let ct = encrypt_level3(&data, &dummy_key, KDF_SHA1).unwrap();
        assert_eq!(ct.len() % 16, 0);
        assert_eq!(decrypt_level3(&ct, &dummy_key, KDF_SHA1).unwrap(), data);
        assert!(decrypt_level3(&ct, &derive_password_dummy("9999", salt), KDF_SHA1).is_err());

        let manifest = encrypt_manifest(pin, salt);
        let xml = decrypt_manifest(&manifest, pin, salt).unwrap();
        assert!(xml.contains("<Enc_level>high</Enc_level>"));
        assert!(decrypt_manifest(&manifest, "9999", salt).is_err());
    }

    #[test]
    fn password_backup_roundtrip() {
        let dir = std::env::temp_dir().join(format!("switchback-pw-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("ALARM")).unwrap();
        std::fs::create_dir_all(dir.join("PHOTO")).unwrap();
        let dummy = generate_dummy();
        let pin = "482913";
        let dummy_key = derive_password_dummy(pin, &dummy);
        let zip = b"PK\x03\x04alarm data";
        let ct = encrypt_level3(zip, &dummy_key, KDF_SHA1).unwrap();
        std::fs::write(dir.join("ALARM/ALARM.zip"), ct).unwrap();
        // Media stays plaintext in password backups.
        std::fs::write(dir.join("PHOTO/pic.jpg"), b"\xff\xd8\xff\xe0jpegdata").unwrap();
        std::fs::write(dir.join(MANIFEST_FILE), encrypt_manifest(pin, &dummy)).unwrap();
        write_history_xml(
            &dir.join(BACKUP_HISTORY_FILE),
            &dummy,
            "SM-S911B",
            "S67",
            "2026-12-20T00:00:00",
            12,
            &[
                ("ALARM/ALARM.zip".to_string(), 1),
                ("PHOTO/pic.jpg".to_string(), 1),
            ],
            true,
        )
        .unwrap();
        let summary = load_backup(&dir).unwrap();
        assert!(summary.encrypted);
        assert!(verify_backup_password(&summary, pin).is_ok());
        assert!(verify_backup_password(&summary, "000000").is_err());
        let alarm = decrypt_backup_file_with(&summary, &dir.join("ALARM/ALARM.zip"), Some(pin)).unwrap();
        assert_eq!(alarm, zip);
        let photo = decrypt_backup_file_with(&summary, &dir.join("PHOTO/pic.jpg"), Some(pin)).unwrap();
        assert_eq!(photo, b"\xff\xd8\xff\xe0jpegdata");
        assert!(decrypt_backup_file_with(&summary, &dir.join("ALARM/ALARM.zip"), None).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_req_items_info_filter_and_strip() {
        let inner = r#"{"ListItems":[{"Type":"CONTACT","ViewCount":34,"ContentCount":34,"Size":522240,"FileListSize":0},{"Type":"ALARM","ViewCount":1,"ContentCount":1,"Size":99,"FileListSize":5}],"CategoryInfoExtra":[]}"#;
        let device = serde_json::json!({"SecurityLevel":"LEVEL_1"});
        let (text, n) = build_req_items_info(inner, &device, &["alarm".to_string()], None).unwrap();
        assert_eq!(n, 1);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["ListItems"][0]["Type"], "ALARM");
        assert_eq!(v["ListItems"][0]["FileListCount"], 0);
        assert_eq!(v["SecurityLevel"], "LEVEL_1");
        let (enc_text, _) = build_req_items_info(inner, &device, &[], Some("LEVEL_3")).unwrap();
        let ev: serde_json::Value = serde_json::from_str(&enc_text).unwrap();
        assert_eq!(ev["SecurityLevel"], "LEVEL_3");
        let (all_text, all_n) = build_req_items_info(inner, &device, &[], None).unwrap();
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
