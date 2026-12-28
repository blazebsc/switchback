//! Session-level operations shared by the CLI and GUI.
//! Progress output goes through the `log` callback so front-ends can
//! render it however they like (terminal, GUI log pane, ...).

use crate::mtp::MtpClient;
use crate::Result;
use std::sync::atomic::{AtomicBool, Ordering};

macro_rules! progress {
    ($log:expr, $($arg:tt)*) => {
        $log(format!($($arg)*))
    };
}

/// Structured progress for front-ends with a progress bar. Total 0 means
/// indeterminate, the label and current item still describe the phase.
pub struct ProgressEvent {
    pub label: String,
    pub done: u64,
    pub total: u64,
    pub current: String,
}

impl ProgressEvent {
    pub fn phase(label: &str) -> Self {
        Self { label: label.to_string(), done: 0, total: 0, current: String::new() }
    }

    pub fn step(label: &str, current: String, done: u64, total: u64) -> Self {
        Self { label: label.to_string(), done, total, current }
    }
}

fn op_cancelled(cancel: &AtomicBool) -> bool {
    cancel.load(Ordering::Relaxed)
}

pub fn stock_init(client: &mut MtpClient<crate::transport::RusbTransport>, log: &mut dyn FnMut(String),) -> Result<crate::mtp::DeviceInfo> {
    client.open()?;
    let info = client.device_info()?;
    let _ = client.set_session_initiator_info();
    for fmt in [0xb982u32, 0xb984] {
        let _ = client.get_object_props_supported(fmt);
    }
    let _ = client.get_device_prop_desc(0xd402);
    match client.storage_info(0x0001_0001) {
        Ok(st) => progress!(log, "storage-info-first: {} (free {} / {})", st.description, st.free_bytes, st.max_capacity),
        Err(e) => progress!(log, "storage-info-first failed: {e}"),
    }
    for fmt in [0x3000u32, 0x3001, 0x3004, 0x3005, 0x3008, 0x3009, 0x300b, 0x3801, 0x3802, 0x3804, 0x3807, 0x3808, 0x380b, 0x380d, 0xb901, 0xb902, 0xb903, 0xb983, 0xba05, 0xba10, 0xba11, 0xba14, 0xba82, 0xb906, 0x3811, 0x3812] {
        let _ = client.get_object_props_supported(fmt);
    }
    Ok(info)
}

fn send_host_device_info(
    client: &mut MtpClient<crate::transport::RusbTransport>,
    device_data: &serde_json::Value,
    dummy: &str,
    security_level: &str,
    log: &mut dyn FnMut(String),
) -> Result<()> {
    let os_ver = device_data
        .get("OsVer")
        .and_then(|v| v.as_str())
        .unwrap_or("14")
        .to_string();
    let info = serde_json::json!({
        "OsType": "Android",
        "ModelName": "SmartSwitchPC",
        "OsVer": os_ver,
        "DisplayName": "SmartSwitchPC",
        "Dummy": dummy,
        "ConnectType": "pc",
        "SecurityLevel": security_level,
        "IsSSMBackupEnable": true,
    });
    let inner = serde_json::json!({
        "command": "send_file",
        "code": 0,
        "path": "/SmartSwitch/OtgAttached/HostDeviceInfo.json",
        "json": info.to_string(),
    });
    let resp = client.vendor_request_wrapped(&inner.to_string())?;
    progress!(
        log,
        "HostDeviceInfo sent (security {}) -> {}",
        security_level,
        resp.pointer("/data/count").map(|v| v.to_string()).unwrap_or_else(|| "ok".to_string())
    );
    Ok(())
}

fn prompt_phone_password(
    client: &mut MtpClient<crate::transport::RusbTransport>,
    kind: &str,
    log: &mut dyn FnMut(String),
) -> Result<()> {
    progress!(log, "Enter your 4 to 16 digit backup PIN on the phone screen when prompted.");
    let cmd = serde_json::json!({
        "command": "enhance_transfer",
        "code": 0,
        "type": kind,
    })
    .to_string();
    let mut shown = false;
    let mut last_error = String::new();
    for _ in 0..300 {
        let resp = match client.vendor_request_wrapped_polls(&cmd, 30) {
            Ok(resp) => resp,
            Err(e) => {
                let msg = e.to_string();
                if msg != last_error {
                    progress!(log, "Phone is busy; still waiting for the password prompt ({msg})");
                    last_error = msg;
                }
                std::thread::sleep(std::time::Duration::from_millis(1000));
                continue;
            }
        };
        last_error.clear();
        let status = resp
            .pointer("/data/status")
            .and_then(|v| v.as_str())
            .or_else(|| resp.get("status").and_then(|v| v.as_str()))
            .unwrap_or("");
        match status.to_uppercase().as_str() {
            "SUCCESS" => {
                progress!(log, "Phone accepted the backup password");
                return Ok(());
            }
            "FAIL" => return Err("phone rejected the password request".into()),
            "READY" => {
                if !shown {
                    progress!(log, "Password screen is open on the phone; waiting for confirmation");
                    shown = true;
                }
            }
            "BUSY" => shown = true,
            _ => {}
        }
        std::thread::sleep(std::time::Duration::from_millis(1000));
    }
    Err("timed out waiting for password entry on the phone".into())
}


pub fn mtp_probe_inner(client: &mut MtpClient<crate::transport::RusbTransport>, log: &mut dyn FnMut(String),) -> Result<()> {
    let info = stock_init(client, log)?;
    progress!(log, "manufacturer: {}", info.manufacturer);
    progress!(log, "model: {}", info.model);
    progress!(log, "serial: {}", info.serial_number);
    progress!(log, "device version: {}", info.device_version);
    progress!(log, "vendor extension: 0x{:08x} ({})", info.vendor_extension_id, info.extension_description);
    let vendor_ops: Vec<String> = info
        .operations_supported
        .iter()
        .filter(|op| **op >= 0x9000)
        .map(|op| format!("0x{op:04x}"))
        .collect();
    progress!(log, "vendor ops advertised: {}", vendor_ops.join(" "));
    for id in client.storage_ids()? {
        let st = client.storage_info(id)?;
        progress!(log, 
            "storage 0x{id:08x}: {} (free {} / {} bytes)",
            st.description, st.free_bytes, st.max_capacity
        );
        let handles = client.object_handles(id)?;
        progress!(log, "  objects: {} (first: {:?})", handles.len(), &handles[..handles.len().min(8)]);
        // Download one small sample object to prove the data path.
        for h in handles.iter().take(40) {
            let Ok(info) = client.object_info(*h) else { continue };
            if info.format_code == 0x3001 || info.size == 0 || info.size > 2_000_000 {
                continue;
            }
            progress!(log, 
                "  sample handle {h}: {:?} format=0x{:04x} size={} parent={} modified={}",
                info.filename, info.format_code, info.size, info.parent, info.modification_date
            );
            match client.get_object(*h) {
                Ok(bytes) => {
                    use sha2::{Digest, Sha256};
                    let digest = Sha256::digest(&bytes);
                    progress!(log, 
                        "  downloaded {} bytes, sha256={} (size match: {})",
                        bytes.len(),
                        digest.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                        bytes.len() as u64 == info.size
                    );
                    let safe: String = info.filename.chars().map(|c| if c.is_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect();
                    let path = format!("work/sample-{safe}");
                    if std::fs::write(&path, &bytes).is_ok() {
                        progress!(log, "  saved to {path}");
                    }
                }
                Err(e) => progress!(log, "  download failed: {e}"),
            }
            break;
        }
    }
    Ok(())
}


pub fn vendor_probe_inner(client: &mut MtpClient<crate::transport::RusbTransport>, log: &mut dyn FnMut(String),) -> Result<()> {
    let _info = stock_init(client, log)?;
    client.vendor_send_control(&[2])?;
    progress!(log, "9503 control [2] ok");
    client.vendor_send_control(&[3])?;
    progress!(log, "9503 control [3] ok");
    let resp = client.vendor_request_json(br#"{"command":"check_version","code":0,"version":"371001100"}"#)?;
    progress!(log, "check_version -> {}", serde_json::to_string_pretty(&resp)?);
    let resp = client.vendor_request_json(
        br#"{"command":"launch_ssm","features":{"header":true},"pc_info":{"AppVer":"4.3.24094_1","DualMediaSupport":true,"BigFolderMax":25000,"BrokenRestoreSupport":true},"code":0,"type":"PC"}"#,
    )?;
    progress!(log, "launch_ssm -> {}", serde_json::to_string_pretty(&resp)?);
    let resp = client.vendor_request_wrapped(
        "{\"command\":\"receive_file\",\"code\":0,\"path\":\"/SmartSwitch/OtgBackupTemp/DeviceInfo.json\"}",
    )?;
    progress!(log, 
        "receive_file(DeviceInfo.json) -> result={} model={}",
        resp.get("result").and_then(|v| v.as_str()).unwrap_or("?"),
        resp.pointer("/data/ModelName").and_then(|v| v.as_str()).unwrap_or("?")
    );
    let make_folder = |client: &mut MtpClient<crate::transport::RusbTransport>, name: &str| -> Result<serde_json::Value> {
        let inner = format!(
            "{{\"command\":\"make_folder\",\"code\":0,\"path\":[\"/SmartSwitch/OtgBackupTemp/{name}\"]}}"
        );
        client.vendor_request_wrapped(&inner)
    };
    let resp = make_folder(client, "DeviceInfoAck")?;
    progress!(log, "make_folder(DeviceInfoAck) -> {}", serde_json::to_string_pretty(&resp)?);
    let storage_id = client.storage_ids()?[0];
    let mut download = |client: &mut MtpClient<crate::transport::RusbTransport>, comps: &[&str], dest: &str| -> Result<()> {
        match client.find_path(storage_id, comps)? {
            Some(h) => {
                let info = client.object_info(h)?;
                let bytes = client.get_object(h)?;
                progress!(log, 
                    "downloaded {} ({} bytes, info size {}, match={}) -> {dest}",
                    info.filename,
                    bytes.len(),
                    info.size,
                    bytes.len() as u64 == info.size
                );
                std::fs::write(dest, &bytes)?;
                Ok(())
            }
            None => {
                progress!(log, "not found yet: {}", comps.join("/"));
                Ok(())
            }
        }
    };
    make_folder(client, "GetBigFolderMax")?;
    // Generated files land directly in OtgBackupTemp/, not in the trigger folder.
    for _ in 0..60 {
        if client.find_path(storage_id, &["SmartSwitch", "OtgBackupTemp", "BigFolderMax.json"])?.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    download(client, &["SmartSwitch", "OtgBackupTemp", "BigFolderMax.json"], "work/BigFolderMax.json")?;
    make_folder(client, "MakeMediaList")?;
    // Phone generates Media_List.json asynchronously after the folder signal.
    for _ in 0..60 {
        if client.find_path(storage_id, &["SmartSwitch", "OtgBackupTemp", "Media_List.json"])?.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    download(client, &["SmartSwitch", "OtgBackupTemp", "Media_List.json"], "work/Media_List.json")?;
    let resp = client.vendor_request_wrapped("{\"command\":\"check_app_status\",\"code\":0}")?;
    progress!(log, "check_app_status -> {}", serde_json::to_string_pretty(&resp)?);
    let resp = client.vendor_request_wrapped("{\"command\":\"get_updated_items\",\"code\":0}")?;
    progress!(log, "get_updated_items -> {} bytes", serde_json::to_string(&resp).unwrap_or_default().len());
    let resp = make_folder(client, "RequestBackup")?;
    progress!(log, "make_folder(RequestBackup) -> {}", serde_json::to_string_pretty(&resp)?);
    Ok(())
}


pub fn mtp_send_probe_inner(client: &mut MtpClient<crate::transport::RusbTransport>, log: &mut dyn FnMut(String),) -> Result<()> {
    let _info = stock_init(client, log)?;
    let storage_id = client.storage_ids()?[0];
    let content = b"switchback probe file - safe to delete\n".as_slice();
    let filename = "switchback-probe.txt";
    let handle = client.send_object(
        storage_id,
        0x3004, // text
        0xFFFF_FFFF, // parent: root (Samsung rejects parent=0 here)
        filename,
        content,
        "20261219T160000",
        "20261219T160000",
    )?;
    progress!(log, "sent {filename} -> handle {handle}");
    for h in client.object_handles(storage_id)? {
        let Ok(info) = client.object_info(h) else { continue };
        if info.filename == filename {
            let back = client.get_object(h)?;
            progress!(log, 
                "read back handle {h}: {} bytes, match={}",
                back.len(),
                back == content
            );
            break;
        }
    }
    Ok(())
}


#[derive(Clone, Copy)]
pub enum DownloadMode<'a> {
    Normal(&'a [u8; 16]),
    PasswordRaw,
    PasswordEncrypt(&'a str),
}

fn looks_like_plaintext(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"\x1f\x8b")
        || bytes.starts_with(b"\x89PNG")
        || bytes.starts_with(b"\xff\xd8\xff")
        || bytes.starts_with(b"SQLite format 3")
        || bytes.starts_with(b"%PDF-")
        || bytes.starts_with(b"<?xml")
        || bytes.starts_with(b"{")
        || bytes.starts_with(b"[")
    {
        return true;
    }
    let sample = &bytes[..bytes.len().min(64)];
    sample.iter().filter(|b| b.is_ascii_graphic() || **b == b' ' || **b == b'\n' || **b == b'\r' || **b == b'\t').count() >= sample.len().saturating_sub(1)
}

#[allow(clippy::too_many_arguments)]
pub fn download_folder(client: &mut MtpClient<crate::transport::RusbTransport>,
    storage_id: u32,
    parent: u32,
    rel: &std::path::Path,
    out_cat: &std::path::Path,
    mode: DownloadMode<'_>,
    files: &mut Vec<String>,
    total: &mut u64,
    events: &mut dyn FnMut(ProgressEvent),
    cancel: &AtomicBool,
) -> Result<()> {
    // Collect first so progress knows the folder total before downloading.
    // Ponytail: extra ObjectInfo round trip per file, fine at current counts.
    let mut entries: Vec<(u32, String, u64)> = Vec::new();
    fn collect_folder(
        client: &mut MtpClient<crate::transport::RusbTransport>,
        storage_id: u32,
        parent: u32,
        rel: &std::path::Path,
        entries: &mut Vec<(u32, String, u64)>,
    ) -> Result<()> {
        for h in client.object_handles_in(storage_id, parent)? {
            let Ok(info) = client.object_info(h) else { continue };
            let child_rel = rel.join(&info.filename);
            if info.format_code == 0x3001 {
                collect_folder(client, storage_id, h, &child_rel, entries)?;
            } else {
                entries.push((h, child_rel.to_string_lossy().replace('\\', "/"), info.size));
            }
        }
        Ok(())
    }
    collect_folder(client, storage_id, parent, rel, &mut entries)?;
    let folder_total: u64 = entries.iter().map(|e| e.2).sum();
    let mut done: u64 = 0;
    for (h, rel_str, _size) in entries {
        if op_cancelled(cancel) {
            return Err("cancelled by user".into());
        }
        // ponytail: whole-file in memory; stream when large APKs matter.
        let bytes = client.get_object(h)?;
        let out_path = out_cat.join(&rel_str);
        match mode {
            DownloadMode::Normal(key) => {
                crate::backup::write_encrypted_file(&out_path, &bytes, key)?;
            }
            DownloadMode::PasswordRaw => {
                // Phone already encrypted the staged files in password mode.
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&out_path, &bytes)?;
            }
            DownloadMode::PasswordEncrypt(dummy_key) => {
                let category = out_cat.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                if crate::backup::is_media_category(category) || bytes.is_empty() {
                    // Stock password backups leave multimedia files unencrypted.
                    std::fs::write(&out_path, &bytes)?;
                } else {
                    let ct = crate::backup::encrypt_level3(&bytes, dummy_key, crate::backup::KDF_SHA1)?;
                    std::fs::write(&out_path, &ct)?;
                }
            }
        }
        *total += bytes.len() as u64;
        done += bytes.len() as u64;
        files.push(rel_str.clone());
        events(ProgressEvent::step("Downloading backup", rel_str, done, folder_total));
    }
    Ok(())
}


#[allow(clippy::too_many_arguments)]
pub fn backup_inner(client: &mut MtpClient<crate::transport::RusbTransport>,
    out: &std::path::Path,
    categories: &[String],
    skip_export: bool,
    password: Option<&str>,
    log: &mut dyn FnMut(String),
    events: &mut dyn FnMut(ProgressEvent),
    cancel: &AtomicBool,
) -> Result<()> {
    if let Some(pin) = password {
        crate::backup::validate_pin(pin)?;
    }
    events(ProgressEvent::phase("Connecting to phone"));
    let _info = stock_init(client, log)?;
    client.vendor_send_control(&[2])?;
    client.vendor_send_control(&[3])?;
    let drained = client.vendor_drain_pending()?;
    if drained > 0 {
        progress!(log, "drained {drained} stale vendor bytes");
    }
    let resp = client.vendor_request_json(br#"{"command":"check_version","code":0,"version":"371001100"}"#)?;
    progress!(log, 
        "check_version -> {}",
        resp.pointer("/data/version").and_then(|v| v.as_str()).unwrap_or("?")
    );
    let resp = client.vendor_request_json(
        br#"{"command":"launch_ssm","features":{"header":true},"pc_info":{"AppVer":"4.3.24094_1","DualMediaSupport":true,"BigFolderMax":25000,"BrokenRestoreSupport":true},"code":0,"type":"PC"}"#,
    )?;
    let dummy = resp
        .pointer("/data/dummy")
        .and_then(|v| v.as_str())
        .ok_or("launch_ssm response carries no dummy")?
        .to_string();
    progress!(log, "launch_ssm ok (dummy {}…)", &dummy[..dummy.len().min(8)]);
    let key = crate::backup::derive_key(&dummy);
    let resp = receive_device_info(client, log)?;
    let device_data = resp.get("data").cloned().unwrap_or(serde_json::Value::Null);
    let model = device_data
        .get("ModelName")
        .and_then(|v| v.as_str())
        .unwrap_or("SM-S911B")
        .to_string();
    let display_name = device_data
        .get("DisplayName")
        .and_then(|v| v.as_str())
        .unwrap_or(&model)
        .to_string();
    let dummy_key = password.map(|pin| crate::backup::derive_password_dummy(pin, &dummy));
    if password.is_some() {
        send_host_device_info(client, &device_data, &dummy, "LEVEL_3", log)?;
        prompt_phone_password(client, "BACKUP", log)?;
    }
    let make_folder = |client: &mut MtpClient<crate::transport::RusbTransport>, name: &str| -> Result<serde_json::Value> {
        let inner = format!("{{\"command\":\"make_folder\",\"code\":0,\"path\":[\"/SmartSwitch/OtgBackupTemp/{name}\"]}}");
        client.vendor_request_wrapped(&inner)
    };
    make_folder(client, "DeviceInfoAck")?;
    let storage_id = client.storage_ids()?[0];
    make_folder(client, "GetBigFolderMax")?;
    for _ in 0..60 {
        if client.find_path(storage_id, &["SmartSwitch", "OtgBackupTemp", "BigFolderMax.json"])?.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    make_folder(client, "MakeMediaList")?;
    for _ in 0..120 {
        if client.find_path(storage_id, &["SmartSwitch", "OtgBackupTemp", "Media_List.json"])?.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let resp = client.vendor_request_wrapped("{\"command\":\"check_app_status\",\"code\":0}")?;
    progress!(log, "check_app_status -> {}", serde_json::to_string_pretty(&resp)?);
    // Stock then fetches get_updated_items and uploads a filtered
    // ReqItemsInfo.json (standard MTP SendObject) before RequestBackup.
    // Best-effort: on timeout the phone still exports its default set.
    let security_level = if password.is_some() { Some("LEVEL_3") } else { None };
    let mut req_items_text: Option<String> = None;
    match client.vendor_request_wrapped_polls("{\"command\":\"get_updated_items\",\"code\":0}", 1500) {
        Ok(resp) => {
            let inner = resp
                .pointer("/data/json")
                .and_then(|v| v.as_str())
                .or_else(|| resp.get("json").and_then(|v| v.as_str()))
                .unwrap_or("");
            match crate::backup::build_req_items_info(inner, &device_data, categories, security_level) {
                Ok((text, count)) => {
                    req_items_text = Some(text.clone());
                    progress!(log, "ReqItemsInfo: {count} items, {} bytes", text.len());
                    if let Ok(Some(staging)) = client.find_path(storage_id, &["SmartSwitch", "OtgBackupTemp"]) {
                        if let Ok(handles) = client.object_handles_in(storage_id, staging) {
                            for h in handles {
                                let Ok(info) = client.object_info(h) else { continue };
                                if info.filename == "ReqItemsInfo.json" {
                                    let _ = client.delete_object(h);
                                }
                            }
                        }
                        match client.send_object(storage_id, 0x3000, staging, "ReqItemsInfo.json", text.as_bytes(), "20261219T160000", "20261219T160000") {
                            Ok(h) => progress!(log, "uploaded ReqItemsInfo.json -> handle {h}"),
                            Err(e) => progress!(log, "ReqItemsInfo upload failed: {e}"),
                        }
                    }
                }
                Err(e) => progress!(log, "ReqItemsInfo build skipped: {e}"),
            }
        }
        Err(e) => progress!(log, "get_updated_items skipped: {e}"),
    }
    let _ = client.vendor_drain_pending();
    if skip_export {
        progress!(log, "--skip-export: downloading already-staged categories");
    } else {
        make_folder(client, "RequestBackup")?;
    }
    progress!(log, "RequestBackup signaled; waiting for staging to stabilize...");
    events(ProgressEvent::phase("Phone is preparing the backup. Keep the phone unlocked"));
    // Completion detection: the phone holds BACKUP/BACKUP_START until
    // BnRDone, so status alone never flips. Instead watch the total
    // staged size of the selected categories (plain MTP reads) and stop
    // after it is unchanged for 3 consecutive samples.
    let staging_root = client
        .find_path(storage_id, &["SmartSwitch", "OtgBackupTemp"])?
        .ok_or("OtgBackupTemp folder not found")?;
    let mut last_size: Option<u64> = None;
    let mut stable = 0;
    let mut last_status = String::new();
    for poll_i in 0..240 {
        if op_cancelled(cancel) {
            return Err("cancelled by user".into());
        }
        if skip_export {
            break;
        }
        let mut total: u64 = 0;
        let mut size_err = false;
        if categories.is_empty() {
            match client.object_handles_in(storage_id, staging_root) {
                Ok(handles) => {
                    for h in handles {
                        let Ok(info) = client.object_info(h) else { continue };
                        if info.format_code == 0x3001 && info.filename != "progInfo" {
                            total += client.folder_total_size(storage_id, h).unwrap_or(0);
                        }
                    }
                }
                Err(_) => size_err = true,
            }
        } else {
            for cat in categories {
                match client.find_path(storage_id, &["SmartSwitch", "OtgBackupTemp", cat]) {
                    Ok(Some(h)) => total += client.folder_total_size(storage_id, h).unwrap_or(0),
                    Ok(None) => {}
                    Err(_) => size_err = true,
                }
            }
        }
        if size_err {
            progress!(log, "staging size sample failed; proceeding to download");
            break;
        }
        if poll_i % 6 == 0 {
            progress!(log, "  staging[{poll_i}]: {total} bytes (stable x{stable})");
            events(ProgressEvent::step("Phone is preparing the backup", format!("{total} bytes staged"), total, 0));
            if let Ok(resp) = client.vendor_request_wrapped_polls("{\"command\":\"check_app_status\",\"code\":0}", 30) {
                let (status, sub) = (
                    resp.pointer("/data/status").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    resp.pointer("/data/substatus").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                );
                if status != last_status {
                    progress!(log, "  status: {status}/{sub}");
                    last_status = status;
                }
            }
        }
        match last_size {
            Some(prev) if prev == total && total > 0 => stable += 1,
            _ => stable = 0,
        }
        last_size = Some(total);
        if stable >= 3 {
            progress!(log, "staging stable at {total} bytes");
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
    // Download staged categories, encrypting each file with the session dummy key.
    let mut items: Vec<(String, u64)> = Vec::new();
    let mut total_size: u64 = 0;
    let mut cat_handles: Vec<(u32, String)> = Vec::new();
    let mut grand_total: u64 = 0;
    for h in client.object_handles_in(storage_id, staging_root)? {
        let Ok(info) = client.object_info(h) else { continue };
        if info.format_code != 0x3001 {
            continue;
        }
        let cat = info.filename.clone();
        if cat == "progInfo" || (!categories.is_empty() && !categories.contains(&cat.to_uppercase())) {
            continue;
        }
        grand_total += client.folder_total_size(storage_id, h).unwrap_or(0);
        cat_handles.push((h, cat));
    }
    let phone_encrypted = if password.is_some() {
        let mut sample_encrypted = false;
        let mut sample_plain = false;
        if let Some(dk) = dummy_key.as_deref() {
            'sample: for (h, cat) in &cat_handles {
                if crate::backup::is_media_category(cat) {
                    continue;
                }
                let Ok(handles) = client.object_handles_in(storage_id, *h) else {
                    continue;
                };
                for fh in handles {
                    let Ok(info) = client.object_info(fh) else { continue };
                    if info.format_code == 0x3001 || info.size == 0 || info.size > 2_000_000 {
                        continue;
                    }
                    let Ok(bytes) = client.get_object(fh) else { continue };
                    for kdf in [crate::backup::KDF_SHA1, crate::backup::KDF_SHA512] {
                        if let Ok(pt) = crate::backup::decrypt_level3(&bytes, dk, kdf) {
                            if looks_like_plaintext(&pt) {
                                sample_encrypted = true;
                                break 'sample;
                            }
                        }
                    }
                    if looks_like_plaintext(&bytes) {
                        sample_plain = true;
                        break 'sample;
                    }
                    break;
                }
            }
        }
        let manifest = client
            .find_path(storage_id, &["SmartSwitch", "OtgBackupTemp", crate::backup::MANIFEST_FILE])?
            .is_some();
        let encrypted = if sample_encrypted {
            true
        } else if sample_plain {
            false
        } else {
            manifest
        };
        progress!(
            log,
            "password mode: phone staged {} files",
            if encrypted { "encrypted" } else { "plaintext" }
        );
        encrypted
    } else {
        false
    };
    let mut base_done: u64 = 0;
    for (h, cat) in &cat_handles {
        events(ProgressEvent::phase(&format!("Downloading {cat}")));
        let out_cat = out.join(cat);
        let mut files: Vec<String> = Vec::new();
        let before = total_size;
        {
            let mut remap = |ev: ProgressEvent| {
                events(ProgressEvent::step("Downloading backup", ev.current, base_done + ev.done, grand_total));
            };
            let mode = match (password, phone_encrypted) {
                (Some(_), true) => DownloadMode::PasswordRaw,
                (Some(_), false) => {
                    DownloadMode::PasswordEncrypt(dummy_key.as_deref().unwrap_or(""))
                }
                (None, _) => DownloadMode::Normal(&key),
            };
            download_folder(client, storage_id, *h, std::path::Path::new(""), &out_cat, mode, &mut files, &mut total_size, &mut remap, cancel)?;
        }
        base_done += total_size - before;
        progress!(log, "category {cat}: {} files", files.len());
        if let Some(first) = files.first() {
            items.push((format!("{cat}/{first}"), files.len() as u64));
        }
    }
    // Root metadata files stock keeps in the backup folder.
    let allowed_root = [
        "SmartSwitchBackup.json",
        "SmartSwitchBackup_back.json",
        "ReqItemsInfo.json",
        crate::backup::MANIFEST_FILE,
        "SSMDummyValue.xml",
        "SSMDummyValue.exml",
    ];
    let mut smart_switch_backup: Option<Vec<u8>> = None;
    if let Ok(handles) = client.object_handles_in(storage_id, staging_root) {
        for h in handles {
            let Ok(info) = client.object_info(h) else { continue };
            if info.format_code == 0x3001 || !allowed_root.contains(&info.filename.as_str()) {
                continue;
            }
            if let Ok(bytes) = client.get_object(h) {
                if info.filename == "SmartSwitchBackup.json" {
                    smart_switch_backup = Some(bytes.clone());
                }
                std::fs::write(out.join(&info.filename), &bytes)?;
                progress!(log, "copied staging file {}", info.filename);
            }
        }
    }
    if let Some(text) = &req_items_text {
        std::fs::write(out.join("ReqItemsInfo.json"), text)?;
    }
    if let Some(bytes) = &smart_switch_backup {
        if !out.join("SmartSwitchBackup_back.json").exists() {
            std::fs::write(out.join("SmartSwitchBackup_back.json"), bytes)?;
        }
    }
    if let Some(pin) = password {
        let manifest_path = out.join(crate::backup::MANIFEST_FILE);
        if !manifest_path.exists() {
            std::fs::write(&manifest_path, crate::backup::encrypt_manifest(pin, &dummy))?;
            progress!(log, "wrote password Manifest.exml");
        } else {
            progress!(log, "kept phone-generated Manifest.exml");
        }
    }
    crate::backup::write_history_xml(
        &out.join("backupHistoryInfo.xml"),
        &dummy,
        &model,
        &display_name,
        &crate::backup::iso_now(),
        total_size,
        &items,
        password.is_some(),
    )?;
    let _ = make_folder(client, "BnRDone");
    progress!(log, "backup written to {} ({} bytes plaintext)", out.display(), total_size);
    Ok(())
}


/// Connect, start the phone app session, and read the phone's item list
/// without transferring anything. Lets the GUI show category choices with
/// sizes before a backup begins. Mirrors the backup prefix on purpose, so
/// the verified backup flow stays untouched.
/// Ask the phone app for DeviceInfo.json. The phone app only answers
/// after the user taps through its prompt, so warn first and retry
/// once when the first attempt times out instead of failing outright.
fn receive_device_info(client: &mut MtpClient<crate::transport::RusbTransport>,
    log: &mut dyn FnMut(String),
) -> Result<serde_json::Value> {
    progress!(log, "Waiting for the phone app. Unlock the phone and tap its prompt if one appears.");
    let request = "{\"command\":\"receive_file\",\"code\":0,\"path\":\"/SmartSwitch/OtgBackupTemp/DeviceInfo.json\"}";
    match client.vendor_request_wrapped(request) {
        Ok(v) => Ok(v),
        Err(e) => {
            progress!(log, "Phone did not answer yet ({e}). Tap the prompt on the phone, retrying once.");
            client.vendor_request_wrapped(request)
        }
    }
}


pub fn fetch_item_categories(client: &mut MtpClient<crate::transport::RusbTransport>,
    log: &mut dyn FnMut(String),
) -> Result<Vec<crate::backup::ItemCategory>> {
    let _info = stock_init(client, log)?;
    client.vendor_send_control(&[2])?;
    client.vendor_send_control(&[3])?;
    let drained = client.vendor_drain_pending()?;
    if drained > 0 {
        progress!(log, "drained {drained} stale vendor bytes");
    }
    let resp = client.vendor_request_json(br#"{"command":"check_version","code":0,"version":"371001100"}"#)?;
    progress!(log,
        "check_version -> {}",
        resp.pointer("/data/version").and_then(|v| v.as_str()).unwrap_or("?")
    );
    let resp = client.vendor_request_json(
        br#"{"command":"launch_ssm","features":{"header":true},"pc_info":{"AppVer":"4.3.24094_1","DualMediaSupport":true,"BigFolderMax":25000,"BrokenRestoreSupport":true},"code":0,"type":"PC"}"#,
    )?;
    progress!(log,
        "launch_ssm -> status={}",
        resp.pointer("/data/status").and_then(|v| v.as_str()).unwrap_or("?")
    );
    let _device_data = receive_device_info(client, log)?;
    let make_folder = |client: &mut MtpClient<crate::transport::RusbTransport>, name: &str| -> Result<serde_json::Value> {
        let inner = format!("{{\"command\":\"make_folder\",\"code\":0,\"path\":[\"/SmartSwitch/OtgBackupTemp/{name}\"]}}");
        client.vendor_request_wrapped(&inner)
    };
    make_folder(client, "DeviceInfoAck")?;
    let storage_id = client.storage_ids()?[0];
    make_folder(client, "GetBigFolderMax")?;
    for _ in 0..60 {
        if client.find_path(storage_id, &["SmartSwitch", "OtgBackupTemp", "BigFolderMax.json"])?.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    make_folder(client, "MakeMediaList")?;
    for _ in 0..120 {
        if client.find_path(storage_id, &["SmartSwitch", "OtgBackupTemp", "Media_List.json"])?.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let resp = client.vendor_request_wrapped_polls("{\"command\":\"get_updated_items\",\"code\":0}", 200)?;
    let inner = resp
        .pointer("/data/json")
        .and_then(|v| v.as_str())
        .or_else(|| resp.get("json").and_then(|v| v.as_str()))
        .unwrap_or("");
    if inner.is_empty() {
        return Err("get_updated_items returned no data".into());
    }
    let cats = crate::backup::parse_item_categories(inner)?;
    let total_count: u64 = cats.iter().map(|c| c.count).sum();
    progress!(log, "categories: {} types, {total_count} items", cats.len());
    Ok(cats)
}


/// One entry in a phone folder listing.
pub struct DeviceEntry {
    pub name: String,
    pub is_folder: bool,
    pub size: u64,
}

/// List one folder on the phone by path components from storage root.
/// Empty path lists the root.
pub fn list_device_folder(client: &mut MtpClient<crate::transport::RusbTransport>,
    path: &[String],
    log: &mut dyn FnMut(String),
) -> Result<Vec<DeviceEntry>> {
    let _info = stock_init(client, log)?;
    let storage_id = client.storage_ids()?[0];
    let parent = if path.is_empty() {
        0xFFFF_FFFF
    } else {
        let comps: Vec<&str> = path.iter().map(|s| s.as_str()).collect();
        client.find_path(storage_id, &comps)?.ok_or("folder not found on phone")?
    };
    let mut out = Vec::new();
    for h in client.object_handles_in(storage_id, parent)? {
        let Ok(info) = client.object_info(h) else { continue };
        out.push(DeviceEntry {
            name: info.filename.clone(),
            is_folder: info.format_code == 0x3001,
            size: info.size,
        });
    }
    out.sort_by(|a, b| b.is_folder.cmp(&a.is_folder).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

/// Download one phone file to a local path, plain (not encrypted).
/// This is the user pulling a photo or video off the device.
pub fn pull_device_file(client: &mut MtpClient<crate::transport::RusbTransport>,
    path: &[String],
    name: &str,
    dest: &std::path::Path,
    log: &mut dyn FnMut(String),
    events: &mut dyn FnMut(ProgressEvent),
    cancel: &AtomicBool,
) -> Result<()> {
    let _info = stock_init(client, log)?;
    let storage_id = client.storage_ids()?[0];
    let mut comps: Vec<&str> = path.iter().map(|s| s.as_str()).collect();
    comps.push(name);
    let handle = client.find_path(storage_id, &comps)?.ok_or("file not found on phone")?;
    let info = client.object_info(handle)?;
    // ponytail: whole-file in memory, same as backup downloads.
    let bytes = client.get_object(handle)?;
    if op_cancelled(cancel) {
        return Err("cancelled by user".into());
    }
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(dest, &bytes)?;
    events(ProgressEvent::step("Pulling from phone", name.to_string(), bytes.len() as u64, info.size));
    progress!(log, "pulled {name} ({} bytes) to {}", bytes.len(), dest.display());
    Ok(())
}


#[allow(clippy::too_many_arguments)]
pub fn restore_inner(client: &mut MtpClient<crate::transport::RusbTransport>,
    backup_dir: &std::path::Path,
    summary: &crate::backup::BackupSummary,
    categories: &[String],
    password: Option<&str>,
    phone_decrypt_requested: bool,
    log: &mut dyn FnMut(String),
    events: &mut dyn FnMut(ProgressEvent),
    cancel: &AtomicBool,
) -> Result<()> {
    if summary.encrypted {
        let pin = password.ok_or("backup is password protected; enter the backup password")?;
        crate::backup::verify_backup_password(summary, pin)?;
    }
    events(ProgressEvent::phase("Connecting to phone"));
    let _info = stock_init(client, log)?;
    client.vendor_send_control(&[2])?;
    client.vendor_send_control(&[3])?;
    let drained = client.vendor_drain_pending()?;
    if drained > 0 {
        progress!(log, "drained {drained} stale vendor bytes");
    }
    let resp = client.vendor_request_json(br#"{"command":"check_version","code":0,"version":"371001100"}"#)?;
    progress!(log, 
        "check_version -> {}",
        resp.pointer("/data/version").and_then(|v| v.as_str()).unwrap_or("?")
    );
    let resp = client.vendor_request_json(
        br#"{"command":"launch_ssm","features":{"header":true},"pc_info":{"AppVer":"4.3.24094_1","DualMediaSupport":true,"BigFolderMax":25000,"BrokenRestoreSupport":true},"code":0,"type":"PC"}"#,
    )?;
    progress!(log, 
        "launch_ssm -> status={}",
        resp.pointer("/data/status").and_then(|v| v.as_str()).unwrap_or("?")
    );
    let resp = receive_device_info(client, log)?;
    let device_data = resp.get("data").cloned().unwrap_or(serde_json::Value::Null);
    let target_model = resp
        .pointer("/data/ModelName")
        .and_then(|v| v.as_str())
        .unwrap_or("?")
        .to_string();
    progress!(log, "target model: {target_model} (backup from {})", summary.model);
    let phone_decrypt = summary.encrypted && phone_decrypt_requested;
    if phone_decrypt {
        send_host_device_info(client, &device_data, &summary.dummy, "LEVEL_3", log)?;
    }
    let make_folder = |client: &mut MtpClient<crate::transport::RusbTransport>, name: &str| -> Result<serde_json::Value> {
        let inner = format!("{{\"command\":\"make_folder\",\"code\":0,\"path\":[\"/SmartSwitch/OtgBackupTemp/{name}\"]}}");
        client.vendor_request_wrapped(&inner)
    };
    make_folder(client, "DeviceInfoAck")?;
    let storage_id = client.storage_ids()?[0];
    let staging_root = client
        .find_path(storage_id, &["SmartSwitch", "OtgBackupTemp"])?
        .ok_or("OtgBackupTemp folder not found")?;
    if phone_decrypt {
        for h in client.object_handles_in(storage_id, staging_root)? {
            if let Ok(info) = client.object_info(h) {
                if info.filename == crate::backup::MANIFEST_FILE {
                    let _ = client.delete_object(h);
                }
            }
        }
        let manifest = summary
            .manifest
            .as_ref()
            .ok_or("encrypted backup has no Manifest.exml")?;
        client.send_object(
            storage_id,
            0x3000,
            staging_root,
            crate::backup::MANIFEST_FILE,
            manifest,
            "20261219T160000",
            "20261219T160000",
        )?;
        prompt_phone_password(client, "RESTORE", log)?;
    }
    // Restore requires ReqItemsInfo.json in staging: fetch the phone's
    // updated-items JSON and upload it back as that file.
    match client.vendor_request_wrapped("{\"command\":\"get_updated_items\",\"code\":0}") {
        Ok(resp) => {
            let inner = resp
                .pointer("/data/json")
                .and_then(|v| v.as_str())
                .or_else(|| resp.get("json").and_then(|v| v.as_str()))
                .unwrap_or("");
            if !inner.is_empty() {
                progress!(log, "get_updated_items inner json: {} bytes", inner.len());
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(inner) {
                    match &parsed {
                        serde_json::Value::Object(m) => {
                            progress!(log, "  keys: {:?}", m.keys().collect::<Vec<_>>());
                        }
                        serde_json::Value::Array(a) => progress!(log, "  array len {}", a.len()),
                        _ => {}
                    }
                }
                std::fs::write("work/ReqItemsInfo.json", inner)?;
                for h in client.object_handles_in(storage_id, staging_root)? {
                    let Ok(info) = client.object_info(h) else { continue };
                    if info.filename == "ReqItemsInfo.json" {
                        let _ = client.delete_object(h);
                    }
                }
                let sent = client.send_object(
                    storage_id,
                    0x3000,
                    staging_root,
                    "ReqItemsInfo.json",
                    inner.as_bytes(),
                    "20261219T160000",
                    "20261219T160000",
                )?;
                progress!(log, "uploaded ReqItemsInfo.json -> handle {sent}");
            }
        }
        Err(e) => progress!(log, "get_updated_items skipped: {e}"),
    }
    let dates = ("20261219T160000", "20261219T160000");
    events(ProgressEvent::phase("Uploading backup to phone"));
    let mut upload_total: u64 = 0;
    for (cat, files) in &summary.categories {
        if !categories.is_empty() && !categories.contains(&cat.to_uppercase()) {
            continue;
        }
        for f in files {
            upload_total += std::fs::metadata(f).map(|m| m.len()).unwrap_or(0);
        }
    }
    let mut uploaded: u64 = 0;
    // Upload decrypted category files into staging.
    for (cat, files) in &summary.categories {
        if !categories.is_empty() && !categories.contains(&cat.to_uppercase()) {
            continue;
        }
        let cat_handle = match client.find_path(storage_id, &["SmartSwitch", "OtgBackupTemp", cat])? {
            Some(h) => h,
            None => {
                let h = client.send_object(storage_id, 0x3001, staging_root, cat, &[], dates.0, dates.1)?;
                client.find_path(storage_id, &["SmartSwitch", "OtgBackupTemp", cat])?.unwrap_or(h)
            }
        };
        for file in files {
            let rel = file
                .strip_prefix(backup_dir.join(cat))
                .unwrap_or(file.as_path());
            // Navigate/create subfolders for nested rel paths.
            let mut parent = cat_handle;
            let comps: Vec<std::ffi::OsString> = rel.components().map(|c| c.as_os_str().to_os_string()).collect();
            for dir in &comps[..comps.len().saturating_sub(1)] {
                let dir_name = dir.to_string_lossy().to_string();
                let mut found = None;
                for h in client.object_handles_in(storage_id, parent)? {
                    let Ok(info) = client.object_info(h) else { continue };
                    if info.filename == dir_name {
                        found = Some(h);
                        break;
                    }
                }
                parent = match found {
                    Some(h) => h,
                    None => {
                        let h = client.send_object(storage_id, 0x3001, parent, &dir_name, &[], dates.0, dates.1)?;
                        client.object_handles_in(storage_id, parent).ok().and_then(|hs| {
                            hs.into_iter().find(|_| false)
                        }).unwrap_or(h)
                    }
                };
            }
            let filename = comps.last().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            // Replace any same-name staging copy (regenerable cache only;
            // the host backup folder is the source of truth).
            for h in client.object_handles_in(storage_id, parent)? {
                let Ok(info) = client.object_info(h) else { continue };
                if info.filename == filename {
                    progress!(log, "deleting existing staging {cat}/{filename} (handle {h})");
                    let _ = client.delete_object(h);
                }
            }
            if op_cancelled(cancel) {
                return Err("cancelled by user".into());
            }
            let plain = if phone_decrypt {
                std::fs::read(file)?
            } else {
                crate::backup::decrypt_backup_file_with(summary, file, password)?
            };
            let fmt = if filename.ends_with(".apk") { 0xB802 } else { 0x3000 };
            let sent = client.send_object(storage_id, fmt, parent, &filename, &plain, dates.0, dates.1)?;
            progress!(log, "uploaded {cat}/{filename} -> handle {sent} ({} bytes)", plain.len());
            uploaded += plain.len() as u64;
            events(ProgressEvent::step("Uploading backup to phone", format!("{cat}/{filename}"), uploaded, upload_total));
        }
    }
    make_folder(client, "RequestRestore")?;
    progress!(log, "RequestRestore signaled; polling status...");
    events(ProgressEvent::phase("Phone is restoring. Watch your phone screen"));
    // check_app_status reports IDLE for every state except BACKUP_START;
    // the restore window is visible only via substatus transitions
    // (RESTORE_START -> TRANSFER_END -> DEV_CONNECTED), so poll fast
    // at first and stop once we have seen RESTORE_START then a later state.
    let mut last_state = String::new();
    let mut saw_restore_start = false;
    let mut transfer_end_polls = 0usize;
    for poll_i in 0..600 {
        if op_cancelled(cancel) {
            return Err("cancelled by user".into());
        }
        let resp = match client.vendor_request_wrapped_polls("{\"command\":\"check_app_status\",\"code\":0}", 10) {
            Ok(r) => r,
            Err(e) => {
                progress!(log, "status poll failed ({e}); stopping poll");
                break;
            }
        };
        let (status, sub) = (
            resp.pointer("/data/status").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            resp.pointer("/data/substatus").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        );
        let state = format!("{status}/{sub}");
        if state != last_state || poll_i % 20 == 0 {
            progress!(log, "  status[{poll_i}]: {state}");
            last_state = state;
        }
        if status.contains("COMPLETE") || sub.contains("COMPLETE") || sub.contains("DONE") {
            break;
        }
        // TRANSFER_END is entered at restoreStart, before _doRestore runs,
        // and persists until BnRDone/disconnect, so completion is
        // "TRANSFER_END seen for a while", not a later DEV_CONNECTED.
        if saw_restore_start && sub == "DEV_CONNECTED" {
            progress!(log, "restore transition observed ({sub}); done");
            break;
        }
        if sub == "RESTORE_START" || sub == "TRANSFER_END" {
            saw_restore_start = true;
            transfer_end_polls += 1;
            if transfer_end_polls >= 10 {
                progress!(log, "restore in TRANSFER_END for {transfer_end_polls} polls; assuming done");
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(if poll_i < 120 { 200 } else { 5000 }));
    }
    // Trigger install of any restored APKs staged by the phone.
    match client.vendor_request_wrapped("{\"command\":\"post_install\",\"code\":0}") {
        Ok(resp) => progress!(log, 
            "post_install -> status={}",
            resp.pointer("/data/status").and_then(|v| v.as_str()).unwrap_or("?")
        ),
        Err(e) => progress!(log, "post_install skipped: {e}"),
    }
    std::thread::sleep(std::time::Duration::from_secs(2));
    let _ = make_folder(client, "BnRDone");
    progress!(log, "restore finished (BnRDone signaled)");
    Ok(())
}

