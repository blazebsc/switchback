#![cfg_attr(all(windows, feature = "gui"), windows_subsystem = "windows")]

use switchback::backup::{derive_key, generate_dummy};
use switchback::mtp::MtpClient;
use switchback::session_api::{backup_inner, fetch_item_categories, list_device_folder, mtp_probe_inner, mtp_send_probe_inner, pull_device_file, restore_inner, stock_init, vendor_probe_inner};
use switchback::session::ReliableSession;
use switchback::ssm::SsmClient;
use switchback::transport;
use switchback::Result;

#[cfg(feature = "gui")]
mod gui;

fn usage() {
    eprintln!("switchback <devices|probe|mtp>");
    eprintln!("  devices  list Samsung / USB-accessory devices");
    eprintln!("  probe    AOA handshake + negotiation + SSM version/dummy/status");
    eprintln!("  mtp      MTP session probe (phone in File Transfer mode)");
    eprintln!("  mtp-send send a probe file to the phone and read it back");
    eprintln!("  vendor   vendor-ext session: control + encrypted check_version");
    eprintln!("  mtp-vendor send check_version over the 9501/9502 channel");
    eprintln!("  backup [--out DIR] [--categories A,B] [--password PIN]  full backup to encrypted folder");
    eprintln!("  restore [--execute] [--categories A,B] [--password PIN] [--phone-decrypt] <dir>  restore (dry-run default)");
    eprintln!("  categories  list backup categories and sizes from the phone");
    eprintln!("  ls [path]  list a folder on the phone");
    eprintln!("  pull <remote/path> <dest>  download one file from the phone");
    eprintln!("  pull-backup [--password PIN] <backup_dir> <category/file> <dest>  decrypt one backed-up file");
    eprintln!("  gui      open the desktop app (default when built with --features gui)");
    eprintln!("  version  print the version");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("devices") => match transport::list_devices() {
            Ok(devs) if devs.is_empty() => println!("no Samsung or USB-accessory devices found"),
            Ok(devs) => {
                for (vid, pid, name) in devs {
                    println!("{vid:04x}:{pid:04x}  {name}");
                }
            }
            Err(e) => eprintln!("error: {e}"),
        },
        Some("probe") => {
            if let Err(e) = probe() {
                eprintln!("probe failed: {e}");
                std::process::exit(1);
            }
        }
        Some("mtp") => {
            if let Err(e) = mtp_probe() {
                eprintln!("mtp probe failed: {e}");
                std::process::exit(1);
            }
        }
        Some("mtp-send") => {
            if let Err(e) = mtp_send_probe() {
                eprintln!("mtp send probe failed: {e}");
                std::process::exit(1);
            }
        }
        Some("vendor") => {
            if let Err(e) = vendor_probe() {
                eprintln!("vendor probe failed: {e}");
                std::process::exit(1);
            }
        }
        Some("mtp-vendor") => {
            if let Err(e) = mtp_vendor_probe() {
                eprintln!("mtp vendor probe failed: {e}");
                std::process::exit(1);
            }
        }
        Some("backup") => {
            if let Err(e) = backup_cmd(&args[2..]) {
                eprintln!("backup failed: {e}");
                std::process::exit(1);
            }
        }
        Some("restore") => {
            if let Err(e) = restore_cmd(&args[2..]) {
                eprintln!("restore failed: {e}");
                std::process::exit(1);
            }
        }
        Some("categories") => {
            if let Err(e) = categories_cmd() {
                eprintln!("categories failed: {e}");
                std::process::exit(1);
            }
        }
        Some("ls") => {
            if let Err(e) = ls_cmd(&args[2..]) {
                eprintln!("ls failed: {e}");
                std::process::exit(1);
            }
        }
        Some("pull") => {
            if let Err(e) = pull_cmd(&args[2..]) {
                eprintln!("pull failed: {e}");
                std::process::exit(1);
            }
        }
        Some("pull-backup") => {
            if let Err(e) = pull_backup_cmd(&args[2..]) {
                eprintln!("pull-backup failed: {e}");
                std::process::exit(1);
            }
        }
        Some("gui") => run_gui(),
        None => {
            #[cfg(feature = "gui")]
            run_gui();
            #[cfg(not(feature = "gui"))]
            usage();
        }
        Some("version") | Some("--version") | Some("-V") => println!("switchback {}", env!("CARGO_PKG_VERSION")),
        Some("help") | Some("--help") | Some("-h") => usage(),
        _ => usage(),
    }
}

fn run_gui() {
    #[cfg(feature = "gui")]
    {
        if let Err(e) = gui::run() {
            eprintln!("gui failed: {e}");
            std::process::exit(1);
        }
    }
    #[cfg(not(feature = "gui"))]
    {
        eprintln!("gui not enabled: rebuild with --features gui");
        std::process::exit(1);
    }
}

fn mtp_probe() -> Result<()> {
    let transport = transport::open_mtp_phone()?;
    let mut client = MtpClient::new(transport);
    let result = mtp_probe_inner(&mut client, &mut |m: String| println!("{m}"));
    if std::env::var_os("SWITCHBACK_NO_CLOSE").is_none() {
        let _ = client.close();
    }
    result
}

/// Replicate stock session initiation (from captured session):
/// Open -> GetDeviceInfo -> SetInitiatorInfo -> 9801(b982,b984) ->
/// GetDevicePropDesc(DeviceFriendlyName) -> GetStorageInfo(0x10001) ->
/// 9801(rest formats). After this, Samsung exposes storage IDs.
fn mtp_vendor_probe() -> Result<()> {
    let transport = transport::open_mtp_phone()?;
    let mut client = MtpClient::new(transport);
    stock_init(&mut client, &mut |m: String| println!("{m}"))?;

    // Stock capture sends 9503 control 2 then 9503 control 3 before
    // the first 9501 encrypted chunk (both with the 272-byte data phase).
    client.vendor_send_control(&[2])?;
    let _ = client.vendor_recv();
    std::thread::sleep(std::time::Duration::from_millis(100));
    client.vendor_send_control(&[3])?;
    let _ = client.vendor_recv();
    std::thread::sleep(std::time::Duration::from_millis(100));
    client.vendor_send_json(br#"{"command":"check_version","code":0,"version":"371001100"}"#)?;

    for _ in 0..20 {
        let response = client.vendor_recv()?;
        if response.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(100));
            continue;
        }
        println!("vendor 9502 raw len={}", response.len());
        if !response.is_empty() {
            println!("vendor 9502 raw hex={}", response.iter().take(80).map(|b| format!("{b:02x}")).collect::<String>());
        }
        match switchback::vendor::decrypt_chunk(&response) {
            Ok(pt) => {
                println!("vendor response: {}", String::from_utf8_lossy(&pt));
                let _ = client.close();
                return Ok(());
            }
            Err(e) => println!("vendor response undecoded: {e}"),
        }
    }
    let _ = client.close();
    Err("vendor 9502 poll returned no decrypted response".into())
}

fn backup_cmd(args: &[String]) -> Result<()> {
    let mut out_dir: Option<String> = None;
    let mut categories: Vec<String> = Vec::new();
    let mut password: Option<String> = None;
    let mut skip_export = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" if i + 1 < args.len() => {
                out_dir = Some(args[i + 1].clone());
                i += 1;
            }
            "--categories" if i + 1 < args.len() => {
                categories = args[i + 1].split(',').map(|s| s.trim().to_uppercase()).filter(|s| !s.is_empty()).collect();
                i += 1;
            }
            "--password" if i + 1 < args.len() => {
                password = Some(args[i + 1].clone());
                i += 1;
            }
            "--skip-export" => {
                skip_export = true;
            }
            other => return Err(format!("unknown backup arg: {other}").into()),
        }
        i += 1;
    }
    let stamp = switchback::backup::iso_now().replace(':', "-");
    let out = std::path::PathBuf::from(out_dir.unwrap_or_else(|| format!("work/backup-{stamp}")));
    let transport = transport::open_mtp_phone()?;
    let mut client = MtpClient::new(transport);
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let result = backup_inner(&mut client, &out, &categories, skip_export, password.as_deref(), &mut |m: String| println!("{m}"), &mut |_| {}, &cancel);
    if std::env::var_os("SWITCHBACK_NO_CLOSE").is_none() {
        let _ = client.close();
    }
    result
}

fn restore_cmd(args: &[String]) -> Result<()> {
    let mut execute = false;
    let mut categories: Vec<String> = Vec::new();
    let mut backup_dir: Option<String> = None;
    let mut password: Option<String> = None;
    let mut phone_decrypt = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--execute" => execute = true,
            "--phone-decrypt" => phone_decrypt = true,
            "--categories" if i + 1 < args.len() => {
                categories = args[i + 1].split(',').map(|s| s.trim().to_uppercase()).filter(|s| !s.is_empty()).collect();
                i += 1;
            }
            "--password" if i + 1 < args.len() => {
                password = Some(args[i + 1].clone());
                i += 1;
            }
            other if !other.starts_with("--") => backup_dir = Some(other.to_string()),
            other => return Err(format!("unknown restore arg: {other}").into()),
        }
        i += 1;
    }
    let backup_dir = std::path::PathBuf::from(backup_dir.ok_or("usage: restore [--execute] [--categories A,B] [--password PIN] [--phone-decrypt] <backup_dir>")?);
    let summary = switchback::backup::load_backup(&backup_dir)?;
    if summary.encrypted {
        let pin = password
            .as_deref()
            .ok_or("this backup is password protected; add --password PIN")?;
        switchback::backup::verify_backup_password(&summary, pin)?;
        println!("encrypted backup: password verified");
    }
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;
    for (cat, files) in &summary.categories {
        if !categories.is_empty() && !categories.contains(&cat.to_uppercase()) {
            continue;
        }
        for f in files {
            let pt = switchback::backup::decrypt_backup_file_with(&summary, f, password.as_deref())?;
            total_bytes += pt.len() as u64;
            total_files += 1;
        }
        println!("validate {cat}: {} files decrypt ok", files.len());
    }
    println!(
        "backup {}: model={} categories={} files={} plaintext={} bytes (dry-run validation passed)",
        backup_dir.display(),
        summary.model,
        summary.categories.len(),
        total_files,
        total_bytes
    );
    if !execute {
        println!("dry-run only (pass --execute to restore to the connected phone)");
        return Ok(());
    }
    let transport = transport::open_mtp_phone()?;
    let mut client = MtpClient::new(transport);
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let result = restore_inner(&mut client, &backup_dir, &summary, &categories, password.as_deref(), phone_decrypt, &mut |m: String| println!("{m}"), &mut |_| {}, &cancel);
    if std::env::var_os("SWITCHBACK_NO_CLOSE").is_none() {
        let _ = client.close();
    }
    result
}

fn categories_cmd() -> Result<()> {
    let transport = transport::open_mtp_phone()?;
    let mut client = MtpClient::new(transport);
    let result = (|| -> Result<()> {
        let cats = fetch_item_categories(&mut client, &mut |m: String| println!("{m}"))?;
        for c in &cats {
            println!("{}\t{}\t{}", c.name, c.count, c.bytes);
        }
        Ok(())
    })();
    if std::env::var_os("SWITCHBACK_NO_CLOSE").is_none() {
        let _ = client.close();
    }
    result
}

fn ls_cmd(args: &[String]) -> Result<()> {
    let path: Vec<String> = args
        .first()
        .map(|s| s.split('/').filter(|c| !c.is_empty()).map(|c| c.to_string()).collect())
        .unwrap_or_default();
    let transport = transport::open_mtp_phone()?;
    let mut client = MtpClient::new(transport);
    let result = (|| -> Result<()> {
        let entries = list_device_folder(&mut client, &path, &mut |m: String| println!("{m}"))?;
        for e in &entries {
            if e.is_folder {
                println!("{}/", e.name);
            } else {
                println!("{}\t{}", e.size, e.name);
            }
        }
        Ok(())
    })();
    if std::env::var_os("SWITCHBACK_NO_CLOSE").is_none() {
        let _ = client.close();
    }
    result
}

fn pull_cmd(args: &[String]) -> Result<()> {
    if args.len() != 2 {
        return Err("usage: pull <remote/path> <dest>".into());
    }
    let comps: Vec<String> = args[0].split('/').filter(|c| !c.is_empty()).map(|c| c.to_string()).collect();
    let (name, parent) = comps.split_last().ok_or("empty remote path")?;
    let dest = std::path::PathBuf::from(&args[1]);
    let transport = transport::open_mtp_phone()?;
    let mut client = MtpClient::new(transport);
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let result = pull_device_file(&mut client, parent, name, &dest, &mut |m: String| println!("{m}"), &mut |_| {}, &cancel);
    if std::env::var_os("SWITCHBACK_NO_CLOSE").is_none() {
        let _ = client.close();
    }
    result
}

fn pull_backup_cmd(args: &[String]) -> Result<()> {
    let mut positional: Vec<String> = Vec::new();
    let mut password: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--password" && i + 1 < args.len() {
            password = Some(args[i + 1].clone());
            i += 2;
            continue;
        }
        if args[i].starts_with("--") {
            return Err(format!("unknown pull-backup arg: {}", args[i]).into());
        }
        positional.push(args[i].clone());
        i += 1;
    }
    if positional.len() != 3 {
        return Err("usage: pull-backup [--password PIN] <backup_dir> <category/file> <dest>".into());
    }
    let backup_dir = std::path::PathBuf::from(&positional[0]);
    let summary = switchback::backup::load_backup(&backup_dir)?;
    let src = backup_dir.join(&positional[1]);
    let bytes = switchback::backup::decrypt_backup_file_with(&summary, &src, password.as_deref())?;
    let dest = std::path::PathBuf::from(&positional[2]);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&dest, &bytes)?;
    println!("pulled {} ({} bytes) to {}", src.display(), bytes.len(), dest.display());
    Ok(())
}

fn vendor_probe() -> Result<()> {
    let transport = transport::open_mtp_phone()?;
    let mut client = MtpClient::new(transport);
    let result = vendor_probe_inner(&mut client, &mut |m: String| println!("{m}"));
    if std::env::var_os("SWITCHBACK_NO_CLOSE").is_none() {
        let _ = client.close();
    }
    result
}

fn mtp_send_probe() -> Result<()> {
    let transport = transport::open_mtp_phone()?;
    let mut client = MtpClient::new(transport);
    let result = mtp_send_probe_inner(&mut client, &mut |m: String| println!("{m}"));
    if std::env::var_os("SWITCHBACK_NO_CLOSE").is_none() {
        let _ = client.close();
    }
    result
}

fn probe() -> Result<()> {
    let transport = transport::open_phone()?;
    println!("phone accessory interface open; negotiating...");
    let mut client = SsmClient::new(ReliableSession::new(transport));
    let peer = client.negotiate()?;
    println!("peer negotiation: {:?}", peer.acc_app_ver);
    let version = client.check_version()?;
    println!("check_version -> {}", serde_json::to_string_pretty(&version)?);
    let dummy = generate_dummy();
    let shared = client.share_dummy(&dummy)?;
    println!("share_dummy -> {}", serde_json::to_string_pretty(&shared)?);
    println!("(our dummy key fingerprint: {:02x?}...)", &derive_key(&dummy)[..4]);
    let status = client.check_app_status()?;
    println!("check_app_status -> {}", serde_json::to_string_pretty(&status)?);
    Ok(())
}
