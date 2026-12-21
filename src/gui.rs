//! GPUI GUI shell over the session_api library (feature `gui`).

use gpui_kit::base::StyledExt;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::progress::Progress;
use gpui_kit::component::Sizable;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::ActiveTheme;
use gpui_kit::component::Disableable;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::label::Label;
use gpui_kit::gpui::{div, hsla, Hsla, prelude::*, px, size, App, Bounds, ClipboardItem, FontWeight, Context, Entity, RenderOnce, ScrollHandle, SharedString, Window, WindowBounds, WindowOptions};
use switchback::backup::ItemCategory;
use switchback::mtp::MtpClient;
use switchback::session_api::{backup_inner, fetch_item_categories, restore_inner, DeviceEntry, ProgressEvent};
use switchback::{transport, Result};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

fn human_bytes(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.1} GB", n as f64 / 1_000_000_000.0)
    } else if n >= 1_000_000 {
        format!("{:.1} MB", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1} KB", n as f64 / 1_000.0)
    } else {
        format!("{n} B")
    }
}

fn dir_stats(path: &Path) -> (u64, u64) {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&p) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                files += 1;
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    (files, bytes)
}

fn modified_unix(path: &Path) -> u64 {
    path.metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn days_ago(unix_secs: u64) -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(unix_secs);
    now.saturating_sub(unix_secs) / 86_400
}

fn default_out_dir() -> String {
    if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home)
            .join("Documents")
            .join("Switchback")
            .to_string_lossy()
            .into_owned()
    } else {
        "backups".to_string()
    }
}

struct BackupEntry {
    dir: PathBuf,
    model: String,
    categories: usize,
    files: u64,
    bytes: u64,
    modified_unix: u64,
}

fn scan_backups(parent: &Path) -> Vec<BackupEntry> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(parent) else { return out };
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_dir() || !p.join("backupHistoryInfo.xml").exists() {
            continue;
        }
        if let Ok(summary) = switchback::backup::load_backup(&p) {
            let (files, bytes) = dir_stats(&p);
            out.push(BackupEntry {
                modified_unix: modified_unix(&p),
                dir: p,
                model: summary.model,
                categories: summary.categories.len(),
                files,
                bytes,
            });
        }
    }
    out.sort_by(|a, b| b.modified_unix.cmp(&a.modified_unix));
    out
}

fn friendly_hint(line: &str) -> Option<String> {
    let l = line.to_lowercase();
    if l.contains("cancelled") {
        Some("Cancelled. Files already copied stay in the output folder. The phone staging folder gets reused next time.".to_string())
    } else if l.contains("resource busy") || l.contains("busy") {
        Some("Another app is holding the phone. Close your file manager window for the phone, then try again.".to_string())
    } else if l.contains("timed out") || l.contains("timeout") {
        Some("The phone did not answer in time. Unlock it and tap the Smart Switch prompt on the phone if one appears, then try again.".to_string())
    } else if l.contains("load_backup failed") {
        Some("That folder is not a Switchback backup. Pick one from the backup list above.".to_string())
    } else if l.contains("not found") || l.contains("no such device") || l.contains("no device") {
        Some("Phone not found. Unlock it, pull down the USB notification, choose File Transfer, then plug the cable back in.".to_string())
    } else {
        None
    }
}


struct Tokens {
    bg: Hsla,
    sidebar: Hsla,
    surface: Hsla,
    text: Hsla,
    muted: Hsla,
    border: Hsla,
    accent: Hsla,
    success: Hsla,
    danger: Hsla,
}

impl Tokens {
    fn from_theme(t: &gpui_kit::component::theme::Theme) -> Self {
        Self {
            bg: t.background,
            sidebar: t.secondary,
            surface: t.secondary_hover,
            text: t.foreground,
            muted: t.muted_foreground,
            border: t.border,
            accent: t.primary,
            success: t.success,
            danger: t.danger,
        }
    }
}

fn muted(tk: &Tokens, text: impl Into<SharedString>) -> Label {
    Label::new(text).text_sm().text_color(tk.muted)
}

fn divider(tk: &Tokens) -> gpui_kit::Div {
    div().h(px(1.0)).w_full().bg(tk.border)
}

#[derive(IntoElement)]
struct BackupRow {
    icon: gpui_kit::assets::IconName,
    id: String,
    name: String,
    details: String,
    selected: bool,
    on_click: Box<dyn Fn(&mut Window, &mut App)>,
}

impl RenderOnce for BackupRow {
    fn render(self, _window: &mut Window, cx: &mut App) -> impl IntoElement {
        let t = cx.theme();
        let mut name = Label::new(self.name).text_sm();
        if self.selected {
            name = name.font_weight(FontWeight::SEMIBOLD);
        }
        let handler = self.on_click;
        div()
            .id(self.id)
            .flex()
            .flex_row()
            .gap_2()
            .items_center()
            .rounded_md()
            .border_1()
            .border_color(if self.selected { t.border } else { hsla(0.0, 0.0, 0.0, 0.0) })
            .bg(if self.selected { t.selection } else { hsla(0.0, 0.0, 0.0, 0.0) })
            .hover(|this| this.bg(t.secondary_hover))
            .text_color(if self.selected { t.foreground } else { t.muted_foreground })
            .px_2()
            .py_1()
            .on_click(move |_ev, window, app| handler(window, app))
            .child(self.icon)
            .child(
                div()
                    .v_flex()
                    .child(name)
                    .child(Label::new(self.details).text_xs().text_color(t.muted_foreground)),
            )
    }
}

struct ItemCatState {
    name: String,
    count: u64,
    bytes: u64,
    checked: bool,
}

enum GuiMsg {
    Log(String),
    Progress(ProgressEvent),
    Categories(Vec<ItemCategory>),
    DeviceList { path: Vec<String>, entries: Vec<DeviceEntry> },
}

struct BackupFileEntry {
    category: String,
    path: PathBuf,
    name: String,
    bytes: u64,
}

fn pulled_dir() -> PathBuf {
    PathBuf::from(default_out_dir()).join("pulled")
}

fn unique_dest(dest: PathBuf) -> PathBuf {
    if !dest.exists() {
        return dest;
    }
    let parent = dest.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let stem = dest.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "file".to_string());
    let ext = dest.extension().map(|e| e.to_string_lossy().to_string());
    for i in 1..1000 {
        let name = match &ext {
            Some(ext) => format!("{stem} ({i}).{ext}"),
            None => format!("{stem} ({i})"),
        };
        let candidate = parent.join(name);
        if !candidate.exists() {
            return candidate;
        }
    }
    dest
}

struct GuiApp {
    devices: Vec<String>,
    device_poll_started: bool,
    items: Vec<ItemCatState>,
    out_dir: Entity<InputState>,
    backups_parent: Entity<InputState>,
    category_filter: Entity<InputState>,
    backup_filter: Entity<InputState>,
    backups: Vec<BackupEntry>,
    selected_backup: Option<PathBuf>,
    log_lines: Vec<SharedString>,
    scroll: ScrollHandle,
    cat_scroll: ScrollHandle,
    backup_scroll: ScrollHandle,
    autoload_started: bool,
    log_seen: usize,
    files_tab: bool,
    device_path: Vec<String>,
    device_entries: Vec<DeviceEntry>,
    device_loaded: bool,
    selected_device: Option<String>,
    explorer_scroll: ScrollHandle,
    browse_scroll: ScrollHandle,
    backup_browse: Option<PathBuf>,
    backup_browse_key: Option<[u8; 16]>,
    backup_files: Vec<BackupFileEntry>,
    selected_backup_file: Option<usize>,
    activity_expanded: bool,
    running: bool,
    status: SharedString,
    progress_label: String,
    progress_done: u64,
    progress_total: u64,
    progress_current: String,
    cancel_flag: Arc<AtomicBool>,
    confirm_restore: bool,
    active_backup_dir: Option<PathBuf>,
    last_backup: Option<PathBuf>,
    backup_summary: Option<String>,
}

impl GuiApp {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let devices = transport::list_devices()
            .unwrap_or_default()
            .iter()
            .map(|(vid, pid, name)| format!("{vid:04x}:{pid:04x}  {name}"))
            .collect();
        let backups = scan_backups(Path::new("work"));
        let selected_backup = backups.first().map(|b| b.dir.clone());
        Self {
            devices,
            device_poll_started: false,
            items: Vec::new(),
            out_dir: cx.new(|cx| InputState::new(window, cx).default_value(default_out_dir())),
            backups_parent: cx.new(|cx| InputState::new(window, cx).default_value("work")),
            category_filter: cx.new(|cx| InputState::new(window, cx).default_value("")),
            backup_filter: cx.new(|cx| InputState::new(window, cx).default_value("")),
            backups,
            selected_backup,
            log_lines: Vec::new(),
            scroll: ScrollHandle::new(),
            cat_scroll: ScrollHandle::new(),
            backup_scroll: ScrollHandle::new(),
            autoload_started: false,
            log_seen: 0,
            files_tab: std::env::var_os("SWITCHBACK_START_FILES").is_some(),
            device_path: Vec::new(),
            device_entries: Vec::new(),
            device_loaded: false,
            selected_device: None,
            explorer_scroll: ScrollHandle::new(),
            browse_scroll: ScrollHandle::new(),
            backup_browse: None,
            backup_browse_key: None,
            backup_files: Vec::new(),
            selected_backup_file: None,
            activity_expanded: false,
            running: false,
            status: "idle".into(),
            progress_label: String::new(),
            progress_done: 0,
            progress_total: 0,
            progress_current: String::new(),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            confirm_restore: false,
            active_backup_dir: None,
            last_backup: None,
            backup_summary: None,
        }
    }


    fn refresh_devices(&mut self, cx: &mut Context<Self>) {
        self.devices = transport::list_devices()
            .unwrap_or_default()
            .iter()
            .map(|(vid, pid, name)| format!("{vid:04x}:{pid:04x}  {name}"))
            .collect();
        cx.notify();
    }

    fn start_device_polling(&mut self, cx: &mut Context<Self>) {
        if self.device_poll_started {
            return;
        }
        self.device_poll_started = true;
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(2)).await;
                let update = this.update(cx, |this, cx| {
                    if !this.running {
                        this.devices = transport::list_devices()
                            .unwrap_or_default()
                            .iter()
                            .map(|(vid, pid, name)| format!("{vid:04x}:{pid:04x}  {name}"))
                            .collect();
                        cx.notify();
                    }
                });
                if update.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    fn selected_categories(&self) -> Vec<String> {
        self.items
            .iter()
            .filter(|i| i.checked)
            .map(|i| i.name.clone())
            .collect()
    }

    fn selected_bytes(&self) -> u64 {
        self.items.iter().filter(|i| i.checked).map(|i| i.bytes).sum()
    }

    fn set_all_categories(&mut self, checked: bool, cx: &mut Context<Self>) {
        for i in &mut self.items {
            i.checked = checked;
        }
        cx.notify();
    }

    fn finish_backup_summary(&mut self) {
        if let Some(dir) = self.active_backup_dir.clone() {
            let (files, bytes) = dir_stats(&dir);
            let cats = std::fs::read_dir(&dir)
                .map(|rd| rd.flatten().filter(|e| e.path().is_dir()).count())
                .unwrap_or(0);
            self.backup_summary = Some(format!(
                "Backup done. {files} files, {}, {cats} categories. Saved to {}",
                human_bytes(bytes),
                dir.display()
            ));
            self.last_backup = Some(dir);
        }
    }

    fn begin_job(&mut self, label: &str, cx: &mut Context<Self>) -> (mpsc::Sender<GuiMsg>, Arc<AtomicBool>) {
        let (tx, rx) = mpsc::channel::<GuiMsg>();
        self.running = true;
        self.status = label.into();
        self.cancel_flag.store(false, Ordering::Relaxed);
        self.confirm_restore = false;
        self.progress_label = label.to_string();
        self.progress_done = 0;
        self.progress_total = 0;
        self.progress_current = String::new();
        self.start_polling(rx, cx);
        cx.notify();
        (tx, self.cancel_flag.clone())
    }

    fn start_polling(&mut self, rx: mpsc::Receiver<GuiMsg>, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_millis(100)).await;
                let mut msgs = Vec::new();
                let mut disconnected = false;
                loop {
                    match rx.try_recv() {
                        Ok(msg) => msgs.push(msg),
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => {
                            disconnected = true;
                            break;
                        }
                    }
                }
                let update = this.update(cx, |this, cx| {
                    for msg in msgs {
                        match msg {
                            GuiMsg::Log(line) => {
                                let is_error = line.starts_with("BACKUP_ERROR")
                                    || line.starts_with("RESTORE_ERROR")
                                    || line.starts_with("LOAD_ERROR")
                                    || line.starts_with("PULL_ERROR")
                                    || line.starts_with("DEVICE_ERROR")
                                    || line.starts_with("VERIFY_ERROR");
                                if line == "BACKUP_DONE" {
                                    this.status = "done".into();
                                    this.finish_backup_summary();
                                } else if line == "RESTORE_DONE" || line.starts_with("DRYRUN_DONE") {
                                    this.status = "done".into();
                                } else if is_error {
                                    this.status = "error".into();
                                }
                                let hint = if is_error { friendly_hint(&line) } else { None };
                                this.log_lines.push(SharedString::from(line));
                                if let Some(hint) = hint {
                                    this.log_lines.push(SharedString::from(format!("Tip: {hint}")));
                                }
                            }
                            GuiMsg::Progress(ev) => {
                                this.progress_label = ev.label;
                                this.progress_done = ev.done;
                                this.progress_total = ev.total;
                                this.progress_current = ev.current;
                            }
                            GuiMsg::Categories(cats) => {
                                this.items = cats
                                    .into_iter()
                                    .map(|c| ItemCatState {
                                        name: c.name.to_uppercase(),
                                        count: c.count,
                                        bytes: c.bytes,
                                        checked: true,
                                    })
                                    .collect();
                                this.status = "categories loaded".into();
                                this.cat_scroll.scroll_to_item(0);
                            }
                            GuiMsg::DeviceList { path, entries } => {
                                this.device_path = path;
                                this.device_entries = entries;
                                this.device_loaded = true;
                                this.explorer_scroll.scroll_to_item(0);
                                this.status = "folder loaded".into();
                            }
                        }
                    }
                    if this.log_lines.len() > 1000 {
                        let excess = this.log_lines.len() - 1000;
                        this.log_lines.drain(..excess);
                    }
                    if disconnected {
                        this.running = false;
                        if this.status.contains("running") || this.status.contains("loading") {
                            this.status = "done".into();
                        }
                    }
                    cx.notify();
                });
                if disconnected || update.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    fn set_files_tab(&mut self, files: bool, cx: &mut Context<Self>) {
        self.files_tab = files;
        if files && !self.device_loaded && !self.running {
            self.load_device_folder(Vec::new(), cx);
        } else {
            cx.notify();
        }
    }

    fn load_device_folder(&mut self, path: Vec<String>, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let (tx, _cancel) = self.begin_job("loading device folder", cx);
        std::thread::spawn(move || {
            let tx_log = tx.clone();
            let result = (|| -> Result<Vec<DeviceEntry>> {
                let transport = transport::open_mtp_phone()?;
                let mut client = MtpClient::new(transport);
                let r = switchback::session_api::list_device_folder(&mut client, &path, &mut |m: String| {
                    let _ = tx_log.send(GuiMsg::Log(m));
                });
                let _ = client.close();
                r
            })();
            match result {
                Ok(entries) => {
                    let _ = tx.send(GuiMsg::DeviceList { path, entries });
                }
                Err(e) => {
                    let _ = tx.send(GuiMsg::Log(format!("DEVICE_ERROR {e}")));
                }
            }
        });
    }

    fn open_device_entry(&mut self, idx: usize, cx: &mut Context<Self>) {
        let Some(entry) = self.device_entries.get(idx) else { return };
        let name = entry.name.clone();
        if entry.is_folder {
            let mut path = self.device_path.clone();
            path.push(name);
            self.selected_device = None;
            self.load_device_folder(path, cx);
        } else {
            self.selected_device = Some(name);
            cx.notify();
        }
    }

    fn device_up(&mut self, cx: &mut Context<Self>) {
        if self.device_path.is_empty() || self.running {
            return;
        }
        let mut path = self.device_path.clone();
        path.pop();
        self.selected_device = None;
        self.load_device_folder(path, cx);
    }

    fn pull_selected_device(&mut self, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let Some(name) = self.selected_device.clone() else { return };
        let path = self.device_path.clone();
        let dest = unique_dest(pulled_dir().join(&name));
        let (tx, cancel_flag) = self.begin_job("pull running", cx);
        std::thread::spawn(move || {
            let tx_log = tx.clone();
            let tx_ev = tx.clone();
            let result = (|| -> Result<()> {
                let transport = transport::open_mtp_phone()?;
                let mut client = MtpClient::new(transport);
                let r = switchback::session_api::pull_device_file(
                    &mut client,
                    &path,
                    &name,
                    &dest,
                    &mut |m: String| {
                        let _ = tx_log.send(GuiMsg::Log(m));
                    },
                    &mut |ev: ProgressEvent| {
                        let _ = tx_ev.send(GuiMsg::Progress(ev));
                    },
                    &cancel_flag,
                );
                let _ = client.close();
                r
            })();
            let _ = tx.send(match result {
                Ok(()) => GuiMsg::Log("PULL_DONE".to_string()),
                Err(e) => GuiMsg::Log(format!("PULL_ERROR {e}")),
            });
        });
    }

    fn browse_selected_backup(&mut self, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let Some(dir) = self.selected_backup.clone() else {
            self.log_lines.push(SharedString::from("Select a backup first."));
            cx.notify();
            return;
        };
        match switchback::backup::load_backup(&dir) {
            Ok(summary) => {
                let mut entries = Vec::new();
                for (cat, files) in &summary.categories {
                    for f in files {
                        entries.push(BackupFileEntry {
                            category: cat.clone(),
                            path: f.clone(),
                            name: f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| f.display().to_string()),
                            bytes: std::fs::metadata(f).map(|m| m.len()).unwrap_or(0),
                        });
                    }
                }
                let n = entries.len();
                self.backup_files = entries;
                self.backup_browse_key = Some(summary.key);
                self.backup_browse = Some(dir);
                self.selected_backup_file = None;
                self.log_lines.push(SharedString::from(format!("Browsing backup with {n} files")));
            }
            Err(e) => {
                let line = format!("PULL_ERROR load_backup failed: {e}");
                if let Some(hint) = friendly_hint(&line) {
                    self.log_lines.push(SharedString::from(format!("Tip: {hint}")));
                }
                self.log_lines.push(SharedString::from(line));
                self.status = "error".into();
            }
        }
        cx.notify();
    }

    fn close_backup_browse(&mut self, cx: &mut Context<Self>) {
        self.backup_browse = None;
        self.backup_browse_key = None;
        self.backup_files.clear();
        self.selected_backup_file = None;
        cx.notify();
    }

    fn pull_selected_backup_file(&mut self, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let Some(src) = self.selected_backup_file.and_then(|i| self.backup_files.get(i)) else { return };
        let entry = BackupFileEntry {
            category: src.category.clone(),
            path: src.path.clone(),
            name: src.name.clone(),
            bytes: src.bytes,
        };
        let Some(key) = self.backup_browse_key else { return };
        let dest = unique_dest(pulled_dir().join(&entry.category).join(&entry.name));
        let (tx, _cancel) = self.begin_job("pull running", cx);
        std::thread::spawn(move || {
            let send = |m: GuiMsg| {
                let _ = tx.send(m);
            };
            let result = (|| -> Result<()> {
                let bytes = switchback::backup::decrypt_backup_file(&entry.path, &key)?;
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&dest, &bytes)?;
                send(GuiMsg::Progress(ProgressEvent::step("Pulling from backup", entry.name.clone(), bytes.len() as u64, bytes.len() as u64)));
                send(GuiMsg::Log(format!("pulled {} ({} bytes) to {}", entry.name, bytes.len(), dest.display())));
                Ok(())
            })();
            let _ = tx.send(match result {
                Ok(()) => GuiMsg::Log("PULL_DONE".to_string()),
                Err(e) => GuiMsg::Log(format!("PULL_ERROR {e}")),
            });
        });
    }

    fn clear_log(&mut self, cx: &mut Context<Self>) {
        self.log_lines.clear();
        cx.notify();
    }

    fn toggle_activity(&mut self, cx: &mut Context<Self>) {
        self.activity_expanded = !self.activity_expanded;
        cx.notify();
    }

    fn copy_log(&mut self, cx: &mut Context<Self>) {
        let text = self.log_lines.iter().map(|l| l.to_string()).collect::<Vec<_>>().join("\n");
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.log_lines.push(SharedString::from("Copied log to clipboard."));
        cx.notify();
    }

    fn run_verify(&mut self, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let Some(dir) = self.selected_backup.clone() else {
            self.log_lines.push(SharedString::from("Select a backup first."));
            cx.notify();
            return;
        };
        let (tx, cancel_flag) = self.begin_job("verify running", cx);
        std::thread::spawn(move || {
            let send = |m: GuiMsg| {
                let _ = tx.send(m);
            };
            let summary = match switchback::backup::load_backup(&dir) {
                Ok(s) => s,
                Err(e) => {
                    send(GuiMsg::Log(format!("VERIFY_ERROR load_backup failed: {e}")));
                    return;
                }
            };
            let mut total: u64 = 0;
            for (_, files) in &summary.categories {
                for f in files {
                    total += std::fs::metadata(f).map(|m| m.len()).unwrap_or(0);
                }
            }
            let mut done: u64 = 0;
            let mut ok_files: u64 = 0;
            let mut failed: u64 = 0;
            for (cat, files) in &summary.categories {
                for f in files {
                    if cancel_flag.load(Ordering::Relaxed) {
                        send(GuiMsg::Log("VERIFY_ERROR cancelled by user".to_string()));
                        return;
                    }
                    let size = std::fs::metadata(f).map(|m| m.len()).unwrap_or(0);
                    match switchback::backup::decrypt_backup_file(f, &summary.key) {
                        Ok(_) => {
                            ok_files += 1;
                            done += size;
                            let name = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                            send(GuiMsg::Progress(ProgressEvent::step("Verifying backup", name, done, total)));
                        }
                        Err(e) => {
                            failed += 1;
                            send(GuiMsg::Log(format!("verify failed {cat}/{}: {e}", f.display())));
                        }
                    }
                }
            }
            if failed == 0 {
                send(GuiMsg::Log(format!("VERIFY_DONE {ok_files} files decrypted ok")));
            } else {
                send(GuiMsg::Log(format!("VERIFY_ERROR {failed} files failed verification")));
            }
        });
    }

    fn rescan_backups(&mut self, cx: &mut Context<Self>) {
        let parent = PathBuf::from(self.backups_parent.read(cx).value().as_ref());
        self.backups = scan_backups(&parent);
        let keep = self
            .selected_backup
            .as_ref()
            .map(|s| self.backups.iter().any(|b| &b.dir == s))
            .unwrap_or(false);
        if !keep {
            self.selected_backup = self.backups.first().map(|b| b.dir.clone());
        }
        let n = self.backups.len();
        self.log_lines.push(SharedString::from(format!("Found {n} backups in {}", parent.display())));
        cx.notify();
    }

    fn select_backup(&mut self, idx: usize, cx: &mut Context<Self>) {
        if let Some(b) = self.backups.get(idx) {
            self.selected_backup = Some(b.dir.clone());
        }
        cx.notify();
    }

    fn request_cancel(&mut self, cx: &mut Context<Self>) {
        self.cancel_flag.store(true, Ordering::Relaxed);
        self.status = "cancelling at the next step".into();
        cx.notify();
    }

    fn open_last_backup(&mut self, cx: &mut Context<Self>) {
        let Some(dir) = self.last_backup.clone() else { return };
        #[cfg(target_os = "linux")]
        let result = std::process::Command::new("xdg-open").arg(&dir).spawn();
        #[cfg(target_os = "windows")]
        let result = std::process::Command::new("explorer").arg(&dir).spawn();
        #[cfg(target_os = "macos")]
        let result = std::process::Command::new("open").arg(&dir).spawn();
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        let result: std::io::Result<std::process::Child> = Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no file opener on this platform"));
        if let Err(e) = result {
            self.log_lines.push(SharedString::from(format!("Could not open folder: {e}")));
        }
        cx.notify();
    }

    fn run_load_categories(&mut self, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let (tx, _cancel) = self.begin_job("loading categories", cx);
        std::thread::spawn(move || {
            let tx_log = tx.clone();
            let result = (|| -> Result<Vec<ItemCategory>> {
                let transport = transport::open_mtp_phone()?;
                let mut client = MtpClient::new(transport);
                let r = fetch_item_categories(&mut client, &mut |m: String| {
                    let _ = tx_log.send(GuiMsg::Log(m));
                });
                let _ = client.close();
                r
            })();
            match result {
                Ok(cats) => {
                    let n = cats.len();
                    let _ = tx.send(GuiMsg::Log(format!("Loaded {n} categories from the phone")));
                    let _ = tx.send(GuiMsg::Categories(cats));
                }
                Err(e) => {
                    let _ = tx.send(GuiMsg::Log(format!("LOAD_ERROR {e}")));
                }
            }
        });
    }

    fn run_backup(&mut self, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let categories = self.selected_categories();
        if !self.items.is_empty() && categories.is_empty() {
            self.log_lines.push(SharedString::from("Select at least one category, or press Select all."));
            cx.notify();
            return;
        }
        let out = PathBuf::from(self.out_dir.read(cx).value().as_ref());
        self.active_backup_dir = Some(out.clone());
        self.backup_summary = None;
        let (tx, cancel_flag) = self.begin_job("backup running", cx);
        std::thread::spawn(move || {
            let tx_log = tx.clone();
            let tx_ev = tx.clone();
            let result = (|| -> Result<()> {
                let transport = transport::open_mtp_phone()?;
                let mut client = MtpClient::new(transport);
                let r = backup_inner(
                    &mut client,
                    &out,
                    &categories,
                    false,
                    &mut |m: String| {
                        let _ = tx_log.send(GuiMsg::Log(m));
                    },
                    &mut |ev: ProgressEvent| {
                        let _ = tx_ev.send(GuiMsg::Progress(ev));
                    },
                    &cancel_flag,
                );
                let _ = client.close();
                r
            })();
            let _ = tx.send(match result {
                Ok(()) => GuiMsg::Log("BACKUP_DONE".to_string()),
                Err(e) => GuiMsg::Log(format!("BACKUP_ERROR {e}")),
            });
        });
    }

    fn run_restore(&mut self, execute: bool, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let Some(dir) = self.selected_backup.clone() else {
            self.log_lines.push(SharedString::from("No backup selected. Point Backups folder at your backups and press Rescan backups."));
            cx.notify();
            return;
        };
        let categories = self.selected_categories();
        let (tx, cancel_flag) = self.begin_job(
            if execute { "restore running" } else { "restore dry-run" },
            cx,
        );
        std::thread::spawn(move || {
            let send = |m: String| {
                let _ = tx.send(GuiMsg::Log(m));
            };
            let summary = match switchback::backup::load_backup(&dir) {
                Ok(s) => s,
                Err(e) => {
                    send(format!("RESTORE_ERROR load_backup failed: {e}"));
                    return;
                }
            };
            send(format!(
                "backup {}: model={} categories={}",
                dir.display(),
                summary.model,
                summary.categories.len()
            ));
            for (cat, files) in &summary.categories {
                if !categories.is_empty() && !categories.contains(&cat.to_uppercase()) {
                    continue;
                }
                if let Some(first) = files.first() {
                    match switchback::backup::decrypt_backup_file(first, &summary.key) {
                        Ok(pt) => send(format!("validate {cat}: {} -> {} bytes ok", first.display(), pt.len())),
                        Err(e) => send(format!("validate {cat} FAILED: {e}")),
                    }
                }
            }
            if !execute {
                send("DRYRUN_DONE (use Restore to execute)".to_string());
                return;
            }
            let tx_log = tx.clone();
            let tx_ev = tx.clone();
            let result = (|| -> Result<()> {
                let transport = transport::open_mtp_phone()?;
                let mut client = MtpClient::new(transport);
                let r = restore_inner(
                    &mut client,
                    &dir,
                    &summary,
                    &categories,
                    &mut |m: String| {
                        let _ = tx_log.send(GuiMsg::Log(m));
                    },
                    &mut |ev: ProgressEvent| {
                        let _ = tx_ev.send(GuiMsg::Progress(ev));
                    },
                    &cancel_flag,
                );
                let _ = client.close();
                r
            })();
            let _ = tx.send(match result {
                Ok(()) => GuiMsg::Log("RESTORE_DONE".to_string()),
                Err(e) => GuiMsg::Log(format!("RESTORE_ERROR {e}")),
            });
        });
    }
}

impl Render for GuiApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.start_device_polling(cx);
        if !self.autoload_started {
            self.autoload_started = true;
            if std::env::var_os("SWITCHBACK_AUTOLOAD_CATEGORIES").is_some() {
                self.run_load_categories(cx);
            }
            if std::env::var_os("SWITCHBACK_AUTOBROWSE").is_some() && self.backup_browse.is_none() {
                self.browse_selected_backup(cx);
            }
            if std::env::var_os("SWITCHBACK_START_FILES").is_some() && !self.device_loaded {
                self.load_device_folder(Vec::new(), cx);
            }
        }
        if self.log_seen != self.log_lines.len() {
            self.log_seen = self.log_lines.len();
            if self.log_seen > 0 {
                self.scroll.scroll_to_item(self.log_seen - 1);
            }
        }
        let tk = Tokens::from_theme(cx.theme());
        let connected = !self.devices.is_empty();
        let device_name = self
            .devices
            .first()
            .map(|d| d.split_whitespace().last().unwrap_or(d.as_str()).to_string())
            .unwrap_or_else(|| "No phone connected".to_string());

        let toolbar = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_3()
            .w_full()
            .px_4()
            .py_3()
            .bg(tk.sidebar)
            .border_b_1()
            .border_color(tk.border)
            .child(gpui_kit::assets::IconName::Smartphone)
            .child(Label::new("Switchback").text_base().font_weight(FontWeight::SEMIBOLD))
            .child(div().w(px(1.0)).h(px(20.0)).bg(tk.border))
            .child(div().size(px(8.0)).rounded_full().bg(if connected { tk.success } else { tk.muted }))
            .child(Label::new(device_name).text_sm())
            .child(muted(&tk, format!("Status: {}", self.status)))
            .child(div().flex_1())
            .child(
                Button::new("refresh")
                    .ghost()
                    .small()
                    .icon(gpui_kit::assets::IconName::RefreshCw)
                    .label("Refresh devices")
                    .on_click(cx.listener(|this, _ev, _w, cx| {
                        this.refresh_devices(cx);
                    })),
            );

        let mut left = div()
            .v_flex()
            .gap_3()
            .w(px(320.0))
            .h_full()
            .p_4()
            .border_r_1()
            .border_color(tk.border)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap_2()
                    .items_center()
                    .child(Label::new("On the phone").text_sm().font_weight(FontWeight::SEMIBOLD))
                    .child(div().flex_1())
                    .child(
                        Button::new("load-categories")
                            .secondary()
                            .small()
                            .icon(gpui_kit::assets::IconName::Download)
                            .label("Load categories")
                            .disabled(self.running)
                            .on_click(cx.listener(|this, _ev, _w, cx| this.run_load_categories(cx))),
                    ),
            );
        left = left.child(
            div()
                .flex()
                .flex_row()
                .gap_2()
                .items_center()
                .child(
                    (if self.files_tab {
                        Button::new("tab-checklist").ghost()
                    } else {
                        Button::new("tab-checklist").secondary()
                    })
                    .small()
                    .label("Checklist")
                    .on_click(cx.listener(|this, _ev, _w, cx| this.set_files_tab(false, cx))),
                )
                .child(
                    (if self.files_tab {
                        Button::new("tab-files").secondary()
                    } else {
                        Button::new("tab-files").ghost()
                    })
                    .small()
                    .label("Files")
                    .on_click(cx.listener(|this, _ev, _w, cx| this.set_files_tab(true, cx))),
                ),
        );
        if self.devices.is_empty() {
            left = left
                .child(muted(&tk, "1. Unlock your phone."))
                .child(muted(&tk, "2. Pull down the USB notification and choose File Transfer."))
                .child(muted(&tk, "3. Tap the prompt on the phone when it appears."));
        }
        if !self.files_tab {
        left = left.child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .items_center()
                .child(
                    Button::new("select-all")
                        .ghost()
                        .small()
                        .label("Select all")
                        .disabled(self.running || self.items.is_empty())
                        .on_click(cx.listener(|this, _ev, _w, cx| this.set_all_categories(true, cx))),
                )
                .child(
                    Button::new("select-none")
                        .ghost()
                        .small()
                        .label("Select none")
                        .disabled(self.running || self.items.is_empty())
                        .on_click(cx.listener(|this, _ev, _w, cx| this.set_all_categories(false, cx))),
                ),
        );
        if self.items.is_empty() {
            if connected {
                left = left.child(muted(&tk, "Categories not loaded yet. Press Load categories, or backup will include everything the phone offers."));
            }
        } else {
            let checked = self.selected_categories().len();
            left = left.child(muted(&tk, format!(
                "{} of {} selected, about {}",
                checked,
                self.items.len(),
                human_bytes(self.selected_bytes())
            )));
        }
        if !self.items.is_empty() {
            left = left.child(Input::new(&self.category_filter).w_full());
        }
        if self.items.is_empty() {
            left = left
                .child(div().flex_1())
                .child(Label::new("Nothing here yet.").text_sm().font_weight(FontWeight::SEMIBOLD).text_center().w_full())
                .child(muted(&tk, "Press Load categories to see what is on the phone and how big each part is.").text_center().w_full())
                .child(div().flex_1());
        } else {
            let entity = cx.entity();
            let mut cat_div = div()
                .id("cat-scroll")
                .track_scroll(&self.cat_scroll)
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_1()
                .w_full()
                .flex_1();
            let query = self.category_filter.read(cx).value().to_lowercase();
            let visible: Vec<(usize, &ItemCatState)> = self
                .items
                .iter()
                .enumerate()
                .filter(|(_, item)| query.is_empty() || item.name.to_lowercase().contains(&query))
                .collect();
            if visible.is_empty() {
                cat_div = cat_div.child(muted(&tk, "No categories match your filter."));
            }
            for (idx, item) in visible {
                let entity2 = entity.clone();
                cat_div = cat_div.child(
                    Checkbox::new(format!("cat-{idx}"))
                        .label(format!("{}  {} items  {}", item.name, item.count, human_bytes(item.bytes)))
                        .checked(item.checked)
                        .disabled(self.running)
                        .on_click(move |checked, _window, app| {
                            let _ = entity2.update(app, |this, cx| {
                                if let Some(it) = this.items.get_mut(idx) {
                                    it.checked = *checked;
                                }
                                cx.notify();
                            });
                        }),
                );
            }
            left = left.child(cat_div.vertical_scrollbar(&self.cat_scroll));
        }
        } else {
            let path_label = if self.device_path.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", self.device_path.join("/"))
            };
            left = left.child(
                div()
                    .flex()
                    .flex_row()
                    .gap_2()
                    .items_center()
                    .child(
                        Button::new("device-up")
                            .ghost()
                            .small()
                            .label("Up")
                            .disabled(self.running || self.device_path.is_empty())
                            .on_click(cx.listener(|this, _ev, _w, cx| this.device_up(cx))),
                    )
                    .child(muted(&tk, path_label))
                    .child(div().flex_1())
                    .child(
                        Button::new("device-refresh")
                            .ghost()
                            .small()
                            .icon(gpui_kit::assets::IconName::RefreshCw)
                            .label("Refresh")
                            .disabled(self.running)
                            .on_click(cx.listener(|this, _ev, _w, cx| {
                                let path = this.device_path.clone();
                                this.load_device_folder(path, cx);
                            })),
                    ),
            );
            if self.device_entries.is_empty() && self.device_loaded {
                left = left.child(muted(&tk, "This folder is empty."));
            }
            let entity = cx.entity();
            let mut entries_div = div()
                .id("explorer-scroll")
                .track_scroll(&self.explorer_scroll)
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_1()
                .w_full()
                .flex_1();
            for (idx, entry) in self.device_entries.iter().enumerate() {
                let entity2 = entity.clone();
                entries_div = entries_div.child(BackupRow {
                    icon: if entry.is_folder {
                        gpui_kit::assets::IconName::Folder
                    } else {
                        gpui_kit::assets::IconName::File
                    },
                    id: format!("device-{idx}"),
                    name: entry.name.clone(),
                    details: if entry.is_folder {
                        "Folder".to_string()
                    } else {
                        human_bytes(entry.size)
                    },
                    selected: !entry.is_folder && self.selected_device.as_ref() == Some(&entry.name),
                    on_click: Box::new(move |_window, app| {
                        let _ = entity2.update(app, |this, cx| {
                            this.open_device_entry(idx, cx);
                        });
                    }),
                });
            }
            left = left
                .child(entries_div.vertical_scrollbar(&self.explorer_scroll))
                .child(
                    Button::new("pull-device")
                        .secondary()
                        .icon(gpui_kit::assets::IconName::Download)
                        .label("Pull to this computer")
                        .disabled(self.running || self.selected_device.is_none())
                        .on_click(cx.listener(|this, _ev, _w, cx| this.pull_selected_device(cx))),
                );
        }

        let pct_text = if self.progress_total > 0 {
            format!("{:.0}%", (self.progress_done as f64 * 100.0 / self.progress_total as f64).round())
        } else {
            "Ready".to_string()
        };
        let backup_label = if self.items.is_empty() || self.selected_categories().is_empty() {
            "Back up".to_string()
        } else {
            format!("Back up ({})", human_bytes(self.selected_bytes()))
        };
        let mut center = div()
            .v_flex()
            .gap_3()
            .w(px(200.0))
            .h_full()
            .p_4()
            .justify_center()
            .child(
                Label::new(pct_text)
                    .text_2xl()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_center()
                    .w_full(),
            );
        if self.progress_total > 0 {
            let pct = (self.progress_done as f64 * 100.0 / self.progress_total as f64) as f32;
            center = center.child(
                Progress::new("job-progress")
                    .value(pct)
                    .accessibility_label("Transfer progress")
                    .w_full(),
            );
        } else if self.running {
            center = center.child(
                Progress::new("job-progress")
                    .loading(true)
                    .accessibility_label("Working")
                    .w_full(),
            );
        }
        let center_caption = if self.progress_current.is_empty() {
            if self.progress_label.is_empty() {
                "From phone to this computer".to_string()
            } else {
                self.progress_label.clone()
            }
        } else {
            format!("{}: {}", self.progress_label, self.progress_current)
        };
        center = center
            .child(muted(&tk, center_caption).text_center().w_full())
            .child(
                Button::new("backup")
                    .primary()
                    .large()
                    .w_full()
                    .icon(gpui_kit::assets::IconName::Download)
                    .label(backup_label)
                    .disabled(self.running || (!self.items.is_empty() && self.selected_categories().is_empty()))
                    .on_click(cx.listener(|this, _ev, _w, cx| this.run_backup(cx))),
            );
        if self.running {
            center = center.child(
                Button::new("cancel-job")
                    .danger()
                    .w_full()
                    .label("Cancel")
                    .on_click(cx.listener(|this, _ev, _w, cx| this.request_cancel(cx))),
            );
        }
        if let Some(summary) = &self.backup_summary {
            center = center.child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap_2()
                    .items_center()
                    .child(div().size(px(8.0)).rounded_full().bg(tk.success))
                    .child(Label::new(summary.clone()).text_sm())
                    .child(
                        Button::new("open-backup")
                            .ghost()
                            .small()
                            .label("Open backup location")
                            .on_click(cx.listener(|this, _ev, _w, cx| this.open_last_backup(cx))),
                    ),
            );
        }

        let mut right = div()
            .v_flex()
            .gap_3()
            .flex_1()
            .h_full()
            .p_4()
            .child(Label::new("On this computer").text_sm().font_weight(FontWeight::SEMIBOLD))
            .child(muted(&tk, "Backup location"))
            .child(Input::new(&self.out_dir).w_full())
            .child(divider(&tk))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap_2()
                    .items_center()
                    .child(Label::new("Backups").text_sm().font_weight(FontWeight::SEMIBOLD))
                    .child(div().flex_1())
                    .child(
                        Button::new("browse-backup")
                            .ghost()
                            .small()
                            .icon(gpui_kit::assets::IconName::FolderOpen)
                            .label("Browse")
                            .disabled(self.running || self.selected_backup.is_none())
                            .on_click(cx.listener(|this, _ev, _w, cx| this.browse_selected_backup(cx))),
                    )
                    .child(
                        Button::new("rescan")
                            .ghost()
                            .small()
                            .icon(gpui_kit::assets::IconName::RefreshCw)
                            .label("Rescan")
                            .disabled(self.running)
                            .on_click(cx.listener(|this, _ev, _w, cx| this.rescan_backups(cx))),
                    ),
            );
        let mut backup_list = div()
            .id("backup-scroll")
            .track_scroll(&self.backup_scroll)
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_1()
            .w_full()
            .max_h(if self.backup_browse.is_some() { px(180.0) } else { px(320.0) });
        if self.backups.is_empty() {
            backup_list = backup_list.child(muted(&tk, "No backups found here yet. Backups are folders containing backupHistoryInfo.xml."));
        } else {
            let entity = cx.entity();
            for (idx, b) in self.backups.iter().enumerate() {
                let entity2 = entity.clone();
                let name = b.dir.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| b.dir.display().to_string());
                backup_list = backup_list.child(BackupRow {
                    icon: gpui_kit::assets::IconName::FolderOpen,
                    id: format!("backup-{idx}"),
                    name,
                    details: format!(
                        "{} · {} categories · {} files · {} · {}d ago",
                        b.model,
                        b.categories,
                        b.files,
                        human_bytes(b.bytes),
                        days_ago(b.modified_unix)
                    ),
                    selected: self.selected_backup.as_ref() == Some(&b.dir),
                    on_click: Box::new(move |_window, app| {
                        let _ = entity2.update(app, |this, cx| {
                            this.select_backup(idx, cx);
                        });
                    }),
                });
            }
        }
        right = right.child(backup_list.vertical_scrollbar(&self.backup_scroll));
        if self.backups.len() > 8 {
            right = right.child(muted(&tk, format!("+{} more in this folder. Newest shown first.", self.backups.len() - 8)));
        }
        if let Some(browse_dir) = &self.backup_browse {
            let browse_name = browse_dir
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| browse_dir.display().to_string());
            right = right
                .child(divider(&tk))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(Label::new(format!("Browsing {browse_name}")).text_sm().font_weight(FontWeight::SEMIBOLD))
                        .child(div().flex_1())
                        .child(
                            Button::new("close-browse")
                                .ghost()
                                .small()
                                .label("Close")
                                .on_click(cx.listener(|this, _ev, _w, cx| this.close_backup_browse(cx))),
                        ),
                )
                .child(muted(&tk, "Select a file, then pull it to this computer. Photos and videos are decrypted to normal files."))
                .child(Input::new(&self.backup_filter).w_full());
            let entity = cx.entity();
            let mut browse_list = div()
                .id("browse-scroll")
                .track_scroll(&self.browse_scroll)
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_1()
                .w_full()
                .max_h(px(180.0));
            let query = self.backup_filter.read(cx).value().to_lowercase();
            let visible: Vec<(usize, &BackupFileEntry)> = self
                .backup_files
                .iter()
                .enumerate()
                .filter(|(_, file)| {
                    query.is_empty()
                        || file.name.to_lowercase().contains(&query)
                        || file.category.to_lowercase().contains(&query)
                })
                .collect();
            if visible.is_empty() {
                browse_list = browse_list.child(muted(&tk, "No files match your filter."));
            }
            for (idx, file) in visible {
                let entity2 = entity.clone();
                browse_list = browse_list.child(BackupRow {
                    icon: gpui_kit::assets::IconName::File,
                    id: format!("browse-{idx}"),
                    name: file.name.clone(),
                    details: format!("{} · {}", file.category, human_bytes(file.bytes)),
                    selected: self.selected_backup_file == Some(idx),
                    on_click: Box::new(move |_window, app| {
                        let _ = entity2.update(app, |this, cx| {
                            this.selected_backup_file = Some(idx);
                            cx.notify();
                        });
                    }),
                });
            }
            right = right
                .child(browse_list.vertical_scrollbar(&self.browse_scroll))
                .child(
                    Button::new("pull-backup-file")
                        .secondary()
                        .icon(gpui_kit::assets::IconName::Download)
                        .label("Pull selected file from backup")
                        .disabled(self.running || self.selected_backup_file.is_none())
                        .on_click(cx.listener(|this, _ev, _w, cx| this.pull_selected_backup_file(cx))),
                );
        }
        if self.confirm_restore {
            let what = self
                .selected_backup
                .as_ref()
                .map(|d| d.display().to_string())
                .unwrap_or_default();
            right = right.child(
                div()
                    .v_flex()
                    .gap_3()
                    .rounded_md()
                    .border_1()
                    .border_color(tk.border)
                    .bg(tk.surface)
                    .p_4()
                    .child(Label::new(format!("Restore {what} to your phone? Selected categories will be written to the phone. The backup on this computer will not change.")).text_sm())
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .gap_2()
                            .items_center()
                            .child(
                                Button::new("confirm-restore")
                                    .danger()
                                    .label("Confirm restore")
                                    .disabled(self.running)
                                    .on_click(cx.listener(|this, _ev, _w, cx| this.run_restore(true, cx))),
                            )
                            .child(
                                Button::new("cancel-restore")
                                    .ghost()
                                    .label("Keep both as they are")
                                    .disabled(self.running)
                                    .on_click(cx.listener(|this, _ev, _w, cx| {
                                        this.confirm_restore = false;
                                        cx.notify();
                                    })),
                            ),
                    ),
            );
        }
        right = right.child(
            div()
                .flex()
                .flex_row()
                .flex_wrap()
                .gap_2()
                .items_center()
                .child(
                    Button::new("verify-backup")
                        .secondary()
                        .icon(gpui_kit::assets::IconName::DatabaseCheck)
                        .label("Verify all files")
                        .disabled(self.running || self.selected_backup.is_none())
                        .on_click(cx.listener(|this, _ev, _w, cx| this.run_verify(cx))),
                )
                .child(
                    Button::new("dryrun")
                        .secondary()
                        .icon(gpui_kit::assets::IconName::Check)
                        .label("Dry-run restore (check only)")
                        .disabled(self.running || self.selected_backup.is_none())
                        .on_click(cx.listener(|this, _ev, _w, cx| this.run_restore(false, cx))),
                )
                .child(
                    Button::new("restore")
                        .label("Restore to phone…")
                        .icon(gpui_kit::assets::IconName::ArchiveRestore)
                        .disabled(self.running || self.selected_backup.is_none())
                        .on_click(cx.listener(|this, _ev, _w, cx| {
                            this.confirm_restore = true;
                            cx.notify();
                        })),
                ),
        );
        if !self.items.is_empty() && self.selected_categories().is_empty() {
            right = right.child(muted(&tk, "No categories selected on the phone checklist, so restore will include all categories in the backup."));
        }
        right = right.child(div().flex_1());

        let mut log_div = div()
            .id("log-scroll")
            .track_scroll(&self.scroll)
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_1()
            .w_full()
            .flex_1();
        if self.log_lines.is_empty() {
            log_div = log_div.child(muted(&tk, "No activity yet. Back up or restore something and the details will appear here."));
        }
        for line in &self.log_lines {
            let color = if line.starts_with("BACKUP_ERROR")
                || line.starts_with("RESTORE_ERROR")
                || line.starts_with("LOAD_ERROR")
                || line.starts_with("PULL_ERROR")
                || line.starts_with("DEVICE_ERROR")
                || line.starts_with("VERIFY_ERROR")
            {
                tk.danger
            } else if line.starts_with("Tip:") {
                tk.accent
            } else {
                tk.text
            };
            log_div = log_div.child(Label::new(line.clone()).text_sm().text_color(color));
        }
        let log_div = log_div.vertical_scrollbar(&self.scroll);
        let mono = cx.theme().mono_font_family.clone();
        let activity = div()
            .v_flex()
            .gap_2()
            .h(px(if self.activity_expanded { 320.0 } else { 150.0 }))
            .w_full()
            .px_4()
            .py_3()
            .bg(tk.sidebar)
            .border_t_1()
            .border_color(tk.border)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(Label::new("Activity").text_sm().font_weight(FontWeight::SEMIBOLD))
                    .child(div().flex_1())
                    .child(muted(&tk, format!("{} line{}", self.log_lines.len(), if self.log_lines.len() == 1 { "" } else { "s" })))
                    .child(
                        Button::new("copy-log")
                            .ghost()
                            .small()
                            .icon(gpui_kit::assets::IconName::Copy)
                            .label("Copy")
                            .disabled(self.log_lines.is_empty())
                            .on_click(cx.listener(|this, _ev, _w, cx| this.copy_log(cx))),
                    )
                    .child(
                        Button::new("clear-log")
                            .ghost()
                            .small()
                            .label("Clear")
                            .disabled(self.log_lines.is_empty())
                            .on_click(cx.listener(|this, _ev, _w, cx| this.clear_log(cx))),
                    )
                    .child(
                        (if self.activity_expanded {
                            Button::new("activity-toggle").ghost().small().icon(gpui_kit::assets::IconName::ChevronUp)
                        } else {
                            Button::new("activity-toggle").ghost().small().icon(gpui_kit::assets::IconName::ChevronDown)
                        })
                        .label(if self.activity_expanded { "Collapse" } else { "Expand" })
                        .on_click(cx.listener(|this, _ev, _w, cx| this.toggle_activity(cx))),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .font_family(mono)
                    .rounded_md()
                    .border_1()
                    .border_color(tk.border)
                    .bg(tk.surface)
                    .p_2()
                    .child(log_div),
            );

        div()
            .v_flex()
            .size_full()
            .bg(tk.bg)
            .text_color(tk.text)
            .child(toolbar)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .w_full()
                    .child(left)
                    .child(center)
                    .child(right),
            )
            .child(activity)
    }
}


pub fn run() -> Result<()> {
    gpui_kit::application().run(|cx| {
        gpui_kit::init(cx);
        gpui_kit::component::theme::Theme::change(gpui_kit::component::theme::ThemeMode::Dark, None, cx);
        let bounds = Bounds::centered(None, size(px(1040.0), px(780.0)), cx);
        gpui_kit::open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            cx,
            |window, cx| cx.new(|cx| GuiApp::new(window, cx)),
        )
        .detach_and_log_err(cx);
    });
    Ok(())
}
