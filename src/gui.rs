//! GPUI GUI shell over the session_api library (feature `gui`).

use gpui_kit::assets::IconName;
use gpui_kit::base::StyledExt;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{Input, InputState};
use gpui_kit::component::label::Label;
use gpui_kit::component::progress::Progress;
use gpui_kit::component::scroll::ScrollableElement;
use gpui_kit::component::tab::{Tab, TabBar};
use gpui_kit::component::theme::{Theme, ThemeMode};
use gpui_kit::component::{ActiveTheme, Disableable, Icon, Sizable};
use gpui_kit::gpui::{
    div, hsla, prelude::*, px, rgb, size, App, Bounds, ClipboardItem, Context, Entity,
    FontWeight, Hsla, RenderOnce, ScrollHandle, SharedString, TitlebarOptions, Window,
    WindowBounds, WindowOptions,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;
use switchback::backup::ItemCategory;
use switchback::mtp::MtpClient;
use switchback::session_api::{
    backup_inner, fetch_item_categories, restore_inner, DeviceEntry, ProgressEvent,
};
use switchback::{transport, Result};

fn plural(n: u64, one: &str, many: &str) -> String {
    if n == 1 {
        format!("{n} {one}")
    } else {
        format!("{n} {many}")
    }
}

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
        let Ok(rd) = std::fs::read_dir(&p) else {
            continue;
        };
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

fn age_label(unix_secs: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(unix_secs);
    let secs = now.saturating_sub(unix_secs);
    if secs < 3600 {
        let m = (secs / 60).max(1);
        format!("{m}m ago")
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    }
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

fn default_backups_parent() -> String {
    if Path::new("work").is_dir() {
        "work".to_string()
    } else {
        default_out_dir()
    }
}

fn is_error_line(line: &str) -> bool {
    line.starts_with("BACKUP_ERROR")
        || line.starts_with("RESTORE_ERROR")
        || line.starts_with("LOAD_ERROR")
        || line.starts_with("PULL_ERROR")
        || line.starts_with("DEVICE_ERROR")
        || line.starts_with("VERIFY_ERROR")
}

struct BackupEntry {
    dir: PathBuf,
    model: String,
    categories: usize,
    files: u64,
    bytes: u64,
    modified_unix: u64,
    encrypted: bool,
}

fn scan_backups(parent: &Path) -> Vec<BackupEntry> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(parent) else {
        return out;
    };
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
                encrypted: summary.encrypted,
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
    } else if l.contains("not found") || l.contains("no such device") || l.contains("no device") || l.contains("file transfer") {
        Some("Phone not found. Unlock it, pull down the USB notification, choose File Transfer, then plug the cable back in.".to_string())
    } else {
        None
    }
}

fn apply_switchback_theme(cx: &mut App) {
    Theme::change(ThemeMode::Dark, None, cx);
    Theme::update(cx, |theme| {
        theme.font_size = px(13.0);
        theme.radius = px(6.0);

        let bg: Hsla = rgb(0x141417).into();
        let panel: Hsla = rgb(0x18181c).into();
        let surface: Hsla = rgb(0x1d1d22).into();
        let secondary: Hsla = rgb(0x232329).into();
        let secondary_hover: Hsla = rgb(0x2c2c34).into();
        let secondary_active: Hsla = rgb(0x1f1f25).into();
        let border: Hsla = rgb(0x282830).into();
        let input_border: Hsla = rgb(0x32323c).into();
        let fg: Hsla = rgb(0xececf0).into();
        let muted_fg: Hsla = rgb(0x90909d).into();

        let accent: Hsla = rgb(0x3b82f6).into();
        let accent_hover: Hsla = rgb(0x2f74e8).into();
        let accent_active: Hsla = rgb(0x2563eb).into();
        let accent_soft: Hsla = hsla(217.0 / 360.0, 0.91, 0.60, 0.14);

        let danger: Hsla = rgb(0xef4444).into();
        let danger_hover: Hsla = rgb(0xdc2626).into();
        let danger_active: Hsla = rgb(0xb91c1c).into();
        let success: Hsla = rgb(0x22c55e).into();
        let warning: Hsla = rgb(0xf59e0b).into();
        let white: Hsla = rgb(0xffffff).into();

        let c = &mut theme.colors;
        c.background = bg;
        c.foreground = fg;
        c.sidebar = panel;
        c.sidebar_foreground = fg;
        c.sidebar_border = border;
        c.title_bar = panel;
        c.title_bar_border = border;
        c.status_bar = panel;
        c.status_bar_border = border;
        c.border = border;
        c.input = input_border;
        c.ring = accent;
        c.caret = fg;
        c.muted = surface;
        c.muted_foreground = muted_fg;
        c.accent = secondary;
        c.accent_foreground = fg;
        c.secondary = secondary;
        c.secondary_hover = secondary_hover;
        c.secondary_active = secondary_active;
        c.secondary_foreground = fg;
        c.button_secondary = secondary;
        c.button_secondary_hover = secondary_hover;
        c.button_secondary_active = secondary_active;
        c.button_secondary_foreground = fg;
        c.primary = accent;
        c.primary_hover = accent_hover;
        c.primary_active = accent_active;
        c.primary_foreground = white;
        c.button_primary = accent;
        c.button_primary_hover = accent_hover;
        c.button_primary_active = accent_active;
        c.button_primary_foreground = white;
        c.danger = danger;
        c.danger_hover = danger_hover;
        c.danger_active = danger_active;
        c.danger_foreground = white;
        c.button_danger = danger;
        c.button_danger_hover = danger_hover;
        c.button_danger_active = danger_active;
        c.button_danger_foreground = white;
        c.success = success;
        c.warning = warning;
        c.selection = accent_soft;
        c.list = bg;
        c.list_hover = rgb(0x1f1f25).into();
        c.list_active = accent_soft;
        c.list_active_border = accent;
        c.progress_bar = accent;
        c.tab_bar_segmented = surface;
        c.tab_active = rgb(0x2b2b34).into();
        c.tab_active_foreground = rgb(0xf4f4f7).into();
        c.tab_foreground = muted_fg;
        c.scrollbar = hsla(0.0, 0.0, 0.0, 0.0);
        c.scrollbar_thumb = hsla(240.0 / 360.0, 0.06, 0.45, 0.45);
        c.scrollbar_thumb_hover = hsla(240.0 / 360.0, 0.06, 0.60, 0.65);
    });
}

struct Tokens {
    bg: Hsla,
    panel: Hsla,
    surface: Hsla,
    hover: Hsla,
    text: Hsla,
    muted: Hsla,
    border: Hsla,
    accent: Hsla,
    accent_soft: Hsla,
    success: Hsla,
    success_soft: Hsla,
    danger: Hsla,
    danger_soft: Hsla,
    warning: Hsla,
    warning_soft: Hsla,
}

impl Tokens {
    fn from_theme(t: &Theme) -> Self {
        Self {
            bg: t.background,
            panel: t.sidebar,
            surface: t.muted,
            hover: t.list_hover,
            text: t.foreground,
            muted: t.muted_foreground,
            border: t.border,
            accent: t.primary,
            accent_soft: hsla(217.0 / 360.0, 0.91, 0.60, 0.14),
            success: t.success,
            success_soft: hsla(142.0 / 360.0, 0.71, 0.45, 0.14),
            danger: t.danger,
            danger_soft: hsla(0.0, 0.84, 0.60, 0.12),
            warning: t.warning,
            warning_soft: hsla(38.0 / 360.0, 0.92, 0.50, 0.12),
        }
    }
}

fn muted_text(tk: &Tokens, text: impl Into<SharedString>) -> Label {
    Label::new(text).text_xs().text_color(tk.muted)
}

fn hairline(tk: &Tokens) -> gpui_kit::Div {
    div().h(px(1.0)).w_full().flex_shrink_0().bg(tk.border)
}

fn status_pill(tk: &Tokens, status: &str, running: bool) -> gpui_kit::Div {
    let (dot, bg, fg) = if status == "error" {
        (tk.danger, tk.danger_soft, tk.danger)
    } else if running {
        (tk.accent, tk.accent_soft, tk.accent)
    } else if status == "done" {
        (tk.success, tk.success_soft, tk.success)
    } else {
        (tk.muted, tk.surface, tk.muted)
    };
    let label = match status {
        "idle" => "Idle".to_string(),
        "done" => "Done".to_string(),
        "error" => "Error".to_string(),
        other => other.to_string(),
    };
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap_1p5()
        .px_2()
        .h(px(22.0))
        .rounded_full()
        .bg(bg)
        .child(div().size(px(6.0)).rounded_full().bg(dot))
        .child(Label::new(label).text_xs().text_color(fg))
}

fn count_badge(tk: &Tokens, text: impl Into<SharedString>) -> gpui_kit::Div {
    div()
        .px_1p5()
        .h(px(18.0))
        .flex()
        .items_center()
        .rounded_sm()
        .bg(tk.surface)
        .child(Label::new(text).text_xs().text_color(tk.muted))
}

fn empty_state(
    tk: &Tokens,
    icon: IconName,
    title: impl Into<SharedString>,
    description: impl Into<SharedString>,
    action: Option<Button>,
) -> gpui_kit::Div {
    let mut col = div()
        .v_flex()
        .flex_1()
        .w_full()
        .items_center()
        .justify_center()
        .gap_2()
        .px_6()
        .py_8()
        .child(
            div()
                .size(px(36.0))
                .rounded_full()
                .bg(tk.surface)
                .border_1()
                .border_color(tk.border)
                .flex()
                .items_center()
                .justify_center()
                .child(Icon::new(icon).size(px(16.0)).text_color(tk.muted)),
        )
        .child(
            Label::new(title)
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(tk.text)
                .text_center(),
        )
        .child(
            Label::new(description)
                .text_xs()
                .text_color(tk.muted)
                .text_center()
                .max_w(px(280.0)),
        );
    if let Some(btn) = action {
        col = col.child(div().pt_2().child(btn));
    }
    col
}

#[derive(IntoElement)]
struct ListRow {
    id: String,
    icon: IconName,
    title: String,
    subtitle: Option<String>,
    trailing: Option<String>,
    selected: bool,
    on_click: Box<dyn Fn(usize, &mut Window, &mut App)>,
}

impl RenderOnce for ListRow {
    fn render(self, _window: &mut Window, cx: &mut App) -> impl IntoElement {
        let tk = Tokens::from_theme(cx.theme());
        let handler = self.on_click;
        let icon_color = if self.selected { tk.accent } else { tk.muted };

        let mut text_col = div().v_flex().flex_1().min_w_0().gap_0p5().child(
            Label::new(self.title)
                .text_sm()
                .font_weight(if self.selected {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::MEDIUM
                })
                .text_color(tk.text),
        );
        if let Some(sub) = self.subtitle {
            text_col = text_col.child(Label::new(sub).text_xs().text_color(tk.muted));
        }

        let mut row = div()
            .id(self.id)
            .flex()
            .flex_row()
            .items_center()
            .gap_2p5()
            .w_full()
            .min_w_0()
            .rounded_md()
            .pl_2()
            .pr_2p5()
            .py_1p5()
            .relative()
            .bg(if self.selected {
                tk.accent_soft
            } else {
                hsla(0.0, 0.0, 0.0, 0.0)
            })
            .hover(|this| {
                if self.selected {
                    this
                } else {
                    this.bg(tk.hover)
                }
            })
            .on_click(move |ev, window, app| handler(ev.click_count(), window, app))
            .child(
                div()
                    .w(px(2.0))
                    .h(px(20.0))
                    .rounded_full()
                    .flex_shrink_0()
                    .bg(if self.selected {
                        tk.accent
                    } else {
                        hsla(0.0, 0.0, 0.0, 0.0)
                    }),
            )
            .child(
                Icon::new(self.icon)
                    .size(px(15.0))
                    .flex_shrink_0()
                    .text_color(icon_color),
            )
            .child(text_col);

        if let Some(trailing) = self.trailing {
            row = row.child(
                Label::new(trailing)
                    .text_xs()
                    .text_color(tk.muted)
                    .flex_shrink_0(),
            );
        }
        row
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
    DeviceList {
        path: Vec<String>,
        entries: Vec<DeviceEntry>,
    },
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
    let stem = dest
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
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
    backup_password: Entity<InputState>,
    restore_password: Entity<InputState>,
    encrypt_backup: bool,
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
        let initial_parent = default_backups_parent();
        let backups = scan_backups(Path::new(&initial_parent));
        let selected_backup = backups.first().map(|b| b.dir.clone());
        Self {
            devices,
            device_poll_started: false,
            items: Vec::new(),
            out_dir: cx.new(|cx| InputState::new(window, cx).default_value(default_out_dir())),
            backups_parent: cx.new(|cx| InputState::new(window, cx).default_value(initial_parent)),
            backup_password: cx.new(|cx| {
                InputState::new(window, cx)
                    .default_value("")
                    .placeholder("PIN, 4 to 16 digits")
            }),
            restore_password: cx.new(|cx| {
                InputState::new(window, cx)
                    .default_value("")
                    .placeholder("Backup PIN")
            }),
            encrypt_backup: false,
            category_filter: cx.new(|cx| {
                InputState::new(window, cx)
                    .default_value("")
                    .placeholder("Filter categories")
            }),
            backup_filter: cx.new(|cx| {
                InputState::new(window, cx)
                    .default_value("")
                    .placeholder("Filter files")
            }),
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
                cx.background_executor()
                    .timer(Duration::from_secs(2))
                    .await;
                let update = this.update(cx, |this, cx| {
                    if !this.running {
                        let next: Vec<String> = transport::list_devices()
                            .unwrap_or_default()
                            .iter()
                            .map(|(vid, pid, name)| format!("{vid:04x}:{pid:04x}  {name}"))
                            .collect();
                        if next != this.devices {
                            this.devices = next;
                            cx.notify();
                        }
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
                "Saved {}, {} ({})",
                plural(files, "file", "files"),
                plural(cats as u64, "category", "categories"),
                human_bytes(bytes),
            ));
            self.last_backup = Some(dir);
        }
    }

    fn begin_job(
        &mut self,
        label: &str,
        cx: &mut Context<Self>,
    ) -> (mpsc::Sender<GuiMsg>, Arc<AtomicBool>) {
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
                cx.background_executor()
                    .timer(Duration::from_millis(100))
                    .await;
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
                                let is_error = is_error_line(&line);
                                if line == "BACKUP_DONE" {
                                    this.status = "done".into();
                                    this.finish_backup_summary();
                                } else if line == "RESTORE_DONE"
                                    || line.starts_with("DRYRUN_DONE")
                                    || line.starts_with("VERIFY_DONE")
                                    || line == "PULL_DONE"
                                {
                                    this.status = "done".into();
                                } else if is_error {
                                    this.status = "error".into();
                                }
                                let hint = if is_error {
                                    friendly_hint(&line)
                                } else {
                                    None
                                };
                                this.log_lines.push(SharedString::from(line));
                                if let Some(hint) = hint {
                                    this.log_lines
                                        .push(SharedString::from(format!("Tip: {hint}")));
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
                                this.status = "Categories loaded".into();
                                this.cat_scroll.scroll_to_item(0);
                            }
                            GuiMsg::DeviceList { path, entries } => {
                                this.device_path = path;
                                this.device_entries = entries;
                                this.device_loaded = true;
                                this.explorer_scroll.scroll_to_item(0);
                                this.status = "Folder loaded".into();
                            }
                        }
                    }
                    if this.log_lines.len() > 1000 {
                        let excess = this.log_lines.len() - 1000;
                        this.log_lines.drain(..excess);
                    }
                    if disconnected {
                        this.running = false;
                        let s = this.status.to_lowercase();
                        if s.contains("running")
                            || s.contains("loading")
                            || s.contains("cancelling")
                            || s.contains("dry-run")
                        {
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
        if files && !self.devices.is_empty() && !self.device_loaded && !self.running {
            self.load_device_folder(Vec::new(), cx);
        } else {
            cx.notify();
        }
    }

    fn load_device_folder(&mut self, path: Vec<String>, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let (tx, _cancel) = self.begin_job("Loading device folder", cx);
        std::thread::spawn(move || {
            let tx_log = tx.clone();
            let result = (|| -> Result<Vec<DeviceEntry>> {
                let transport = transport::open_mtp_phone()?;
                let mut client = MtpClient::new(transport);
                let r = switchback::session_api::list_device_folder(
                    &mut client,
                    &path,
                    &mut |m: String| {
                        let _ = tx_log.send(GuiMsg::Log(m));
                    },
                );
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
        let Some(entry) = self.device_entries.get(idx) else {
            return;
        };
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
        let Some(name) = self.selected_device.clone() else {
            return;
        };
        let path = self.device_path.clone();
        let dest = unique_dest(pulled_dir().join(&name));
        let (tx, cancel_flag) = self.begin_job("Pull running", cx);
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
            self.log_lines
                .push(SharedString::from("Select a backup first."));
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
                            name: f
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| f.display().to_string()),
                            bytes: std::fs::metadata(f).map(|m| m.len()).unwrap_or(0),
                        });
                    }
                }
                let n = entries.len() as u64;
                self.backup_files = entries;
                self.backup_browse = Some(dir);
                self.selected_backup_file = None;
                self.log_lines.push(SharedString::from(format!(
                    "Browsing backup with {}",
                    plural(n, "file", "files")
                )));
            }
            Err(e) => {
                let line = format!("PULL_ERROR load_backup failed: {e}");
                if let Some(hint) = friendly_hint(&line) {
                    self.log_lines
                        .push(SharedString::from(format!("Tip: {hint}")));
                }
                self.log_lines.push(SharedString::from(line));
                self.status = "error".into();
            }
        }
        cx.notify();
    }

    fn close_backup_browse(&mut self, cx: &mut Context<Self>) {
        self.backup_browse = None;
        self.backup_files.clear();
        self.selected_backup_file = None;
        cx.notify();
    }

    fn pull_selected_backup_file(&mut self, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let Some(src) = self
            .selected_backup_file
            .and_then(|i| self.backup_files.get(i))
        else {
            return;
        };
        let entry = BackupFileEntry {
            category: src.category.clone(),
            path: src.path.clone(),
            name: src.name.clone(),
            bytes: src.bytes,
        };
        let Some(dir) = self.backup_browse.clone() else {
            return;
        };
        let password = self.restore_password.read(cx).value().to_string();
        let dest = unique_dest(pulled_dir().join(&entry.category).join(&entry.name));
        let (tx, _cancel) = self.begin_job("Pull running", cx);
        std::thread::spawn(move || {
            let send = |m: GuiMsg| {
                let _ = tx.send(m);
            };
            let result = (|| -> Result<()> {
                let summary = switchback::backup::load_backup(&dir)?;
                let pin = if summary.encrypted {
                    if password.is_empty() {
                        return Err("backup is encrypted; enter the backup PIN first".into());
                    }
                    Some(password.as_str())
                } else {
                    None
                };
                let bytes = switchback::backup::decrypt_backup_file_with(&summary, &entry.path, pin)?;
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&dest, &bytes)?;
                send(GuiMsg::Progress(ProgressEvent::step(
                    "Pulling from backup",
                    entry.name.clone(),
                    bytes.len() as u64,
                    bytes.len() as u64,
                )));
                send(GuiMsg::Log(format!(
                    "pulled {} ({} bytes) to {}",
                    entry.name,
                    bytes.len(),
                    dest.display()
                )));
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
        let text = self
            .log_lines
            .iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.status = "Log copied".into();
        cx.notify();
    }

    fn run_verify(&mut self, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let Some(dir) = self.selected_backup.clone() else {
            self.log_lines
                .push(SharedString::from("Select a backup first."));
            cx.notify();
            return;
        };
        let password = self.restore_password.read(cx).value().to_string();
        let (tx, cancel_flag) = self.begin_job("Verify running", cx);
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
            let pin = if summary.encrypted {
                if password.is_empty() {
                    send(GuiMsg::Log("VERIFY_ERROR backup is encrypted; enter the backup PIN first".to_string()));
                    return;
                }
                if let Err(e) = switchback::backup::verify_backup_password(&summary, &password) {
                    send(GuiMsg::Log(format!("VERIFY_ERROR {e}")));
                    return;
                }
                Some(password.as_str())
            } else {
                None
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
                    match switchback::backup::decrypt_backup_file_with(&summary, f, pin) {
                        Ok(_) => {
                            ok_files += 1;
                            done += size;
                            let name = f
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_default();
                            send(GuiMsg::Progress(ProgressEvent::step(
                                "Verifying backup",
                                name,
                                done,
                                total,
                            )));
                        }
                        Err(e) => {
                            failed += 1;
                            send(GuiMsg::Log(format!(
                                "verify failed {cat}/{}: {e}",
                                f.display()
                            )));
                        }
                    }
                }
            }
            if failed == 0 {
                send(GuiMsg::Log(format!(
                    "VERIFY_DONE {} decrypted ok",
                    plural(ok_files, "file", "files")
                )));
            } else {
                send(GuiMsg::Log(format!(
                    "VERIFY_ERROR {} failed verification",
                    plural(failed, "file", "files")
                )));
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
        if let Some(browse_dir) = &self.backup_browse {
            if !self.backups.iter().any(|b| &b.dir == browse_dir) {
                self.close_backup_browse(cx);
            }
        }
        let n = self.backups.len() as u64;
        self.log_lines.push(SharedString::from(format!(
            "Found {} in {}",
            plural(n, "backup", "backups"),
            parent.display()
        )));
        cx.notify();
    }

    fn select_backup(&mut self, idx: usize, cx: &mut Context<Self>) {
        if let Some(b) = self.backups.get(idx) {
            self.selected_backup = Some(b.dir.clone());
            self.confirm_restore = false;
        }
        cx.notify();
    }

    fn request_cancel(&mut self, cx: &mut Context<Self>) {
        self.cancel_flag.store(true, Ordering::Relaxed);
        self.status = "Cancelling".into();
        cx.notify();
    }

    fn open_last_backup(&mut self, cx: &mut Context<Self>) {
        let Some(dir) = self.last_backup.clone() else {
            return;
        };
        #[cfg(target_os = "linux")]
        let result = std::process::Command::new("xdg-open").arg(&dir).spawn();
        #[cfg(target_os = "windows")]
        let result = std::process::Command::new("explorer").arg(&dir).spawn();
        #[cfg(target_os = "macos")]
        let result = std::process::Command::new("open").arg(&dir).spawn();
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        let result: std::io::Result<std::process::Child> = Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "no file opener on this platform",
        ));
        if let Err(e) = result {
            self.log_lines
                .push(SharedString::from(format!("Could not open folder: {e}")));
        }
        cx.notify();
    }

    fn run_load_categories(&mut self, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let (tx, _cancel) = self.begin_job("Loading categories", cx);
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
                    let n = cats.len() as u64;
                    let _ = tx.send(GuiMsg::Log(format!(
                        "Loaded {} from the phone",
                        plural(n, "category", "categories")
                    )));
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
            self.log_lines.push(SharedString::from(
                "Select at least one category, or press All.",
            ));
            cx.notify();
            return;
        }
        let out = PathBuf::from(self.out_dir.read(cx).value().as_ref());
        let password = if self.encrypt_backup {
            let pin = self.backup_password.read(cx).value().to_string();
            if let Err(e) = switchback::backup::validate_pin(&pin) {
                self.log_lines.push(SharedString::from(format!(
                    "Enter a backup PIN of 4 to 16 digits, or untick Encrypt backup. ({e})"
                )));
                cx.notify();
                return;
            }
            Some(pin)
        } else {
            None
        };
        self.active_backup_dir = Some(out.clone());
        self.backup_summary = None;
        let (tx, cancel_flag) = self.begin_job("Backup running", cx);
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
                    password.as_deref(),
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
            self.log_lines.push(SharedString::from(
                "No backup selected. Point Backups folder at your backups and press Rescan.",
            ));
            cx.notify();
            return;
        };
        let categories = self.selected_categories();
        let password = self.restore_password.read(cx).value().to_string();
        let (tx, cancel_flag) = self.begin_job(
            if execute {
                "Restore running"
            } else {
                "Restore dry-run"
            },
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
            let pin = if summary.encrypted {
                if password.is_empty() {
                    send("RESTORE_ERROR backup is encrypted; enter the backup PIN first".to_string());
                    return;
                }
                if let Err(e) = switchback::backup::verify_backup_password(&summary, &password) {
                    send(format!("RESTORE_ERROR {e}"));
                    return;
                }
                Some(password.as_str())
            } else {
                None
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
                    match switchback::backup::decrypt_backup_file_with(&summary, first, pin) {
                        Ok(pt) => send(format!(
                            "validate {cat}: {} -> {} bytes ok",
                            first.display(),
                            pt.len()
                        )),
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
                    pin,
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
            if std::env::var_os("SWITCHBACK_START_FILES").is_some()
                && !self.devices.is_empty()
                && !self.device_loaded
            {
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
        let error_count = self.log_lines.iter().filter(|l| is_error_line(l)).count();
        let entity = cx.entity();

        // Top toolbar
        let toolbar = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_3()
            .h(px(48.0))
            .flex_shrink_0()
            .w_full()
            .px_4()
            .bg(tk.panel)
            .border_b_1()
            .border_color(tk.border)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .size(px(24.0))
                            .rounded_md()
                            .bg(tk.accent_soft)
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(
                                Icon::new(IconName::Smartphone)
                                    .size(px(14.0))
                                    .text_color(tk.accent),
                            ),
                    )
                    .child(
                        Label::new("Switchback")
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD),
                    ),
            )
            .child(div().w(px(1.0)).h(px(18.0)).bg(tk.border))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(div().size(px(7.0)).rounded_full().bg(if connected {
                        tk.success
                    } else {
                        tk.muted
                    }))
                    .child(
                        Label::new(device_name)
                            .text_sm()
                            .text_color(if connected { tk.text } else { tk.muted }),
                    ),
            )
            .child(status_pill(&tk, self.status.as_ref(), self.running))
            .child(div().flex_1())
            .child(
                Button::new("refresh")
                    .ghost()
                    .small()
                    .icon(IconName::RefreshCw)
                    .label("Refresh")
                    .disabled(self.running)
                    .on_click(cx.listener(|this, _ev, _w, cx| {
                        this.refresh_devices(cx);
                    })),
            );

        let loading_categories = self.running && self.status.as_ref() == "Loading categories";
        let loading_folder = self.running && self.status.as_ref() == "Loading device folder";
        let wait_hint = self.log_lines.iter().rev().find_map(|l| {
            let s = l.as_ref();
            if s.starts_with("Waiting for the phone app")
                || s.starts_with("Phone did not answer")
            {
                Some(s.to_string())
            } else {
                None
            }
        });

        // Left pane: On the phone
        let mut left_body = div()
            .v_flex()
            .flex_1()
            .min_h_0()
            .w_full()
            .px_4()
            .pt_4()
            .pb_3()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .h(px(28.0))
                    .flex_shrink_0()
                    .gap_2()
                    .child(
                        Label::new("On the phone")
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD),
                    )
                    .when(!self.items.is_empty() && !self.files_tab, |this| {
                        this.child(count_badge(&tk, format!("{}", self.items.len())))
                    })
                    .when(self.device_loaded && self.files_tab, |this| {
                        this.child(count_badge(&tk, format!("{}", self.device_entries.len())))
                    })
                    .child(div().flex_1())
                    .when(!self.files_tab && !self.items.is_empty(), |this| {
                        this.child(
                            Button::new("load-categories")
                                .secondary()
                                .small()
                                .icon(IconName::RefreshCw)
                                .label("Reload")
                                .disabled(self.running || !connected)
                                .on_click(cx.listener(|this, _ev, _w, cx| {
                                    this.run_load_categories(cx)
                                })),
                        )
                    }),
            )
            .child(
                div()
                    .w_full()
                    .border_b_1()
                    .border_color(tk.border)
                    .child(
                        TabBar::new("phone-tabs")
                            .underline()
                            .selected_index(if self.files_tab { 1 } else { 0 })
                            .on_click(cx.listener(|this, idx, _w, cx| {
                                this.set_files_tab(*idx == 1, cx);
                            }))
                            .child(
                                Tab::new().aria_label("Checklist").child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_1p5()
                                        .child(Icon::new(IconName::ListChecks).size(px(14.0)))
                                        .child("Checklist"),
                                ),
                            )
                            .child(
                                Tab::new().aria_label("Files").child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap_1p5()
                                        .child(Icon::new(IconName::Folder).size(px(14.0)))
                                        .child("Files"),
                                ),
                            ),
                    ),
            );

        if !self.files_tab {
            if self.items.is_empty() {
                if loading_categories {
                    let desc = wait_hint.unwrap_or_else(|| {
                        "Connecting to your phone and reading available backup categories…"
                            .to_string()
                    });
                    left_body = left_body.child(empty_state(
                        &tk,
                        IconName::RefreshCw,
                        "Loading categories…",
                        desc,
                        None,
                    ));
                } else {
                    let (title, desc) = if connected {
                        (
                            "No categories loaded",
                            "Load categories to inspect sizes and choose items, or back up everything the phone offers.",
                        )
                    } else {
                        (
                            "Connect your phone",
                            "Unlock it, open the USB notification, choose File Transfer, and tap the prompt when it appears.",
                        )
                    };
                    left_body = left_body.child(empty_state(
                        &tk,
                        if connected {
                            IconName::ListChecks
                        } else {
                            IconName::Smartphone
                        },
                        title,
                        desc,
                        connected.then(|| {
                            Button::new("empty-load-categories")
                                .secondary()
                                .small()
                                .icon(IconName::Download)
                                .label("Load categories")
                                .disabled(self.running)
                                .on_click(cx.listener(|this, _ev, _w, cx| {
                                    this.run_load_categories(cx)
                                }))
                        }),
                    ));
                }
            } else {
                let checked = self.selected_categories().len();
                let selected_bytes = self.selected_bytes();
                left_body = left_body
                    .child(
                        Input::new(&self.category_filter)
                            .w_full()
                            .cleanable(true)
                            .prefix(
                                Icon::new(IconName::Search)
                                    .size(px(14.0))
                                    .text_color(tk.muted),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(muted_text(
                                &tk,
                                format!(
                                    "{checked} of {} selected · {}",
                                    self.items.len(),
                                    human_bytes(selected_bytes)
                                ),
                            ))
                            .child(div().flex_1())
                            .child(
                                Button::new("select-all")
                                    .ghost()
                                    .xsmall()
                                    .label("All")
                                    .disabled(self.running)
                                    .on_click(cx.listener(|this, _ev, _w, cx| {
                                        this.set_all_categories(true, cx)
                                    })),
                            )
                            .child(
                                Button::new("select-none")
                                    .ghost()
                                    .xsmall()
                                    .label("None")
                                    .disabled(self.running)
                                    .on_click(cx.listener(|this, _ev, _w, cx| {
                                        this.set_all_categories(false, cx)
                                    })),
                            ),
                    );

                let query = self.category_filter.read(cx).value().to_lowercase();
                let visible: Vec<(usize, &ItemCatState)> = self
                    .items
                    .iter()
                    .enumerate()
                    .filter(|(_, item)| {
                        query.is_empty() || item.name.to_lowercase().contains(&query)
                    })
                    .collect();

                let mut cat_div = div()
                    .id("cat-scroll")
                    .track_scroll(&self.cat_scroll)
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .w_full()
                    .flex_1()
                    .min_h_0()
                    .pr_2();

                if visible.is_empty() {
                    cat_div = cat_div.child(
                        div()
                            .py_6()
                            .flex()
                            .justify_center()
                            .child(muted_text(&tk, "No categories match your filter.")),
                    );
                }
                for (idx, item) in visible {
                    let entity2 = entity.clone();
                    cat_div = cat_div.child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .px_2()
                            .py_1p5()
                            .rounded_md()
                            .hover(|this| this.bg(tk.hover))
                            .child(
                                Checkbox::new(format!("cat-{idx}"))
                                    .label(item.name.clone())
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
                            )
                            .child(div().flex_1())
                            .child(muted_text(
                                &tk,
                                format!(
                                    "{} · {}",
                                    plural(item.count, "item", "items"),
                                    human_bytes(item.bytes)
                                ),
                            )),
                    );
                }
                left_body = left_body.child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .child(cat_div.vertical_scrollbar(&self.cat_scroll)),
                );
            }
        } else {
            let path_label = if self.device_path.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", self.device_path.join("/"))
            };
            left_body = left_body.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_1p5()
                    .px_1p5()
                    .h(px(30.0))
                    .rounded_md()
                    .bg(tk.surface)
                    .child(
                        Button::new("device-up")
                            .ghost()
                            .xsmall()
                            .icon(IconName::ArrowUp)
                            .disabled(self.running || self.device_path.is_empty())
                            .on_click(cx.listener(|this, _ev, _w, cx| this.device_up(cx))),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Label::new(path_label).text_xs().text_color(tk.muted)),
                    )
                    .child(
                        Button::new("device-refresh")
                            .ghost()
                            .xsmall()
                            .icon(IconName::RefreshCw)
                            .disabled(self.running || !connected)
                            .on_click(cx.listener(|this, _ev, _w, cx| {
                                let path = this.device_path.clone();
                                this.load_device_folder(path, cx);
                            })),
                    ),
            );

            if self.device_entries.is_empty() && loading_folder {
                left_body = left_body.child(empty_state(
                    &tk,
                    IconName::RefreshCw,
                    "Loading files…",
                    "Reading folder contents from your phone…",
                    None,
                ));
            } else if self.device_entries.is_empty() && !self.device_loaded {
                let (icon, title, desc) = if connected {
                    (
                        IconName::Folder,
                        "Phone storage not loaded",
                        "Load files with your phone unlocked to browse folders and pull individual photos or videos.",
                    )
                } else {
                    (
                        IconName::Smartphone,
                        "Connect your phone",
                        "Unlock it, open the USB notification, and choose File Transfer to browse phone storage.",
                    )
                };
                left_body = left_body.child(empty_state(
                    &tk,
                    icon,
                    title,
                    desc,
                    connected.then(|| {
                        Button::new("load-device-root")
                            .secondary()
                            .small()
                            .icon(IconName::FolderOpen)
                            .label("Load files")
                            .disabled(self.running)
                            .on_click(cx.listener(|this, _ev, _w, cx| {
                                this.load_device_folder(Vec::new(), cx);
                            }))
                    }),
                ));
            } else if self.device_entries.is_empty() {
                left_body = left_body.child(empty_state(
                    &tk,
                    IconName::FolderOpen,
                    "Empty folder",
                    "There are no files or subfolders here.",
                    None,
                ));
            } else {
                let mut entries_div = div()
                    .id("explorer-scroll")
                    .track_scroll(&self.explorer_scroll)
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .w_full()
                    .flex_1()
                    .min_h_0()
                    .pr_2();
                for (idx, entry) in self.device_entries.iter().enumerate() {
                    let entity2 = entity.clone();
                    entries_div = entries_div.child(ListRow {
                        id: format!("device-{idx}"),
                        icon: if entry.is_folder {
                            IconName::Folder
                        } else {
                            IconName::File
                        },
                        title: entry.name.clone(),
                        subtitle: None,
                        trailing: Some(if entry.is_folder {
                            "Folder".to_string()
                        } else {
                            human_bytes(entry.size)
                        }),
                        selected: !entry.is_folder
                            && self.selected_device.as_ref() == Some(&entry.name),
                        on_click: Box::new(move |_clicks, _window, app| {
                            let _ = entity2.update(app, |this, cx| {
                                this.open_device_entry(idx, cx);
                            });
                        }),
                    });
                }
                left_body = left_body.child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .child(entries_div.vertical_scrollbar(&self.explorer_scroll)),
                );
            }
            left_body = left_body.child(hairline(&tk)).child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .child(muted_text(
                        &tk,
                        self.selected_device
                            .as_deref()
                            .unwrap_or("Select a file to pull"),
                    ))
                    .child(div().flex_1())
                    .child(
                        Button::new("pull-device")
                            .secondary()
                            .small()
                            .icon(IconName::Download)
                            .label("Pull file")
                            .disabled(self.running || !connected || self.selected_device.is_none())
                            .on_click(cx.listener(|this, _ev, _w, cx| {
                                this.pull_selected_device(cx)
                            })),
                    ),
            );
        }

        // Left pane footer (primary Backup action + progress)
        let backup_label = if self.items.is_empty() || self.selected_categories().is_empty() {
            "Back up".to_string()
        } else {
            format!("Back up ({})", human_bytes(self.selected_bytes()))
        };
        let left_footer = if self.running {
            let pct_num = if self.progress_total > 0 {
                (self.progress_done as f64 * 100.0 / self.progress_total as f64) as f32
            } else {
                0.0
            };
            let caption = if self.progress_current.is_empty() {
                self.progress_label.clone()
            } else {
                format!("{}: {}", self.progress_label, self.progress_current)
            };
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .h(px(64.0))
                .flex_shrink_0()
                .w_full()
                .px_4()
                .bg(tk.panel)
                .border_t_1()
                .border_color(tk.border)
                .child(
                    div()
                        .v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_1p5()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap_2()
                                .child(Label::new(caption).text_xs().text_color(tk.text))
                                .child(div().flex_1())
                                .when(self.progress_total > 0, |this| {
                                    this.child(muted_text(&tk, format!("{:.0}%", pct_num.round())))
                                }),
                        )
                        .child(if self.progress_total > 0 {
                            Progress::new("job-progress")
                                .value(pct_num)
                                .accessibility_label("Transfer progress")
                                .w_full()
                        } else {
                            Progress::new("job-progress")
                                .loading(true)
                                .accessibility_label("Working")
                                .w_full()
                        }),
                )
                .child(
                    Button::new("cancel-job")
                        .danger()
                        .small()
                        .icon(IconName::Square)
                        .label("Cancel")
                        .on_click(cx.listener(|this, _ev, _w, cx| this.request_cancel(cx))),
                )
        } else {
            let mut info = div().v_flex().flex_1().min_w_0().gap_0p5();
            if let Some(summary) = &self.backup_summary {
                info = info
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_1p5()
                            .child(
                                Icon::new(IconName::CircleCheck)
                                    .size(px(13.0))
                                    .text_color(tk.success),
                            )
                            .child(
                                Label::new(summary.clone())
                                    .text_xs()
                                    .text_color(tk.success),
                            ),
                    )
                    .child(
                        Button::new("open-backup")
                            .ghost()
                            .xsmall()
                            .icon(IconName::ExternalLink)
                            .label("Open folder")
                            .on_click(cx.listener(|this, _ev, _w, cx| {
                                this.open_last_backup(cx)
                            })),
                    );
            } else {
                info = info
                    .child(
                        Label::new("Phone to computer")
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(tk.text),
                    )
                    .child(muted_text(
                        &tk,
                        if !connected {
                            "Connect a phone to back up".to_string()
                        } else if self.items.is_empty() {
                            "Includes everything the phone offers".to_string()
                        } else {
                            format!(
                                "{} selected",
                                plural(
                                    self.selected_categories().len() as u64,
                                    "category",
                                    "categories"
                                )
                            )
                        },
                    ));
            }
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap_3()
                .h(px(64.0))
                .flex_shrink_0()
                .w_full()
                .px_4()
                .bg(tk.panel)
                .border_t_1()
                .border_color(tk.border)
                .child(info)
                .child(
                    Button::new("backup")
                        .primary()
                        .icon(IconName::Download)
                        .label(backup_label)
                        .disabled(
                            self.running
                                || !connected
                                || (!self.items.is_empty()
                                    && self.selected_categories().is_empty()),
                        )
                        .on_click(cx.listener(|this, _ev, _w, cx| this.run_backup(cx))),
                )
        };

        let left_pane = div()
            .v_flex()
            .w(px(390.0))
            .flex_shrink_0()
            .h_full()
            .min_h_0()
            .border_r_1()
            .border_color(tk.border)
            .child(left_body)
            .child(left_footer);

        // Right pane: On this computer
        let mut right_body = div()
            .v_flex()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full()
            .px_4()
            .pt_4()
            .pb_3()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .h(px(28.0))
                    .flex_shrink_0()
                    .gap_2()
                    .child(
                        Label::new("On this computer")
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD),
                    )
                    .child(div().flex_1())
                    .child(
                        Button::new("rescan")
                            .ghost()
                            .small()
                            .icon(IconName::RefreshCw)
                            .label("Rescan")
                            .disabled(self.running)
                            .on_click(cx.listener(|this, _ev, _w, cx| this.rescan_backups(cx))),
                    ),
            )
            .child(
                div()
                    .v_flex()
                    .gap_2()
                    .w_full()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(div().w(px(100.0)).flex_shrink_0().child(muted_text(&tk, "Save backups to")))
                            .child(Input::new(&self.out_dir).flex_1().min_w_0()),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(div().w(px(100.0)).flex_shrink_0().child(muted_text(&tk, "Backups folder")))
                            .child(Input::new(&self.backups_parent).flex_1().min_w_0()),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap_2()
                            .child(
                                div().w(px(100.0)).flex_shrink_0().child(
                                    Checkbox::new("encrypt-backup")
                                        .label("Encrypt backup")
                                        .checked(self.encrypt_backup)
                                        .disabled(self.running)
                                        .on_click(cx.listener(|this, checked, _w, cx| {
                                            this.encrypt_backup = *checked;
                                            cx.notify();
                                        })),
                                ),
                            )
                            .child(
                                Input::new(&self.backup_password)
                                    .flex_1()
                                    .min_w_0()
                                    .disabled(self.running || !self.encrypt_backup),
                            ),
                    )
                    .when(
                        self.selected_backup.as_ref().and_then(|d| {
                            self.backups.iter().find(|b| &b.dir == d).map(|b| b.encrypted)
                        }).unwrap_or(false),
                        |this| {
                            this.child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div().w(px(100.0)).flex_shrink_0().child(muted_text(&tk, "Backup PIN")),
                                    )
                                    .child(Input::new(&self.restore_password).flex_1().min_w_0()),
                            )
                        },
                    ),
            )
            .child(hairline(&tk));

        if let Some(browse_dir) = &self.backup_browse {
            let browse_name = browse_dir
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| browse_dir.display().to_string());
            let selected_file_name = self
                .selected_backup_file
                .and_then(|i| self.backup_files.get(i))
                .map(|f| f.name.clone());

            right_body = right_body
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .h(px(28.0))
                        .flex_shrink_0()
                        .gap_1p5()
                        .child(
                            Button::new("close-browse")
                                .ghost()
                                .small()
                                .icon(IconName::ArrowLeft)
                                .label("Backups")
                                .on_click(cx.listener(|this, _ev, _w, cx| {
                                    this.close_backup_browse(cx)
                                })),
                        )
                        .child(
                            Icon::new(IconName::ChevronRight)
                                .size(px(13.0))
                                .text_color(tk.muted),
                        )
                        .child(
                            Label::new(browse_name)
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD),
                        )
                        .child(count_badge(&tk, format!("{}", self.backup_files.len()))),
                )
                .child(
                    Input::new(&self.backup_filter)
                        .w_full()
                        .cleanable(true)
                        .prefix(
                            Icon::new(IconName::Search)
                                .size(px(14.0))
                                .text_color(tk.muted),
                        ),
                );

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

            let mut browse_list = div()
                .id("browse-scroll")
                .track_scroll(&self.browse_scroll)
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_0p5()
                .w_full()
                .flex_1()
                .min_h_0()
                .pr_2();

            if visible.is_empty() {
                browse_list = browse_list.child(empty_state(
                    &tk,
                    IconName::Search,
                    "No matching files",
                    "Try a different filename or category filter.",
                    None,
                ));
            } else {
                for (idx, file) in visible {
                    let entity2 = entity.clone();
                    browse_list = browse_list.child(ListRow {
                        id: format!("browse-{idx}"),
                        icon: IconName::File,
                        title: file.name.clone(),
                        subtitle: Some(file.category.clone()),
                        trailing: Some(human_bytes(file.bytes)),
                        selected: self.selected_backup_file == Some(idx),
                        on_click: Box::new(move |_clicks, _window, app| {
                            let _ = entity2.update(app, |this, cx| {
                                this.selected_backup_file = Some(idx);
                                cx.notify();
                            });
                        }),
                    });
                }
            }

            right_body = right_body
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .child(browse_list.vertical_scrollbar(&self.browse_scroll)),
                )
                .child(hairline(&tk))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap_2()
                        .child(muted_text(
                            &tk,
                            selected_file_name
                                .as_deref()
                                .unwrap_or("Photos and videos decrypt to normal files"),
                        ))
                        .child(div().flex_1())
                        .child(
                            Button::new("pull-backup-file")
                                .secondary()
                                .small()
                                .icon(IconName::Download)
                                .label("Pull decrypted file")
                                .disabled(self.running || self.selected_backup_file.is_none())
                                .on_click(cx.listener(|this, _ev, _w, cx| {
                                    this.pull_selected_backup_file(cx)
                                })),
                        ),
                );
        } else {
            right_body = right_body.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .h(px(28.0))
                    .flex_shrink_0()
                    .gap_2()
                    .child(
                        Label::new("Backups")
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD),
                    )
                    .child(count_badge(&tk, format!("{}", self.backups.len())))
                    .child(div().flex_1())
                    .child(
                        Button::new("browse-backup")
                            .ghost()
                            .small()
                            .icon(IconName::FolderOpen)
                            .label("Browse files")
                            .disabled(self.running || self.selected_backup.is_none())
                            .on_click(cx.listener(|this, _ev, _w, cx| {
                                this.browse_selected_backup(cx)
                            })),
                    ),
            );

            if self.backups.is_empty() {
                right_body = right_body.child(empty_state(
                    &tk,
                    IconName::HardDrive,
                    "No backups found",
                    "Backups are folders containing backupHistoryInfo.xml. Change the folder above and press Rescan.",
                    Some(
                        Button::new("empty-rescan")
                            .secondary()
                            .small()
                            .icon(IconName::RefreshCw)
                            .label("Rescan")
                            .disabled(self.running)
                            .on_click(cx.listener(|this, _ev, _w, cx| this.rescan_backups(cx))),
                    ),
                ));
            } else {
                let mut backup_list = div()
                    .id("backup-scroll")
                    .track_scroll(&self.backup_scroll)
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .w_full()
                    .flex_1()
                    .min_h_0()
                    .pr_2();
                for (idx, b) in self.backups.iter().enumerate() {
                    let entity2 = entity.clone();
                    let name = b
                        .dir
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| b.dir.display().to_string());
                    let is_selected = self.selected_backup.as_ref() == Some(&b.dir);
                    backup_list = backup_list.child(ListRow {
                        id: format!("backup-{idx}"),
                        icon: if is_selected {
                            IconName::FolderOpen
                        } else {
                            IconName::Folder
                        },
                        title: name,
                        subtitle: Some(format!(
                            "{} · {} · {} · {}{}",
                            b.model,
                            plural(b.categories as u64, "category", "categories"),
                            plural(b.files, "file", "files"),
                            human_bytes(b.bytes),
                            if b.encrypted { " · Encrypted" } else { "" },
                        )),
                        trailing: Some(age_label(b.modified_unix)),
                        selected: is_selected,
                        on_click: Box::new(move |clicks, _window, app| {
                            let _ = entity2.update(app, |this, cx| {
                                this.select_backup(idx, cx);
                                if clicks >= 2 {
                                    this.browse_selected_backup(cx);
                                }
                            });
                        }),
                    });
                }
                right_body = right_body
                    .child(backup_list.vertical_scrollbar(&self.backup_scroll))
                    .when(!self.items.is_empty() && self.selected_categories().is_empty(), |this| {
                        this.child(muted_text(
                            &tk,
                            "No categories checked on the phone list, so restore will include all categories in the backup.",
                        ))
                    });
            }
        }

        // Right pane inline restore confirmation (when active)
        let confirm_banner = if self.confirm_restore {
            let name = self
                .selected_backup
                .as_ref()
                .and_then(|d| d.file_name())
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            Some(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_3()
                    .w_full()
                    .px_4()
                    .py_2p5()
                    .bg(tk.warning_soft)
                    .border_t_1()
                    .border_color(tk.border)
                    .child(
                        Icon::new(IconName::CircleAlert)
                            .size(px(15.0))
                            .flex_shrink_0()
                            .text_color(tk.warning),
                    )
                    .child(
                        div()
                            .v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(
                                Label::new(format!("Restore {name} to phone?"))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD),
                            )
                            .child(muted_text(
                                &tk,
                                "Selected categories will be written to the phone. The local backup stays unchanged.",
                            )),
                    )
                    .child(
                        Button::new("cancel-restore")
                            .ghost()
                            .small()
                            .label("Cancel")
                            .disabled(self.running)
                            .on_click(cx.listener(|this, _ev, _w, cx| {
                                this.confirm_restore = false;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("confirm-restore")
                            .danger()
                            .small()
                            .label("Confirm restore")
                            .disabled(self.running || !connected)
                            .on_click(cx.listener(|this, _ev, _w, cx| {
                                this.run_restore(true, cx)
                            })),
                    ),
            )
        } else {
            None
        };

        // Right pane footer (aligned on the same horizontal spine as Left pane footer)
        let right_footer = div()
            .flex()
            .flex_row()
            .items_center()
            .gap_2()
            .h(px(64.0))
            .flex_shrink_0()
            .w_full()
            .px_4()
            .bg(tk.panel)
            .border_t_1()
            .border_color(tk.border)
            .child(
                Button::new("verify-backup")
                    .secondary()
                    .small()
                    .icon(IconName::ShieldCheck)
                    .label("Verify")
                    .disabled(self.running || self.selected_backup.is_none())
                    .on_click(cx.listener(|this, _ev, _w, cx| this.run_verify(cx))),
            )
            .child(
                Button::new("dryrun")
                    .secondary()
                    .small()
                    .icon(IconName::Check)
                    .label("Dry-run restore")
                    .disabled(self.running || self.selected_backup.is_none())
                    .on_click(cx.listener(|this, _ev, _w, cx| this.run_restore(false, cx))),
            )
            .child(div().flex_1())
            .child(
                Button::new("restore")
                    .outline()
                    .small()
                    .icon(IconName::ArchiveRestore)
                    .label("Restore to phone…")
                    .disabled(self.running || !connected || self.selected_backup.is_none())
                    .on_click(cx.listener(|this, _ev, _w, cx| {
                        this.confirm_restore = true;
                        cx.notify();
                    })),
            );

        let mut right_pane = div()
            .v_flex()
            .flex_1()
            .min_w_0()
            .h_full()
            .min_h_0()
            .child(right_body);
        if let Some(banner) = confirm_banner {
            right_pane = right_pane.child(banner);
        }
        right_pane = right_pane.child(right_footer);

        // Activity drawer (collapsible, scrollbar flush to window edge)
        let mut log_div = div()
            .id("log-scroll")
            .track_scroll(&self.scroll)
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_0p5()
            .w_full()
            .flex_1()
            .min_h_0()
            .px_4()
            .py_2();
        if self.log_lines.is_empty() {
            log_div = log_div.child(muted_text(
                &tk,
                "No activity yet. Back up, verify, or restore to see details here.",
            ));
        }
        for line in &self.log_lines {
            let color = if is_error_line(line) {
                tk.danger
            } else if line.starts_with("Tip:") {
                tk.accent
            } else if line.ends_with("_DONE") || line.starts_with("VERIFY_DONE") {
                tk.success
            } else {
                tk.text
            };
            log_div = log_div.child(Label::new(line.clone()).text_xs().text_color(color));
        }
        let mono = cx.theme().mono_font_family.clone();
        let activity_height = if self.activity_expanded { 260.0 } else { 136.0 };
        let activity = div()
            .v_flex()
            .h(px(activity_height))
            .flex_shrink_0()
            .w_full()
            .bg(tk.panel)
            .border_t_1()
            .border_color(tk.border)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .h(px(34.0))
                    .flex_shrink_0()
                    .px_4()
                    .border_b_1()
                    .border_color(tk.border)
                    .child(
                        Icon::new(IconName::Terminal)
                            .size(px(13.0))
                            .text_color(tk.muted),
                    )
                    .child(
                        Label::new("Activity")
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD),
                    )
                    .child(muted_text(
                        &tk,
                        plural(self.log_lines.len() as u64, "line", "lines"),
                    ))
                    .when(error_count > 0, |this| {
                        this.child(
                            div()
                                .px_1p5()
                                .h(px(18.0))
                                .flex()
                                .items_center()
                                .rounded_sm()
                                .bg(tk.danger_soft)
                                .child(
                                    Label::new(plural(error_count as u64, "error", "errors"))
                                        .text_xs()
                                        .text_color(tk.danger),
                                ),
                        )
                    })
                    .child(div().flex_1())
                    .child(
                        Button::new("copy-log")
                            .ghost()
                            .xsmall()
                            .icon(IconName::Copy)
                            .label("Copy")
                            .disabled(self.log_lines.is_empty())
                            .on_click(cx.listener(|this, _ev, _w, cx| this.copy_log(cx))),
                    )
                    .child(
                        Button::new("clear-log")
                            .ghost()
                            .xsmall()
                            .icon(IconName::Trash)
                            .label("Clear")
                            .disabled(self.log_lines.is_empty())
                            .on_click(cx.listener(|this, _ev, _w, cx| this.clear_log(cx))),
                    )
                    .child(
                        Button::new("activity-toggle")
                            .ghost()
                            .xsmall()
                            .icon(if self.activity_expanded {
                                IconName::ChevronDown
                            } else {
                                IconName::ChevronUp
                            })
                            .label(if self.activity_expanded {
                                "Collapse"
                            } else {
                                "Expand"
                            })
                            .on_click(cx.listener(|this, _ev, _w, cx| this.toggle_activity(cx))),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .font_family(mono)
                    .bg(tk.bg)
                    .child(log_div.vertical_scrollbar(&self.scroll)),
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
                    .min_h_0()
                    .w_full()
                    .child(left_pane)
                    .child(right_pane),
            )
            .child(activity)
    }
}

pub fn run() -> Result<()> {
    gpui_kit::application()
        .with_assets(gpui_kit::assets::AllAssets)
        .run(|cx| {
            gpui_kit::init(cx);
            apply_switchback_theme(cx);
            let bounds = Bounds::centered(None, size(px(1080.0), px(760.0)), cx);
            gpui_kit::open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(860.0), px(580.0))),
                    app_id: Some("switchback".to_string()),
                    titlebar: Some(TitlebarOptions {
                        title: Some("Switchback".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                cx,
                |window, cx| cx.new(|cx| GuiApp::new(window, cx)),
            )
            .detach_and_log_err(cx);
        });
    Ok(())
}
