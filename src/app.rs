use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, pos2, vec2, Align2, Color32, FontId, Rect, Sense, Stroke,
};
use serde_json::json;

use crate::avatar::Avatar;
use crate::background::CatBackground;
use crate::paint;
use crate::scanner::{
    self, Finding, JavaProcess, ScanEvent, ScanOptions, ScanReport, Severity,
};
use crate::theme::{self, ACCENT, ACCENT_DARK, ACCENT_SOFT, TEXT};

const SOFT_TEXT: Color32 = Color32::from_rgb(232, 223, 211);
const TEXT_DIM: Color32 = Color32::from_rgb(168, 159, 150);
const TEXT_FAINT: Color32 = Color32::from_rgb(116, 108, 101);

pub struct KittyScannerApp {
    background: CatBackground,
    avatar: Option<Avatar>,
    checks: Checks,
    hash_open: bool,
    scan_rx: Option<Receiver<ScanEvent>>,
    scan_progress: f32,
    java_processes: Vec<JavaProcess>,
    next_process_poll: f64,
    process_picker: bool,
    report: Option<ScanReport>,
    report_open: bool,
    scan_error: Option<String>,
    export_status: Option<String>,
}

#[derive(Clone, Copy, Debug)]
struct Checks {
    javaw: bool,
    library: bool,
    mods: bool,
    dnscache: bool,
    jvm: bool,
    agents: bool,
    native: bool,
    rwx: bool,
    hosts: bool,
    classes: bool,
    class_matching: bool,
    mixins: bool,
    bytecode: bool,
    runtime: bool,
}

impl Default for Checks {
    fn default() -> Self {
        Self {
            javaw: true,
            library: true,
            mods: true,
            dnscache: true,
            jvm: true,
            agents: true,
            native: true,
            rwx: true,
            hosts: true,
            classes: true,
            class_matching: true,
            mixins: true,
            bytecode: true,
            runtime: true,
        }
    }
}

impl Checks {
    fn count(self) -> usize {
        [
            self.javaw,
            self.library,
            self.mods,
            self.dnscache,
            self.jvm,
            self.agents,
            self.native,
            self.rwx,
            self.hosts,
            self.classes,
            self.class_matching,
            self.mixins,
            self.bytecode,
            self.runtime,
        ]
        .into_iter()
        .filter(|enabled| *enabled)
        .count()
    }

    fn scan_options(self) -> ScanOptions {
        ScanOptions {
            javaw_strings: self.javaw,
            library: self.library,
            mods: self.mods,
            dnscache: self.dnscache,
            jvm_args: self.jvm,
            jvm_agents: self.agents,
            native_code: self.native,
            rwx_memory: self.rwx,
            hosts_file: self.hosts,
            class_provenance: self.classes,
            class_matching: self.class_matching,
            mixins: self.mixins,
            bytecode_heuristics: self.bytecode,
            runtime_attribution: self.runtime,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RowKind {
    Javaw,
    Hash,
    Library,
    Mods,
    Dns,
    Jvm,
    Agents,
    Native,
    Rwx,
    Classes,
    ClassMatching,
    Mixins,
    Bytecode,
    Runtime,
    Hosts,
}

impl RowKind {
    fn key(self) -> &'static str {
        match self {
            Self::Javaw => "javaw",
            Self::Hash => "hash",
            Self::Library => "library",
            Self::Mods => "mods",
            Self::Dns => "dnscache",
            Self::Jvm => "jvm",
            Self::Agents => "agents",
            Self::Native => "native",
            Self::Rwx => "rwx",
            Self::Classes => "classes",
            Self::ClassMatching => "class-matching",
            Self::Mixins => "mixins",
            Self::Bytecode => "bytecode",
            Self::Runtime => "runtime",
            Self::Hosts => "hosts",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Javaw => "Javaw scanning",
            Self::Hash => "Hash checking",
            Self::Library => "Library",
            Self::Mods => "Mods",
            Self::Dns => "Dnscache scanning",
            Self::Jvm => "JVM arguments scanning",
            Self::Agents => "Runtime agent scanning",
            Self::Native => "Native code scanning",
            Self::Rwx => "RWX memory scanning",
            Self::Classes => "Class provenance scanning",
            Self::ClassMatching => "Class matching",
            Self::Mixins => "Mixin scanning",
            Self::Bytecode => "Bytecode heuristics",
            Self::Runtime => "Runtime attribution",
            Self::Hosts => "Hosts file scanning",
        }
    }

    fn is_child(self) -> bool {
        matches!(self, Self::Library | Self::Mods)
    }

    fn is_parent(self) -> bool {
        matches!(self, Self::Hash)
    }

    fn checked(self, checks: &Checks) -> Option<bool> {
        match self {
            Self::Javaw => Some(checks.javaw),
            Self::Library => Some(checks.library),
            Self::Mods => Some(checks.mods),
            Self::Dns => Some(checks.dnscache),
            Self::Jvm => Some(checks.jvm),
            Self::Agents => Some(checks.agents),
            Self::Native => Some(checks.native),
            Self::Rwx => Some(checks.rwx),
            Self::Classes => Some(checks.classes),
            Self::ClassMatching => Some(checks.class_matching),
            Self::Mixins => Some(checks.mixins),
            Self::Bytecode => Some(checks.bytecode),
            Self::Runtime => Some(checks.runtime),
            Self::Hosts => Some(checks.hosts),
            Self::Hash => None,
        }
    }

    fn set(self, checks: &mut Checks, value: bool) {
        match self {
            Self::Javaw => checks.javaw = value,
            Self::Library => checks.library = value,
            Self::Mods => checks.mods = value,
            Self::Dns => checks.dnscache = value,
            Self::Jvm => checks.jvm = value,
            Self::Agents => checks.agents = value,
            Self::Native => checks.native = value,
            Self::Rwx => checks.rwx = value,
            Self::Classes => checks.classes = value,
            Self::ClassMatching => checks.class_matching = value,
            Self::Mixins => checks.mixins = value,
            Self::Bytecode => checks.bytecode = value,
            Self::Runtime => checks.runtime = value,
            Self::Hosts => checks.hosts = value,
            Self::Hash => {}
        }
    }
}

#[derive(Clone, Copy)]
enum ExportFormat {
    Txt,
    Json,
    Html,
}

impl ExportFormat {
    fn label(self) -> &'static str {
        match self {
            Self::Txt => "TXT",
            Self::Json => "JSON",
            Self::Html => "HTML",
        }
    }

    fn extension(self) -> &'static str {
        match self {
            Self::Txt => "txt",
            Self::Json => "json",
            Self::Html => "html",
        }
    }
}

struct RowLayout {
    kind: RowKind,
    rect: Rect,
}

impl KittyScannerApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::configure(&cc.egui_ctx);
        Self {
            background: CatBackground::new(&cc.egui_ctx),
            avatar: Avatar::new(&cc.egui_ctx),
            checks: Checks::default(),
            hash_open: true,
            scan_rx: None,
            scan_progress: 0.0,
            java_processes: Vec::new(),
            next_process_poll: 0.0,
            process_picker: false,
            report: None,
            report_open: false,
            scan_error: None,
            export_status: None,
        }
    }

    fn scanning(&self) -> bool {
        self.scan_rx.is_some()
    }

    fn modal_open(&self) -> bool {
        self.process_picker || self.report_open || self.scan_error.is_some()
    }

    fn poll_processes(&mut self, now: f64) {
        if self.scanning() || self.modal_open() || now < self.next_process_poll {
            return;
        }
        self.java_processes = scanner::list_java_processes().unwrap_or_default();
        self.next_process_poll = now + 2.5;
    }

    fn poll_scan(&mut self) {
        let Some(receiver) = &self.scan_rx else {
            return;
        };
        let mut progress = self.scan_progress;
        let mut terminal = None;
        loop {
            match receiver.try_recv() {
                Ok(ScanEvent::Progress(value)) => {
                    progress = value.clamp(0.0, 1.0);
                }
                Ok(ScanEvent::Done(report)) => {
                    terminal = Some(Ok(report));
                    break;
                }
                Ok(ScanEvent::Failed(error)) => {
                    terminal = Some(Err(error));
                    break;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    terminal = Some(Err("The scanner stopped unexpectedly.".to_owned()));
                    break;
                }
            }
        }

        self.scan_progress = progress;
        if let Some(terminal) = terminal {
            self.scan_rx = None;
            match terminal {
                Ok(report) => {
                    self.report = Some(report);
                    self.report_open = true;
                    self.export_status = None;
                }
                Err(error) => {
                    self.scan_error = Some(error);
                }
            }
            self.next_process_poll = 0.0;
        }
    }

    fn begin_scan(&mut self, process: JavaProcess, ctx: &egui::Context) {
        if self.scanning() || self.checks.count() == 0 {
            return;
        }
        let receiver = scanner::start_scan(
            process,
            self.checks.scan_options(),
            ctx.clone(),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        self.scan_rx = Some(receiver);
        self.scan_progress = 0.0;
        self.report = None;
        self.report_open = false;
        self.scan_error = None;
        self.export_status = None;
        self.process_picker = false;
        self.next_process_poll = 0.0;
    }

    fn export_report(&mut self, report: &ScanReport, format: ExportFormat) {
        match write_detections(report, format) {
            Ok(path) => {
                self.export_status = Some(format!("Saved to {}", path.display()));
            }
            Err(error) => {
                self.export_status = Some(format!("Export failed: {error}"));
            }
        }
    }

    fn sidebar(&mut self, ui: &egui::Ui, rect: Rect, now: f64) {
        let painter = ui.painter().clone();
        let content = Rect::from_min_max(
            rect.min + vec2(20.0, 10.0),
            rect.max - vec2(20.0, 0.0),
        );

        let logo_center = content.left_top() + vec2(23.0, 23.0);
        if let Some(avatar) = &self.avatar {
            avatar.paint(&painter, logo_center, 22.0);
        } else {
            painter.circle_filled(
                logo_center + vec2(0.0, 2.0),
                24.0,
                Color32::from_black_alpha(70),
            );
            paint::cat_logo(&painter, logo_center, 22.0);
        }

        shadowed_text(
            &painter,
            content.left_top() + vec2(56.0, 0.0),
            Align2::LEFT_TOP,
            "Kitty Scanner",
            theme::heading(26.0),
            TEXT,
        );
        shadowed_text(
            &painter,
            content.left_top() + vec2(57.0, 34.0),
            Align2::LEFT_TOP,
            "A cute kitty scanner | by iwishforyou and fastanchor",
            theme::body(11.5),
            SOFT_TEXT,
        );

        let mut rows = Vec::with_capacity(15);
        let mut row_y = content.top() + 94.0;
        push_row(&mut rows, RowKind::Javaw, &mut row_y, content, 36.0);
        push_row(&mut rows, RowKind::Hash, &mut row_y, content, 36.0);
        if self.hash_open {
            push_row(&mut rows, RowKind::Library, &mut row_y, content, 30.0);
            push_row(&mut rows, RowKind::Mods, &mut row_y, content, 30.0);
        }
        push_row(&mut rows, RowKind::Dns, &mut row_y, content, 36.0);
        push_row(&mut rows, RowKind::Jvm, &mut row_y, content, 36.0);
        push_row(&mut rows, RowKind::Agents, &mut row_y, content, 36.0);
        push_row(&mut rows, RowKind::Native, &mut row_y, content, 36.0);
        push_row(&mut rows, RowKind::Rwx, &mut row_y, content, 36.0);
        push_row(&mut rows, RowKind::Classes, &mut row_y, content, 36.0);
        push_row(&mut rows, RowKind::ClassMatching, &mut row_y, content, 36.0);
        push_row(&mut rows, RowKind::Mixins, &mut row_y, content, 36.0);
        push_row(&mut rows, RowKind::Bytecode, &mut row_y, content, 36.0);
        push_row(&mut rows, RowKind::Runtime, &mut row_y, content, 36.0);
        push_row(&mut rows, RowKind::Hosts, &mut row_y, content, 36.0);

        let modal_open = self.modal_open();
        let interactive = !self.scanning() && !modal_open;
        let scanning_now = self.scanning();
        let java_found = !self.java_processes.is_empty();
        for row in &rows {
            let sense = if interactive { Sense::click() } else { Sense::hover() };
            let response = ui.interact(
                row.rect,
                ui.scope_id().with(("scan-option", row.kind.key())),
                sense,
            );
            if interactive && response.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if interactive && response.clicked() {
                if row.kind.is_parent() {
                    self.hash_open = !self.hash_open;
                } else if let Some(checked) = row.kind.checked(&self.checks) {
                    row.kind.set(&mut self.checks, !checked);
                    ui.ctx().request_repaint();
                }
            }
        }

        let top_icon_x = content.left() + 22.0;
        let child_rail_x = content.left() + 8.0;
        let child_icon_x = content.left() + 44.0;

        if self.hash_open {
            if let (Some(hash_row), Some(last_child)) = (
                rows.iter().find(|row| row.kind == RowKind::Hash),
                rows.iter().rev().find(|row| row.kind.is_child()),
            ) {
                painter.line_segment(
                    [
                        pos2(child_rail_x, hash_row.rect.center().y + 1.0),
                        pos2(child_rail_x, last_child.rect.center().y + 1.0),
                    ],
                    Stroke::new(2.2, Color32::from_black_alpha(70)),
                );
                painter.line_segment(
                    [
                        pos2(child_rail_x, hash_row.rect.center().y),
                        pos2(child_rail_x, last_child.rect.center().y),
                    ],
                    Stroke::new(1.0, Color32::from_rgba_unmultiplied(255, 244, 230, 76)),
                );
            }
        }

        for row in &rows {
            if !row.kind.is_child() {
                continue;
            }
            let enabled = row.kind.checked(&self.checks);
            let branch_color = match enabled {
                Some(true) => paint::with_alpha(ACCENT, 205),
                Some(false) => Color32::from_rgba_unmultiplied(255, 244, 230, 68),
                None => paint::with_alpha(ACCENT, 130),
            };
            paint::draw_tree_elbow(
                &painter,
                child_rail_x,
                row.rect.center().y + 1.0,
                child_icon_x - 8.0,
                Color32::from_black_alpha(70),
            );
            paint::draw_tree_elbow(
                &painter,
                child_rail_x,
                row.rect.center().y,
                child_icon_x - 8.0,
                branch_color,
            );
        }

        for row in &rows {
            let enabled = row.kind.checked(&self.checks);
            let label_x = if row.kind.is_child() {
                child_icon_x
            } else {
                top_icon_x
            };

            let text_color = if row.kind.is_parent() || enabled == Some(true) {
                TEXT
            } else {
                Color32::from_rgb(219, 209, 197)
            };
            let font = if row.kind.is_child() {
                theme::body(13.3)
            } else {
                theme::heading(14.5)
            };
            shadowed_text(
                &painter,
                pos2(label_x, row.rect.center().y + 0.5),
                Align2::LEFT_CENTER,
                row.kind.label(),
                font,
                text_color,
            );

            if row.kind.is_parent() {
                let open_t = ui.ctx().animate_bool_with_time(
                    ui.scope_id().with("hash-chevron"),
                    self.hash_open,
                    0.18,
                );
                let chevron_center =
                    pos2(content.right() - 15.0, row.rect.center().y);
                paint::chevron(
                    &painter,
                    chevron_center + vec2(0.0, 1.0),
                    open_t,
                    Color32::from_black_alpha(100),
                );
                paint::chevron(&painter, chevron_center, open_t, SOFT_TEXT);
            } else if let Some(checked) = enabled {
                let on_t = ui.ctx().animate_bool_with_time(
                    ui.scope_id().with(("option-switch", row.kind.key())),
                    checked,
                    0.16,
                );
                let switch_center =
                    pos2(content.right() - 14.0, row.rect.center().y);
                painter.rect_filled(
                    Rect::from_center_size(switch_center + vec2(0.0, 1.6), vec2(23.0, 23.0)),
                    4.0,
                    Color32::from_black_alpha(80),
                );
                paint::switch(&painter, switch_center, on_t, 0.0);
            }
        }

        let button_rect = Rect::from_min_size(
            pos2(content.left(), row_y + 22.0),
            vec2(content.width(), 50.0),
        );
        let can_scan = interactive && java_found && self.checks.count() > 0;
        let button_response = ui.interact(
            button_rect,
            ui.scope_id().with("scan-button"),
            if can_scan { Sense::click() } else { Sense::hover() },
        );
        if can_scan && button_response.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let clicked = can_scan && button_response.clicked();
        if clicked {
            if self.java_processes.len() == 1 {
                let process = self.java_processes[0].clone();
                self.begin_scan(process, ui.ctx());
            } else {
                self.process_picker = true;
            }
            ui.ctx().request_repaint();
        }

        let hover_t = ui.ctx().animate_bool_with_time(
            ui.scope_id().with("scan-button-hover"),
            can_scan && button_response.hovered(),
            0.14,
        );
        let text_color;
        let border;
        if scanning_now {
            painter.rect_filled(
                button_rect.expand(5.0),
                19.0,
                paint::with_alpha(ACCENT, 8),
            );
            painter.rect_filled(
                button_rect,
                14.0,
                Color32::from_rgba_unmultiplied(54, 38, 19, 220),
            );
            border = paint::with_alpha(ACCENT, 85);
            text_color = ACCENT_SOFT;
        } else if self.checks.count() == 0 || !java_found {
            painter.rect_filled(
                button_rect,
                14.0,
                Color32::from_rgba_unmultiplied(25, 19, 15, 190),
            );
            border = Color32::from_rgba_unmultiplied(255, 244, 230, 35);
            text_color = Color32::from_rgba_unmultiplied(232, 223, 211, 120);
        } else {
            for (expand, alpha) in [(8.0, 8u8), (4.0, 12)] {
                painter.rect_filled(
                    button_rect.expand(expand),
                    14.0 + expand,
                    paint::with_alpha(ACCENT, alpha),
                );
            }
            painter.rect_filled(
                button_rect,
                14.0,
                paint::lerp_color(ACCENT, ACCENT_SOFT, hover_t * 0.72),
            );
            painter.line_segment(
                [
                    pos2(button_rect.left() + 16.0, button_rect.top() + 1.2),
                    pos2(button_rect.right() - 16.0, button_rect.top() + 1.2),
                ],
                Stroke::new(1.0, paint::with_alpha(Color32::WHITE, 48)),
            );
            border = paint::with_alpha(ACCENT_SOFT, 155);
            text_color = ACCENT_DARK;
        }
        painter.rect_stroke(
            button_rect,
            14.0,
            Stroke::new(1.0, border),
            egui::StrokeKind::Inside,
        );

        let label = if scanning_now {
            "Scanning"
        } else if !java_found {
            "No javaw found"
        } else if self.checks.count() == 0 {
            "Select a check"
        } else {
            "Scan"
        };
        let label_font = theme::heading(16.0);
        let galley = paint::label_galley(&painter, label, label_font.clone(), text_color);
        let content_width = 20.0 + 9.0 + galley.size().x;
        let label_left = button_rect.center().x - content_width / 2.0;
        let icon_center = pos2(label_left + 9.0, button_rect.center().y);
        if scanning_now {
            paint::spinner(&painter, icon_center, 7.0, now as f32, text_color);
        } else {
            paint::magnifier(&painter, icon_center, 16.0, text_color);
        }
        painter.text(
            pos2(label_left + 29.0, button_rect.center().y),
            Align2::LEFT_CENTER,
            label,
            label_font,
            text_color,
        );
    }


    fn draw_modals(&mut self, ui: &mut egui::Ui, screen: Rect) {
        if self.process_picker {
            self.draw_process_picker(ui, screen);
        } else if self.report_open {
            self.draw_report(ui, screen);
        } else if self.scan_error.is_some() {
            self.draw_scan_error(ui, screen);
        }
    }

    fn draw_process_picker(&mut self, ui: &mut egui::Ui, screen: Rect) {
        let painter = ui.painter().clone();
        paint_modal_backdrop(&painter, screen);
        let width = 620.0f32.min(screen.width() - 48.0);
        let row_height = 68.0;
        let max_rows = (((screen.height() - 260.0) / row_height).floor() as usize).max(1);
        let shown = self.java_processes.len().min(max_rows);
        let height = 154.0 + shown as f32 * row_height + 46.0;
        let rect = Rect::from_center_size(
            screen.center(),
            vec2(width, height.min(screen.height() - 48.0)),
        );
        paint_modal_shell(&painter, rect);
        let close_center = pos2(rect.right() - 28.0, rect.top() + 28.0);
        let close = modal_close(ui, &painter, close_center);
        painter.text(
            pos2(rect.left() + 30.0, rect.top() + 27.0),
            Align2::LEFT_CENTER,
            "Choose a Java process",
            theme::heading(21.0),
            TEXT,
        );
        painter.text(
            pos2(rect.left() + 31.0, rect.top() + 54.0),
            Align2::LEFT_CENTER,
            "More than one javaw is running. Pick the one to scan.",
            theme::body(11.5),
            SOFT_TEXT,
        );
        painter.text(
            pos2(rect.left() + 31.0, rect.top() + 73.0),
            Align2::LEFT_CENTER,
            format!("{} process{} found", self.java_processes.len(), if self.java_processes.len() == 1 { "" } else { "es" }),
            theme::mono(9.0),
            TEXT_FAINT,
        );

        let mut chosen = None;
        let list_top = rect.top() + 94.0;
        for (index, process) in self.java_processes.iter().take(shown).enumerate() {
            let row = Rect::from_min_size(
                pos2(rect.left() + 18.0, list_top + index as f32 * row_height),
                vec2(rect.width() - 36.0, row_height - 8.0),
            );
            let response = ui.interact(
                row,
                ui.scope_id().with(("process-choice", process.pid)),
                Sense::click(),
            );
            if response.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            let hover = ui.ctx().animate_bool_with_time(
                ui.scope_id().with(("process-choice-hover", process.pid)),
                response.hovered(),
                0.12,
            );
            painter.rect_filled(
                row,
                12.0,
                Color32::from_rgba_unmultiplied(
                    255,
                    244,
                    230,
                    (5.0 + hover * 7.0) as u8,
                ),
            );
            if hover > 0.2 {
                painter.rect_stroke(
                    row,
                    12.0,
                    Stroke::new(0.8, paint::with_alpha(ACCENT, 45)),
                    egui::StrokeKind::Inside,
                );
            }
            painter.text(
                pos2(row.left() + 16.0, row.center().y - 10.0),
                Align2::LEFT_CENTER,
                format!("{}  ·  PID {}", process.short_label(), process.pid),
                theme::heading(14.0),
                TEXT,
            );
            painter.text(
                pos2(row.left() + 16.0, row.center().y + 12.0),
                Align2::LEFT_CENTER,
                truncate_text(&process.detail_line(), 105),
                theme::body(10.2),
                SOFT_TEXT,
            );
            paint::chevron(
                &painter,
                pos2(row.right() - 18.0, row.center().y),
                0.5,
                TEXT_DIM,
            );
            if response.clicked() {
                chosen = Some(index);
            }
        }

        if self.java_processes.len() > shown {
            painter.text(
                pos2(rect.center().x, list_top + shown as f32 * row_height + 8.0),
                Align2::CENTER_CENTER,
                format!(
                    "{} more process(es) not shown",
                    self.java_processes.len() - shown
                ),
                theme::body(10.0),
                TEXT_FAINT,
            );
        }

        let cancel_rect = Rect::from_min_size(
            pos2(rect.right() - 94.0, rect.bottom() - 40.0),
            vec2(66.0, 24.0),
        );
        let cancel = ui
            .interact(
                cancel_rect,
                ui.scope_id().with("process-picker-cancel"),
                Sense::click(),
            )
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        painter.text(
            cancel_rect.center(),
            Align2::CENTER_CENTER,
            "Cancel",
            theme::body(11.0),
            if cancel.hovered() { TEXT } else { TEXT_DIM },
        );

        if close || cancel.clicked() || ui.ctx().input(|i| i.key_pressed(egui::Key::Escape)) {
            self.process_picker = false;
            self.next_process_poll = 0.0;
            return;
        }
        if let Some(index) = chosen {
            if let Some(process) = self.java_processes.get(index).cloned() {
                self.process_picker = false;
                self.begin_scan(process, ui.ctx());
            }
        }
    }

    fn draw_report(&mut self, ui: &mut egui::Ui, screen: Rect) {
        let Some(report) = self.report.clone() else {
            self.report_open = false;
            return;
        };
        let painter = ui.painter().clone();
        paint_modal_backdrop(&painter, screen);
        let width = 720.0f32.min(screen.width() - 48.0);
        let height = (screen.height() - 88.0).min(650.0);
        let rect = Rect::from_center_size(screen.center(), vec2(width, height));
        paint_modal_shell(&painter, rect);

        let issues = report.issues();
        let close_center = pos2(rect.right() - 28.0, rect.top() + 28.0);
        let close = modal_close(ui, &painter, close_center);
        painter.text(
            pos2(rect.left() + 30.0, rect.top() + 27.0),
            Align2::LEFT_CENTER,
            if issues == 0 { "Scan complete" } else { "Scan complete · attention needed" },
            theme::heading(21.0),
            if issues == 0 { TEXT } else { ACCENT_SOFT },
        );
        painter.text(
            pos2(rect.left() + 31.0, rect.top() + 54.0),
            Align2::LEFT_CENTER,
            format!(
                "{} · PID {} · {:.1}s",
                report.process_label,
                report.process_pid,
                report.duration.as_secs_f32()
            ),
            theme::body(11.5),
            SOFT_TEXT,
        );
        painter.text(
            pos2(rect.left() + 31.0, rect.top() + 74.0),
            Align2::LEFT_CENTER,
            format!(
                "{} flagged · {} total findings",
                issues,
                report.findings.len()
            ),
            theme::mono(9.0),
            if issues == 0 { TEXT_FAINT } else { ACCENT },
        );
        paint::hairline(
            &painter,
            rect.left() + 30.0,
            rect.right() - 30.0,
            rect.top() + 94.0,
            Color32::from_rgba_unmultiplied(255, 244, 230, 12),
        );

        let content_rect = Rect::from_min_max(
            pos2(rect.left() + 22.0, rect.top() + 108.0),
            pos2(rect.right() - 18.0, rect.bottom() - 58.0),
        );
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(content_rect)
                .layout(egui::Layout::top_down(egui::Align::Min)),
        );
        child.set_width(content_rect.width());
        child.set_min_size(vec2(content_rect.width(), content_rect.height()));
        egui::ScrollArea::vertical()
            .id_salt("kitty-scan-report")
            .auto_shrink([false, false])
            .show(&mut child, |ui| {
                ui.set_width((content_rect.width() - 10.0).max(100.0));
                if issues == 0 {
                    ui.label(
                        egui::RichText::new("No suspicious indicators found.")
                            .font(theme::body(12.5))
                            .color(ACCENT_SOFT),
                    );
                    ui.add_space(8.0);
                }
                for category in report.categories() {
                    let mut items: Vec<&Finding> =
                        report.findings_for(category).collect();
                    items.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
                    if items.is_empty() {
                        continue;
                    }
                    let category_issues = items
                        .iter()
                        .filter(|finding| finding.severity >= Severity::Warn)
                        .count();
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(category.title().to_uppercase())
                                .font(theme::mono(9.5))
                                .color(ACCENT),
                        );
                        if category_issues > 0 {
                            ui.label(
                                egui::RichText::new(format!("{category_issues} flagged"))
                                    .font(theme::mono(8.5))
                                    .color(ACCENT),
                            );
                        }
                    });
                    ui.add_space(2.0);
                    for finding in items {
                        ui.horizontal_top(|ui| {
                            let (dot_rect, _) = ui.allocate_exact_size(
                                vec2(12.0, 14.0),
                                Sense::hover(),
                            );
                            ui.painter().circle_filled(
                                dot_rect.center(),
                                3.0,
                                finding.severity.color(),
                            );
                            ui.vertical(|ui| {
                                ui.label(
                                    egui::RichText::new(&finding.title)
                                        .font(theme::body(12.0))
                                        .color(if finding.severity >= Severity::Warn {
                                            TEXT
                                        } else {
                                            SOFT_TEXT
                                        }),
                                );
                                if !finding.detail.is_empty() {
                                    ui.label(
                                        egui::RichText::new(&finding.detail)
                                            .font(theme::body(10.2))
                                            .color(TEXT_DIM),
                                    );
                                }
                            });
                        });
                        ui.add_space(5.0);
                    }
                    ui.add_space(8.0);
                }
            });

        paint::hairline(
            &painter,
            rect.left() + 30.0,
            rect.right() - 30.0,
            rect.bottom() - 44.0,
            Color32::from_rgba_unmultiplied(255, 244, 230, 12),
        );
        let export_y = rect.bottom() - 33.0;
        let mut export_x = rect.left() + 30.0;
        for format in [ExportFormat::Txt, ExportFormat::Json, ExportFormat::Html] {
            let export_rect = Rect::from_min_size(pos2(export_x, export_y), vec2(74.0, 24.0));
            let export_response = ui
                .interact(
                    export_rect,
                    ui.scope_id().with(("report-export", format.label())),
                    Sense::click(),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            let export_hover = export_response.hovered();
            painter.rect_filled(
                export_rect,
                8.0,
                Color32::from_rgba_unmultiplied(
                    255,
                    244,
                    230,
                    if export_hover { 24 } else { 10 },
                ),
            );
            painter.rect_stroke(
                export_rect,
                8.0,
                Stroke::new(
                    0.8,
                    paint::with_alpha(ACCENT, if export_hover { 95 } else { 55 }),
                ),
                egui::StrokeKind::Inside,
            );
            painter.text(
                export_rect.center(),
                Align2::CENTER_CENTER,
                format.label(),
                theme::body(10.8),
                if export_hover { TEXT } else { SOFT_TEXT },
            );
            if export_response.clicked() {
                self.export_report(&report, format);
                ui.ctx().request_repaint();
            }
            export_x += 80.0;
        }
        if let Some(status) = &self.export_status {
            painter.text(
                pos2(export_x + 4.0, export_y + 12.0),
                Align2::LEFT_CENTER,
                truncate_text(status, 64),
                theme::body(10.0),
                TEXT_DIM,
            );
        }

        if close || ui.ctx().input(|i| i.key_pressed(egui::Key::Escape)) {
            self.report_open = false;
            self.report = None;
            self.export_status = None;
            self.next_process_poll = 0.0;
        }
    }

    fn draw_scan_error(&mut self, ui: &mut egui::Ui, screen: Rect) {
        let Some(error) = self.scan_error.clone() else {
            return;
        };
        let painter = ui.painter().clone();
        paint_modal_backdrop(&painter, screen);
        let rect = Rect::from_center_size(
            screen.center(),
            vec2(560.0f32.min(screen.width() - 48.0), 240.0),
        );
        paint_modal_shell(&painter, rect);
        let close_center = pos2(rect.right() - 28.0, rect.top() + 28.0);
        let close = modal_close(ui, &painter, close_center);
        painter.text(
            pos2(rect.left() + 30.0, rect.top() + 27.0),
            Align2::LEFT_CENTER,
            "Scan failed",
            theme::heading(21.0),
            TEXT,
        );
        painter.text(
            pos2(rect.left() + 30.0, rect.top() + 56.0),
            Align2::LEFT_TOP,
            "Nothing was changed on this PC. You can close this and try again.",
            theme::body(11.0),
            TEXT_DIM,
        );
        let error_galley = painter.layout(
            error,
            theme::body(12.0),
            SOFT_TEXT,
            rect.width() - 60.0,
        );
        painter.galley(
            pos2(rect.left() + 30.0, rect.top() + 86.0),
            error_galley,
            SOFT_TEXT,
        );
        if close || ui.ctx().input(|i| i.key_pressed(egui::Key::Escape)) {
            self.scan_error = None;
            self.next_process_poll = 0.0;
        }
    }

    fn paint_scan_sweep(&self, ui: &egui::Ui, screen: Rect, progress: f32) {
        let painter = ui.painter();
        let y = screen.top() + 10.0 + (screen.height() - 20.0) * progress;
        let trail_height = 140.0;
        let trail_top = (y - trail_height).max(screen.top());
        let trail = Rect::from_min_max(
            pos2(screen.left(), trail_top),
            pos2(screen.right(), y),
        );
        let trail_color = paint::with_alpha(ACCENT, 26);

        let mut mesh = egui::Mesh::default();
        mesh.colored_vertex(trail.left_top(), Color32::TRANSPARENT);
        mesh.colored_vertex(trail.right_top(), Color32::TRANSPARENT);
        mesh.colored_vertex(trail.left_bottom(), trail_color);
        mesh.colored_vertex(trail.right_bottom(), trail_color);
        mesh.add_triangle(0, 1, 2);
        mesh.add_triangle(2, 1, 3);
        painter.add(egui::Shape::mesh(mesh));

        painter.line_segment(
            [
                pos2(screen.left(), y + 1.8),
                pos2(screen.right(), y + 1.8),
            ],
            Stroke::new(2.6, Color32::from_black_alpha(44)),
        );
        painter.line_segment(
            [
                pos2(screen.left(), y),
                pos2(screen.right(), y),
            ],
            Stroke::new(3.2, paint::with_alpha(ACCENT_SOFT, 36)),
        );
        painter.line_segment(
            [
                pos2(screen.left(), y),
                pos2(screen.right(), y),
            ],
            Stroke::new(1.1, Color32::from_rgba_unmultiplied(255, 234, 198, 205)),
        );
    }

    fn window_chrome(&self, ui: &egui::Ui, screen: Rect, margin_x: f32) {
        let ctx = ui.ctx();
        let painter = ui.painter();

        let group = Rect::from_min_size(
            pos2(screen.right() - margin_x - 64.0, screen.top() + 9.0),
            vec2(64.0, 28.0),
        );

        let drag_rect = Rect::from_min_max(
            pos2(screen.left() + 8.0, screen.top() + 7.0),
            pos2(group.left() - 12.0, screen.top() + 39.0),
        );
        let drag_response = ui.interact(
            drag_rect,
            ui.scope_id().with("window-drag"),
            Sense::click_and_drag(),
        );
        if drag_response.drag_started() {
            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }

        let button_size = 24.0;
        let button_gap = 4.0;
        let first_center_x = group.left() + 6.0 + button_size / 2.0;
        let center_y = group.center().y;

        for index in 0..2 {
            let center = pos2(
                first_center_x + index as f32 * (button_size + button_gap),
                center_y,
            );
            let rect = Rect::from_center_size(center, vec2(button_size, button_size));
            let response = ui.interact(
                rect,
                ui.scope_id().with(("window-button", index)),
                Sense::click(),
            );
            if response.hovered() {
                ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            let close = index == 1;

            let icon_color = if close && response.hovered() {
                Color32::from_rgb(255, 150, 140)
            } else if response.hovered() {
                Color32::from_rgb(255, 255, 252)
            } else {
                Color32::from_rgba_unmultiplied(255, 249, 240, 235)
            };

            let draw_icon = |stroke: Stroke, offset: egui::Vec2| {
                let center = center + offset;
                if close {
                    painter.line_segment(
                        [
                            center + vec2(-3.8, -3.8),
                            center + vec2(3.8, 3.8),
                        ],
                        stroke,
                    );
                    painter.line_segment(
                        [
                            center + vec2(3.8, -3.8),
                            center + vec2(-3.8, 3.8),
                        ],
                        stroke,
                    );
                } else {
                    painter.line_segment(
                        [
                            center + vec2(-4.2, 0.0),
                            center + vec2(4.2, 0.0),
                        ],
                        stroke,
                    );
                }
            };

            draw_icon(
                Stroke::new(1.8, Color32::from_black_alpha(70)),
                vec2(0.0, 0.8),
            );
            draw_icon(Stroke::new(1.35, icon_color), egui::Vec2::ZERO);

            if response.clicked() {
                match index {
                    0 => ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true)),
                    _ => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                }
            }
        }
    }
}

impl eframe::App for KittyScannerApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        Color32::from_rgb(11, 9, 9).to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let now = ctx.input(|input| input.time);
        self.poll_scan();
        self.poll_processes(now);
        self.background.paint_and_animate(ui);

        let screen = ui.max_rect();
        if self.scanning() {
            self.paint_scan_sweep(ui, screen, self.scan_progress);
        }

        let margin_x = if screen.width() < 1120.0 { 22.0 } else { 28.0 };
        let chrome_height = 44.0;
        let available_width = (screen.width() - margin_x * 2.0).min(1380.0);
        let available_height = screen.height() - chrome_height - 22.0;
        let content = Rect::from_min_size(
            pos2(
                screen.center().x - available_width / 2.0,
                screen.top() + chrome_height,
            ),
            vec2(available_width, available_height),
        );
        let sidebar_width = (available_width * 0.335).clamp(336.0, 380.0);
        let sidebar = Rect::from_min_size(
            content.min,
            vec2(sidebar_width, content.height()),
        );

        self.sidebar(ui, sidebar, now);
        self.draw_modals(ui, screen);
        self.window_chrome(ui, screen, margin_x);

        if self.scanning() {
            ctx.request_repaint_after(Duration::from_millis(16));
        }
    }
}

fn push_row(
    rows: &mut Vec<RowLayout>,
    kind: RowKind,
    y: &mut f32,
    content: Rect,
    height: f32,
) {
    rows.push(RowLayout {
        kind,
        rect: Rect::from_min_size(
            pos2(content.left(), *y),
            vec2(content.width(), height),
        ),
    });
    *y += height + 2.0;
}

fn shadowed_text(
    painter: &egui::Painter,
    pos: egui::Pos2,
    align: Align2,
    text: &str,
    font: FontId,
    color: Color32,
) {
    painter.text(
        pos + vec2(0.0, 1.4),
        align,
        text,
        font.clone(),
        Color32::from_black_alpha(150),
    );
    painter.text(pos, align, text, font, color);
}

fn write_detections(report: &ScanReport, format: ExportFormat) -> Result<PathBuf, String> {
    let detections: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.severity >= Severity::Warn)
        .collect();
    let stamp = utc_timestamp();
    let dir = export_dir();
    let extension = format.extension();
    let mut path = dir.join(format!("KittyScanner-detections-{stamp}.{extension}"));
    let mut suffix = 2u32;
    while path.exists() {
        path = dir.join(format!(
            "KittyScanner-detections-{stamp}-{suffix}.{extension}"
        ));
        suffix += 1;
    }
    let text = match format {
        ExportFormat::Txt => detections_text(report, &detections, &stamp),
        ExportFormat::Json => detections_json(report, &detections, &stamp)?,
        ExportFormat::Html => detections_html(report, &detections, &stamp),
    };
    std::fs::write(&path, text).map_err(|error| error.to_string())?;
    Ok(path)
}

fn detections_text(report: &ScanReport, detections: &[&Finding], stamp: &str) -> String {
    let mut text = String::new();
    text.push_str("Kitty Scanner detections\n");
    text.push_str(&format!(
        "Process: {} (PID {})\n",
        report.process_label, report.process_pid
    ));
    text.push_str(&format!("Exported: {} UTC\n", stamp.replace('_', " ")));
    text.push_str(&format!("Detections: {}\n\n", detections.len()));
    if detections.is_empty() {
        text.push_str("No detections found.\n");
        return text;
    }
    for category in report.categories() {
        let mut items: Vec<&Finding> = detections
            .iter()
            .copied()
            .filter(|finding| finding.category == category)
            .collect();
        if items.is_empty() {
            continue;
        }
        items.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
        text.push_str(&format!("== {} ==\n", category.title()));
        for finding in items {
            text.push_str(&format!(
                "[{}] {}\n",
                severity_name(finding.severity),
                finding.title
            ));
            if !finding.detail.is_empty() {
                text.push_str(&format!("    {}\n", finding.detail));
            }
        }
        text.push('\n');
    }
    text
}

fn detections_json(
    report: &ScanReport,
    detections: &[&Finding],
    stamp: &str,
) -> Result<String, String> {
    let categories: Vec<serde_json::Value> = report
        .categories()
        .into_iter()
        .filter_map(|category| {
            let mut items: Vec<&Finding> = detections
                .iter()
                .copied()
                .filter(|finding| finding.category == category)
                .collect();
            if items.is_empty() {
                return None;
            }
            items.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
            Some(json!({
                "name": category.title(),
                "findings": items
                    .iter()
                    .map(|finding| json!({
                        "severity": severity_name(finding.severity),
                        "title": finding.title,
                        "detail": finding.detail,
                    }))
                    .collect::<Vec<serde_json::Value>>(),
            }))
        })
        .collect();
    let value = json!({
        "scanner": "Kitty Scanner",
        "process": {
            "label": report.process_label,
            "pid": report.process_pid,
        },
        "exported_utc": stamp.replace('_', " "),
        "duration_seconds": report.duration.as_secs_f64(),
        "detections": detections.len(),
        "categories": categories,
    });
    serde_json::to_string_pretty(&value).map_err(|error| error.to_string())
}

fn detections_html(report: &ScanReport, detections: &[&Finding], stamp: &str) -> String {
    let mut html = String::new();
    html.push_str("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Kitty Scanner detections</title><style>");
    html.push_str(":root{color-scheme:dark}body{margin:0;background:#171310;color:#e8dfd3;font-family:'Segoe UI',sans-serif}main{max-width:980px;margin:0 auto;padding:40px 24px 64px}h1{margin:0 0 8px;font-size:30px}h2{margin:34px 0 12px;font-size:20px;color:#f4c170}h3{margin:0 0 6px;font-size:15px}.meta{color:#a89f96;line-height:1.7}.category{border-top:1px solid #3a312a;padding-top:6px}.finding{background:#211b17;border:1px solid #3a312a;border-left:4px solid #f4c170;border-radius:10px;padding:14px 16px;margin:10px 0}.finding.critical{border-left-color:#f68476}.finding.warning{border-left-color:#f4c170}.finding .detail{color:#b8afa6;line-height:1.6;white-space:pre-wrap;word-break:break-word}.empty{color:#a89f96}.footer{margin-top:40px;color:#746c65;font-size:12px}</style></head><body><main>");
    html.push_str("<h1>Kitty Scanner detections</h1>");
    html.push_str(&format!(
        "<p class=\"meta\">Process: {} (PID {})<br>Exported: {} UTC<br>Detections: {}</p>",
        html_escape(&report.process_label),
        report.process_pid,
        html_escape(&stamp.replace('_', " ")),
        detections.len()
    ));
    if detections.is_empty() {
        html.push_str("<p class=\"empty\">No detections found.</p>");
    } else {
        for category in report.categories() {
            let mut items: Vec<&Finding> = detections
                .iter()
                .copied()
                .filter(|finding| finding.category == category)
                .collect();
            if items.is_empty() {
                continue;
            }
            items.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
            html.push_str(&format!(
                "<section class=\"category\"><h2>{}</h2>",
                html_escape(category.title())
            ));
            for finding in items {
                let severity = severity_name(finding.severity).to_ascii_lowercase();
                html.push_str(&format!(
                    "<article class=\"finding {}\"><h3>{}</h3>",
                    severity,
                    html_escape(&finding.title)
                ));
                if !finding.detail.is_empty() {
                    html.push_str(&format!(
                        "<div class=\"detail\">{}</div>",
                        html_escape(&finding.detail)
                    ));
                }
                html.push_str("</article>");
            }
            html.push_str("</section>");
        }
    }
    html.push_str("<p class=\"footer\">Generated locally by Kitty Scanner.</p></main></body></html>");
    html
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "Critical",
        Severity::Warn => "Warning",
        Severity::Info => "Info",
    }
}

fn export_dir() -> PathBuf {
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let profile = PathBuf::from(profile);
        let downloads = profile.join("Downloads");
        if downloads.is_dir() {
            return downloads;
        }
        let desktop = profile.join("Desktop");
        if desktop.is_dir() {
            return desktop;
        }
    }
    std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir())
}

fn utc_timestamp() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = seconds.div_euclid(86_400);
    let remainder = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = remainder / 3_600;
    let minute = (remainder % 3_600) / 60;
    let second = remainder % 60;
    format!("{year:04}-{month:02}-{day:02}_{hour:02}-{minute:02}-{second:02}")
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096)
            / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year =
        day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn truncate_text(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_owned();
    }
    let mut result: String = value.chars().take(max_chars.saturating_sub(1)).collect();
    result.push('…');
    result
}

fn paint_modal_backdrop(painter: &egui::Painter, screen: Rect) {
    painter.rect_filled(screen, 0.0, Color32::from_black_alpha(138));
}

fn paint_modal_shell(painter: &egui::Painter, rect: Rect) {
    for (expand, alpha) in [(8.0, 22u8), (4.0, 28), (0.0, 34)] {
        painter.rect_filled(
            rect.translate(vec2(0.0, 10.0)).expand(expand),
            22.0 + expand,
            Color32::from_black_alpha(alpha),
        );
    }
    painter.rect_filled(
        rect,
        22.0,
        Color32::from_rgba_unmultiplied(255, 245, 232, 30),
    );
    painter.rect_filled(
        rect.shrink(1.0),
        21.0,
        Color32::from_rgba_unmultiplied(18, 16, 17, 248),
    );
}

fn modal_close(ui: &egui::Ui, painter: &egui::Painter, center: egui::Pos2) -> bool {
    let rect = Rect::from_center_size(center, vec2(30.0, 30.0));
    let response = ui
        .interact(rect, ui.scope_id().with("modal-close"), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if response.hovered() {
        painter.circle_filled(center, 12.0, Color32::from_rgba_unmultiplied(255, 244, 230, 18));
    }
    let color = if response.hovered() { TEXT } else { SOFT_TEXT };
    let stroke = Stroke::new(1.35, color);
    painter.line_segment(
        [center + vec2(-3.8, -3.8), center + vec2(3.8, 3.8)],
        stroke,
    );
    painter.line_segment(
        [center + vec2(3.8, -3.8), center + vec2(-3.8, 3.8)],
        stroke,
    );
    response.clicked()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{Category, Finding, ScanReport, Severity};

    fn sample_report() -> ScanReport {
        ScanReport {
            process_label: "Minecraft test".to_owned(),
            process_pid: 1234,
            duration: Duration::from_secs(2),
            findings: vec![Finding {
                category: Category::Bytecode,
                severity: Severity::Warn,
                title: "<script>alert(1)</script>".to_owned(),
                detail: "unsafe & unusual".to_owned(),
            }],
        }
    }

    #[test]
    fn json_export_is_valid() {
        let report = sample_report();
        let findings: Vec<&Finding> = report.findings.iter().collect();
        let text = detections_json(&report, &findings, "2026-11-29_12-00-00").expect("json");
        let value: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(value["detections"], 1);
        assert_eq!(value["categories"][0]["findings"][0]["severity"], "Warning");
    }

    #[test]
    fn html_export_escapes_content() {
        let report = sample_report();
        let findings: Vec<&Finding> = report.findings.iter().collect();
        let text = detections_html(&report, &findings, "2026-11-29_12-00-00");
        assert!(text.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(text.contains("unsafe &amp; unusual"));
        assert!(!text.contains("<script>alert(1)</script>"));
    }
}



