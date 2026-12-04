use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use eframe::egui;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use sysinfo::{
    ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind,
};

use crate::native::{self, NativeScan};
use crate::provenance::{capture_loaded_sources, LoadedSource, ProvenanceCapture};

const PATTERN_DATA: &str = include_str!("../assets/scan_patterns.tsv");
const JVM_ARG_DATA: &str = include_str!("../assets/scan_jvm_args.tsv");
const KNOWN_HASH_DATA: &str = include_str!("../assets/scan_hashes.txt");
const DNS_DATA: &str = include_str!("../assets/scan_dns.txt");
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Debug)]
pub struct JavaProcess {
    pub pid: u32,
    pub name: String,
    pub exe: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub args: Vec<String>,
    pub started_at: u64,
}

impl JavaProcess {
    pub fn command_line(&self) -> String {
        self.args.join(" ")
    }

    pub fn is_minecraft(&self) -> bool {
        let lower = self.command_line().to_lowercase();
        lower.contains("minecraft")
            || lower.contains("-dfabric.")
            || lower.contains("-dforge.")
            || lower.contains("-dquilt.")
            || lower.contains("net.fabricmc")
    }

    pub fn short_label(&self) -> String {
        let lower = self.command_line().to_lowercase();
        let loader = if lower.contains("fabric") {
            "Fabric"
        } else if lower.contains("neoforge") {
            "NeoForge"
        } else if lower.contains("forge") {
            "Forge"
        } else if lower.contains("quilt") {
            "Quilt"
        } else {
            ""
        };

        let mut version: Option<String> = None;
        for index in 0..self.args.len() {
            if self.args[index].eq_ignore_ascii_case("--version") {
                version = self.args.get(index + 1).cloned();
                break;
            }
        }
        if version.is_none() {
            version = arg_value(&self.args, "-Dfabric.gameVersion")
                .or_else(|| arg_value(&self.args, "-Dminecraft.version"))
                .map(str::to_owned);
        }

        if self.is_minecraft() {
            let mut label = String::from("Minecraft");
            if let Some(version) = version {
                label.push(' ');
                label.push_str(&version);
            }
            if !loader.is_empty() {
                label.push_str(" · ");
                label.push_str(loader);
            }
            return label;
        }

        if let Some(exe) = &self.exe {
            if let Some(name) = exe.file_name() {
                return format!("Java process ({})", name.to_string_lossy());
            }
        }
        "Java process".to_owned()
    }

    pub fn detail_line(&self) -> String {
        let exe = self
            .exe
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.name.clone());
        let cwd = self
            .cwd
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown folder".to_owned());
        format!("{exe}  ·  {cwd}")
    }
}

pub fn list_java_processes() -> Result<Vec<JavaProcess>, String> {
    let mut system = System::new().map_err(|e| e.to_string())?;
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing(),
    );

    let pids: Vec<sysinfo::Pid> = system
        .processes()
        .iter()
        .filter(|(_, process)| is_java_name(&process.name().to_string_lossy()))
        .map(|(pid, _)| *pid)
        .collect();
    if pids.is_empty() {
        return Ok(Vec::new());
    }

    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&pids),
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_cwd(UpdateKind::Always)
            .with_exe(UpdateKind::Always),
    );

    let mut processes = Vec::new();
    for pid in pids {
        let Some(process) = system.process(pid) else {
            continue;
        };
        let name = process.name().to_string_lossy().into_owned();
        if !is_java_name(&name) {
            continue;
        }
        processes.push(JavaProcess {
            pid: pid.as_u32(),
            name,
            exe: process.exe().map(Path::to_path_buf),
            cwd: process.cwd().map(Path::to_path_buf),
            args: process
                .cmd()
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect(),
            started_at: process.start_time(),
        });
    }
    processes.sort_by_key(|process| process.pid);
    Ok(processes)
}

fn is_java_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "javaw.exe" || lower == "java.exe" || lower == "javaw" || lower == "java"
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ScanOptions {
    pub javaw_strings: bool,
    pub library: bool,
    pub mods: bool,
    pub dnscache: bool,
    pub jvm_args: bool,
    pub jvm_agents: bool,
    pub native_code: bool,
    pub rwx_memory: bool,
    pub hosts_file: bool,
    pub class_provenance: bool,
    pub class_matching: bool,
    pub mixins: bool,
    pub bytecode_heuristics: bool,
    pub runtime_attribution: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    Javaw,
    Jvm,
    Agents,
    Native,
    Rwx,
    Classes,
    ClassMatching,
    Mixins,
    Bytecode,
    Runtime,
    Dns,
    Hosts,
    Mods,
    Libraries,
}

impl Category {
    pub fn title(self) -> &'static str {
        match self {
            Self::Javaw => "Javaw strings",
            Self::Jvm => "JVM arguments",
            Self::Agents => "JVM agents",
            Self::Native => "Native code",
            Self::Rwx => "RWX memory",
            Self::Classes => "Class provenance",
            Self::ClassMatching => "Class matching",
            Self::Mixins => "Mixins",
            Self::Bytecode => "Bytecode heuristics",
            Self::Runtime => "Runtime attribution",
            Self::Dns => "DNS cache",
            Self::Hosts => "Hosts file",
            Self::Mods => "Mods",
            Self::Libraries => "Libraries",
        }
    }

    pub fn order(self) -> u8 {
        match self {
            Self::Javaw => 0,
            Self::Jvm => 1,
            Self::Agents => 2,
            Self::Native => 3,
            Self::Rwx => 4,
            Self::Classes => 5,
            Self::ClassMatching => 6,
            Self::Mixins => 7,
            Self::Bytecode => 8,
            Self::Runtime => 9,
            Self::Dns => 10,
            Self::Hosts => 11,
            Self::Mods => 12,
            Self::Libraries => 13,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warn,
    Critical,
}

impl Severity {
    pub fn color(self) -> egui::Color32 {
        match self {
            Self::Info => egui::Color32::from_rgb(170, 162, 152),
            Self::Warn => egui::Color32::from_rgb(244, 193, 112),
            Self::Critical => egui::Color32::from_rgb(246, 132, 118),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub category: Category,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

impl Finding {
    fn new(
        category: Category,
        severity: Severity,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            category,
            severity,
            title: title.into(),
            detail: detail.into(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScanReport {
    pub process_label: String,
    pub process_pid: u32,
    pub duration: Duration,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    pub fn issues(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity >= Severity::Warn)
            .count()
    }

    pub fn categories(&self) -> Vec<Category> {
        let mut categories: Vec<Category> = self
            .findings
            .iter()
            .map(|finding| finding.category)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        categories.sort_by_key(|category| category.order());
        categories
    }

    pub fn findings_for(&self, category: Category) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(move |finding| finding.category == category)
    }
}

#[derive(Clone, Debug)]
pub enum ScanEvent {
    Progress(f32),
    Done(ScanReport),
    Failed(String),
}

pub fn start_scan(
    process: JavaProcess,
    options: ScanOptions,
    ctx: egui::Context,
    cancel: Arc<AtomicBool>,
) -> Receiver<ScanEvent> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let tx = sender.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_scan(&process, options, &tx, &ctx, &cancel)
        }));
        match result {
            Ok(report) => {
                let _ = sender.send(ScanEvent::Done(report));
            }
            Err(_) => {
                let _ = sender.send(ScanEvent::Failed(
                    "The scanner ran into an internal error.".to_owned(),
                ));
            }
        }
        ctx.request_repaint();
    });
    receiver
}

fn run_scan(
    process: &JavaProcess,
    options: ScanOptions,
    tx: &Sender<ScanEvent>,
    ctx: &egui::Context,
    cancel: &AtomicBool,
) -> ScanReport {
    let started = Instant::now();
    let steps = plan_steps(options);
    let total_spans: f32 = steps.iter().map(|(_, span)| *span).sum();
    let mut reporter = Reporter::new(tx, ctx, total_spans);
    let mut findings = Vec::new();

    let db = match SignatureDb::load() {
        Ok(db) => Some(db),
        Err(error) => {
            findings.push(Finding::new(
                Category::Javaw,
                Severity::Warn,
                "Signature data could not be loaded",
                error,
            ));
            None
        }
    };

    let needs_capture = options.library
        || options.jvm_agents
        || options.class_provenance
        || options.class_matching
        || options.mixins
        || options.bytecode_heuristics
        || options.runtime_attribution;
    let agent_blocked = if needs_capture {
        preflight_agent_block(process, db.as_ref())
    } else {
        Vec::new()
    };
    if !agent_blocked.is_empty() {
        for (display, reason) in &agent_blocked {
            let name = display
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(display)
                .to_owned();
            findings.push(Finding::new(
                Category::Mods,
                Severity::Critical,
                format!("Anti-tampering mod: {name}"),
                format!(
                    "Path: {display} · Indicators: {reason} · JVM agent attach was skipped to keep the game running. Disabled checks: class matching, runtime attribution, and bytecode heuristics. Mods, mixins, memory, native code, DNS, hosts, and JVM arguments still scan. Remove this mod for a full scan."
                ),
            ));
        }
        findings.push(Finding::new(
            Category::Mods,
            Severity::Warn,
            "Some checks disabled by anti-tampering mod",
            format!(
                "{} unsafe mod(s) detected. Class matching, runtime attribution, and bytecode heuristics are disabled for this scan.",
                agent_blocked.len()
            ),
        ));
    }
    let loaded_sources = if needs_capture && agent_blocked.is_empty() {
        Some(capture_loaded_sources(process, options.runtime_attribution))
    } else {
        None
    };
    if let Some(Err(error)) = loaded_sources.as_ref() {
        let recent = recent_mod_names(process);
        let hint = if recent.is_empty() {
            String::new()
        } else {
            format!(" Recent mods: {}.", recent.join(", "))
        };
        findings.push(Finding::new(
            Category::Mods,
            Severity::Critical,
            "JVM agent blocked by anti-tampering protection",
            format!(
                "The scanner could not attach to the JVM: {error}. A loaded mod may be using anti-tampering/anti-scan protection that refuses scanner access. Disabled or incomplete checks: class matching, runtime attribution, and bytecode heuristics. Other checks will still run.{hint} Remove untrusted mods and try again."
            ),
        ));
    }
    let mut online = OnlineValidator::new();

    for (index, (step, span)) in steps.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            findings.push(Finding::new(
                Category::Javaw,
                Severity::Info,
                "Scan cancelled",
                "The scan was stopped before it finished.",
            ));
            break;
        }

        reporter.begin_step(*span);
        match step {
            StepKind::JavawStrings => {
                if let Some(db) = &db {
                    scan_javaw_memory(
                        process,
                        db,
                        &mut findings,
                        |fraction| reporter.progress(fraction),
                        cancel,
                    );
                }
            }
            StepKind::Mods => {
                scan_mod_folder(
                    process,
                    db.as_ref(),
                    &mut findings,
                    &mut online,
                    |fraction| reporter.progress(fraction),
                );
            }
            StepKind::Libraries => {
                scan_loaded_libraries(
                    loaded_sources.as_ref(),
                    process,
                    db.as_ref(),
                    &mut findings,
                    &mut online,
                    |fraction| reporter.progress(fraction),
                );
            }
            StepKind::Dns => {
                scan_dns(db.as_ref(), &mut findings);
                reporter.progress(1.0);
            }
            StepKind::Hosts => {
                scan_hosts_file(db.as_ref(), &mut findings);
                reporter.progress(1.0);
            }
            StepKind::JvmArgs => {
                scan_jvm_args(process, db.as_ref(), &mut findings);
                reporter.progress(1.0);
            }
            StepKind::JvmAgents => {
                scan_jvm_agents(
                    process,
                    loaded_sources.as_ref(),
                    &mut findings,
                    |fraction| reporter.progress(fraction),
                );
            }
            StepKind::Native => {
                scan_native_code(
                    process,
                    &mut findings,
                    |fraction| reporter.progress(fraction),
                );
            }
            StepKind::Rwx => {
                scan_rwx_memory(
                    process,
                    &mut findings,
                    |fraction| reporter.progress(fraction),
                );
            }
            StepKind::Classes => {
                scan_class_provenance(
                    process,
                    loaded_sources.as_ref(),
                    &mut findings,
                    |fraction| reporter.progress(fraction),
                );
            }
            StepKind::ClassMatching => {
                scan_class_matching(
                    process,
                    loaded_sources.as_ref(),
                    db.as_ref(),
                    &mut findings,
                    &mut online,
                    |fraction| reporter.progress(fraction),
                );
            }
            StepKind::Mixins => {
                scan_mixins(
                    process,
                    loaded_sources.as_ref(),
                    db.as_ref(),
                    &mut findings,
                    &mut online,
                    |fraction| reporter.progress(fraction),
                );
            }
            StepKind::Bytecode => {
                scan_bytecode_heuristics(
                    process,
                    loaded_sources.as_ref(),
                    db.as_ref(),
                    &mut findings,
                    &mut online,
                    |fraction| reporter.progress(fraction),
                );
            }
            StepKind::Runtime => {
                scan_runtime_attribution(
                    process,
                    loaded_sources.as_ref(),
                    db.as_ref(),
                    &mut findings,
                    &mut online,
                    |fraction| reporter.progress(fraction),
                );
            }
        }
        reporter.end_step(index);
    }

    reporter.finish();
    ScanReport {
        process_label: process.short_label(),
        process_pid: process.pid,
        duration: started.elapsed(),
        findings,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepKind {
    JavawStrings,
    Mods,
    Libraries,
    Dns,
    Hosts,
    JvmArgs,
    JvmAgents,
    Native,
    Rwx,
    Classes,
    ClassMatching,
    Mixins,
    Bytecode,
    Runtime,
}

fn plan_steps(options: ScanOptions) -> Vec<(StepKind, f32)> {
    let mut weights = Vec::new();
    if options.javaw_strings {
        weights.push((StepKind::JavawStrings, 44.0));
    }
    if options.mods {
        weights.push((StepKind::Mods, 10.0));
    }
    if options.library {
        weights.push((StepKind::Libraries, 8.0));
    }
    if options.jvm_agents {
        weights.push((StepKind::JvmAgents, 5.0));
    }
    if options.native_code {
        weights.push((StepKind::Native, 5.0));
    }
    if options.rwx_memory {
        weights.push((StepKind::Rwx, 3.0));
    }
    if options.class_provenance {
        weights.push((StepKind::Classes, 4.0));
    }
    if options.class_matching {
        weights.push((StepKind::ClassMatching, 8.0));
    }
    if options.mixins {
        weights.push((StepKind::Mixins, 5.0));
    }
    if options.bytecode_heuristics {
        weights.push((StepKind::Bytecode, 5.0));
    }
    if options.runtime_attribution {
        weights.push((StepKind::Runtime, 7.0));
    }
    if options.dnscache {
        weights.push((StepKind::Dns, 2.0));
    }
    if options.hosts_file {
        weights.push((StepKind::Hosts, 1.0));
    }
    if options.jvm_args {
        weights.push((StepKind::JvmArgs, 3.0));
    }
    let total: f32 = weights.iter().map(|(_, weight)| *weight).sum();
    if total <= 0.0 {
        return Vec::new();
    }
    weights
        .into_iter()
        .map(|(kind, weight)| (kind, weight / total))
        .collect()
}

struct Reporter<'a> {
    tx: &'a Sender<ScanEvent>,
    ctx: &'a egui::Context,
    total_spans: f32,
    completed: f32,
    current_span: f32,
    last_sent: f32,
    last_time: Instant,
}

impl<'a> Reporter<'a> {
    fn new(tx: &'a Sender<ScanEvent>, ctx: &'a egui::Context, total_spans: f32) -> Self {
        Self {
            tx,
            ctx,
            total_spans,
            completed: 0.0,
            current_span: 0.0,
            last_sent: -1.0,
            last_time: Instant::now(),
        }
    }

    fn begin_step(&mut self, span: f32) {
        self.current_span = span;
        self.emit(self.base());
    }

    fn base(&self) -> f32 {
        if self.total_spans > 0.0 {
            self.completed / self.total_spans
        } else {
            1.0
        }
    }

    fn end_step(&mut self, _index: usize) {
        self.completed += self.current_span;
        self.emit(self.base());
    }

    fn progress(&mut self, fraction: f32) {
        let fraction = fraction.clamp(0.0, 1.0);
        let value = self.base() + (self.current_span / self.total_spans) * fraction;
        self.emit(value);
    }

    fn emit(&mut self, value: f32) {
        let now = Instant::now();
        if (value - self.last_sent).abs() >= 0.004
            || now.duration_since(self.last_time) > Duration::from_millis(80)
        {
            self.last_sent = value;
            self.last_time = now;
            let _ = self.tx.send(ScanEvent::Progress(value.clamp(0.0, 1.0)));
            self.ctx.request_repaint();
        }
    }

    fn finish(&mut self) {
        let _ = self.tx.send(ScanEvent::Progress(1.0));
        self.ctx.request_repaint();
    }
}

struct SigPattern {
    text: String,
    clients: String,
    confidence: u8,
}

struct JvmArg {
    text: String,
    severity: u8,
}

struct SignatureDb {
    patterns: Vec<SigPattern>,
    ascii: AhoCorasick,
    utf16: AhoCorasick,
    max_ascii_len: usize,
    max_utf16_len: usize,
    jvm_args: Vec<JvmArg>,
    known_hashes: HashSet<String>,
    dns_terms: Vec<String>,
}

impl SignatureDb {
    fn load() -> Result<Self, String> {
        let mut patterns = Vec::new();
        let mut ascii_bytes = Vec::new();
        let mut utf16_bytes = Vec::new();
        let mut max_ascii_len = 0usize;
        let mut max_utf16_len = 0usize;

        for line in PATTERN_DATA.lines() {
            let mut fields = line.splitn(3, '\t');
            let Some(conf) = fields.next() else { continue };
            let Some(clients) = fields.next() else { continue };
            let Some(text) = fields.next() else { continue };
            let text = text.trim_end_matches('\r');
            if text.is_empty() {
                continue;
            }
            let confidence = conf.trim().parse::<u8>().unwrap_or(1);
            let clients = clients.trim().to_owned();
            let ascii = text.as_bytes().to_vec();
            let mut utf16 = Vec::with_capacity(text.encode_utf16().count() * 2);
            for unit in text.encode_utf16() {
                utf16.extend_from_slice(&unit.to_le_bytes());
            }
            if ascii.is_empty() || utf16.is_empty() {
                continue;
            }
            max_ascii_len = max_ascii_len.max(ascii.len());
            max_utf16_len = max_utf16_len.max(utf16.len());
            ascii_bytes.push(ascii);
            utf16_bytes.push(utf16);
            patterns.push(SigPattern {
                text: text.to_owned(),
                clients,
                confidence,
            });
        }

        let ascii = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostFirst)
            .build(ascii_bytes.iter())
            .map_err(|error| error.to_string())?;
        let utf16 = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostFirst)
            .build(utf16_bytes.iter())
            .map_err(|error| error.to_string())?;

        let mut jvm_args = Vec::new();
        for line in JVM_ARG_DATA.lines() {
            let mut fields = line.splitn(2, '\t');
            let Some(severity) = fields.next() else { continue };
            let Some(text) = fields.next() else { continue };
            if text.is_empty() {
                continue;
            }
            jvm_args.push(JvmArg {
                text: text.to_owned(),
                severity: severity.trim().parse::<u8>().unwrap_or(0),
            });
        }

        let known_hashes = KNOWN_HASH_DATA
            .lines()
            .map(str::trim)
            .filter(|line| line.len() == 64 && line.chars().all(|c| c.is_ascii_hexdigit()))
            .map(|line| line.to_ascii_lowercase())
            .collect();

        let dns_terms = DNS_DATA
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| line.to_ascii_lowercase())
            .collect();

        Ok(Self {
            patterns,
            ascii,
            utf16,
            max_ascii_len,
            max_utf16_len,
            jvm_args,
            known_hashes,
            dns_terms,
        })
    }
}

fn scan_jvm_args(
    process: &JavaProcess,
    db: Option<&SignatureDb>,
    findings: &mut Vec<Finding>,
) {
    let mut matched = BTreeMap::<String, (u8, String)>::new();
    let command_line = process.args.join(" ").to_ascii_lowercase();

    if let Some(db) = db {
        for arg in &db.jvm_args {
            let needle = arg.text.to_ascii_lowercase();
            if needle.is_empty() || !command_line.contains(&needle) {
                continue;
            }
            let full = process
                .args
                .iter()
                .find(|candidate| candidate.to_ascii_lowercase().contains(&needle))
                .cloned()
                .unwrap_or_else(|| arg.text.clone());
            let key = needle.clone();
            matched
                .entry(key)
                .and_modify(|entry| entry.0 = entry.0.max(arg.severity))
                .or_insert((arg.severity, full));
        }
    }

    for (flag, severity) in [
        ("-javaagent", 2u8),
        ("-agentlib", 2),
        ("-agentpath", 2),
        ("-xbootclasspath", 2),
        ("-xx:+enabledynamicagentloading", 1),
        ("-xx:+disableattachmechanism", 1),
        ("-djava.security.manager", 2),
        ("-noverify", 1),
    ] {
        if command_line.contains(flag) {
            matched
                .entry(flag.to_owned())
                .or_insert((severity, flag.to_owned()));
        }
    }

    let mut listed = 0;
    for (_key, (severity, full)) in matched {
        let (level, title) = classify_jvm_arg(&full, severity);
        findings.push(Finding::new(
            Category::Jvm,
            level,
            format!("{title}: {}", truncate(&full, 90)),
            full,
        ));
        listed += 1;
    }

    if listed == 0 {
        findings.push(Finding::new(
            Category::Jvm,
            Severity::Info,
            "No suspicious JVM arguments",
            "No known agent, bootclasspath, or client launch flags were found in the command line.",
        ));
    }
}

fn classify_jvm_arg(argument: &str, severity: u8) -> (Severity, &'static str) {
    let lower = argument.to_ascii_lowercase();
    let launcher_agent = [
        "theseus",
        "modrinth",
        "curseforge",
        "prism",
        "multimc",
        "gdlauncher",
        "atlauncher",
        "technic",
        "authlib-injector",
    ]
    .iter()
    .any(|name| lower.contains(name));

    if lower.contains("-javaagent") {
        return if launcher_agent {
            (Severity::Info, "Launcher Java agent noted")
        } else {
            (Severity::Warn, "Java agent attached")
        };
    }
    if lower.contains("-agentlib") || lower.contains("-agentpath") {
        return if launcher_agent {
            (Severity::Info, "Launcher native agent noted")
        } else {
            (Severity::Warn, "Native Java agent attached")
        };
    }
    if lower.contains("-xx:+enabledynamicagentloading") {
        return (Severity::Info, "Dynamic agent loading enabled");
    }
    if lower.contains("-xx:+disableattachmechanism") {
        return (Severity::Warn, "JVM attach mechanism disabled");
    }
    if lower.contains("-xbootclasspath") {
        return (Severity::Critical, "Boot classpath override");
    }
    if lower.contains("-noverify") || lower.contains("-xverify:none") {
        return (Severity::Warn, "Bytecode verification disabled");
    }
    if lower.contains("-djava.security.manager") {
        return (Severity::Warn, "JVM security manager configured");
    }
    if severity >= 2 {
        (Severity::Critical, "Suspicious JVM argument")
    } else if severity == 1 {
        (Severity::Info, "JVM argument noted")
    } else {
        (Severity::Info, "Loader argument noted")
    }
}

fn scan_hosts_file(db: Option<&SignatureDb>, findings: &mut Vec<Finding>) {
    let terms = db.map(|db| db.dns_terms.as_slice()).unwrap_or(&[]);
    let path = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows"))
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts");
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            findings.push(Finding::new(
                Category::Hosts,
                Severity::Warn,
                "Hosts file could not be read",
                format!("{} · {error}", path.display()),
            ));
            return;
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut entries = 0usize;
    let mut hits = 0usize;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else {
            continue;
        };
        for domain in parts {
            let domain = domain.trim_matches('.').to_ascii_lowercase();
            if domain.is_empty() {
                continue;
            }
            entries += 1;
            let matched = terms.iter().find(|term| domain.contains(term.as_str()));
            if let Some(term) = matched {
                hits += 1;
                findings.push(Finding::new(
                    Category::Hosts,
                    Severity::Critical,
                    format!("Hosts file entry: {term}"),
                    format!("{domain} -> {ip}"),
                ));
            }
        }
    }
    if hits == 0 {
        findings.push(Finding::new(
            Category::Hosts,
            Severity::Info,
            "Hosts file looks clean",
            format!("{entries} host entr{} checked against the client-domain list.", if entries == 1 { "y" } else { "ies" }),
        ));
    } else {
        findings.push(Finding::new(
            Category::Hosts,
            Severity::Info,
            "Hosts file checked",
            format!("{entries} host entr{} checked · {hits} matching entr{}.", if entries == 1 { "y" } else { "ies" }, if hits == 1 { "y" } else { "ies" }),
        ));
    }
}

fn scan_native_code(
    process: &JavaProcess,
    findings: &mut Vec<Finding>,
    mut progress: impl FnMut(f32),
) {
    let result = match native::scan(process.pid, &mut progress) {
        Ok(result) => result,
        Err(error) => {
            findings.push(Finding::new(
                Category::Native,
                Severity::Warn,
                "Native code scan failed",
                error,
            ));
            return;
        }
    };
    report_native_scan(result, findings);
}

fn report_native_scan(result: NativeScan, findings: &mut Vec<Finding>) {
    let mut unknown = 0usize;
    for module in &result.modules {
        if is_known_native_module(&module.path) {
            continue;
        }
        unknown += 1;
        let lower = module.path.to_ascii_lowercase().replace('/', "\\");
        let (severity, label) = if lower.contains("\\mods\\")
            || lower.contains("\\.minecraft\\")
        {
            (Severity::Critical, "Native module loaded from game folder")
        } else if lower.contains("\\temp\\") || lower.contains("\\appdata\\") {
            (Severity::Warn, "Unknown native module")
        } else {
            (Severity::Warn, "Third-party native module")
        };
        findings.push(Finding::new(
            Category::Native,
            severity,
            format!("{label}: {}", module.name),
            format!(
                "{} · base 0x{:X} · {} bytes",
                module.path, module.base, module.size
            ),
        ));
    }

    for image in &result.manual_images {
        findings.push(Finding::new(
            Category::Native,
            Severity::Critical,
            "Manually mapped PE image detected",
            format!(
                "Base 0x{:X} · region {} bytes · image {} bytes · machine 0x{:X}",
                image.base, image.region_size, image.image_size, image.machine
            ),
        ));
    }

    for patch in &result.module_patches {
        if is_known_native_module(&patch.path) {
            continue;
        }
        let memory = patch
            .memory_head
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        let disk = patch
            .disk_head
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        findings.push(Finding::new(
            Category::Native,
            Severity::Critical,
            format!("Native module entry point patched: {}", patch.name),
            format!(
                "{} · base 0x{:X} · entry 0x{:X} · memory [{}] · disk [{}]",
                patch.path, patch.base, patch.entry, memory, disk
            ),
        ));
    }

    for region in &result.unbacked_executable {
        findings.push(Finding::new(
            Category::Native,
            Severity::Critical,
            "Unbacked executable memory detected",
            format!(
                "Base 0x{:X} · {} bytes · protection 0x{:X} · outside modules and JIT code cache",
                region.base, region.size, region.protection
            ),
        ));
    }

    if !result.jit_ranges.is_empty() {
        let bytes: usize = result.jit_ranges.iter().map(|range| range.size).sum();
        findings.push(Finding::new(
            Category::Native,
            Severity::Info,
            "JIT code cache mapped",
            format!(
                "{} code-cache range(s) · {:.1} MB · excluded from unbacked executable detection",
                result.jit_ranges.len(),
                bytes as f64 / (1024.0 * 1024.0)
            ),
        ));
    }

    findings.push(Finding::new(
        Category::Native,
        Severity::Info,
        "Native code scanned",
        format!(
            "{} native module(s) inspected · {} unknown · {} manually mapped image(s) · {} patched entry point(s) · {} unbacked executable region(s) · {} JIT code-cache range(s)",
            result.modules.len(),
            unknown,
            result.manual_images.len(),
            result.module_patches.len(),
            result.unbacked_executable.len(),
            result.jit_ranges.len()
        ),
    ));
}

fn scan_rwx_memory(
    process: &JavaProcess,
    findings: &mut Vec<Finding>,
    mut progress: impl FnMut(f32),
) {
    let result = match native::scan(process.pid, &mut progress) {
        Ok(result) => result,
        Err(error) => {
            findings.push(Finding::new(
                Category::Rwx,
                Severity::Warn,
                "RWX memory scan failed",
                error,
            ));
            return;
        }
    };
    let mut bytes = 0u64;
    for region in &result.rwx_regions {
        bytes += region.size as u64;
        let protection = if region.protection & 0xFF == 0x40 {
            "RWX"
        } else {
            "RWX copy"
        };
        let region_type = if region.region_type == 0x20000 {
            "private"
        } else if region.region_type == 0x40000 {
            "mapped"
        } else if region.region_type == 0x1000000 {
            "image"
        } else {
            "unknown"
        };
        let severity = if region.region_type == 0x20000 {
            Severity::Info
        } else {
            Severity::Warn
        };
        findings.push(Finding::new(
            Category::Rwx,
            severity,
            "RWX memory region",
            format!(
                "Base 0x{:X} · {} bytes · {} · {}",
                region.base, region.size, region_type, protection
            ),
        ));
    }
    findings.push(Finding::new(
        Category::Rwx,
        Severity::Info,
        "RWX memory scanned",
        format!(
            "{} writable-executable region(s) · {:.1} MB · {} JIT code-cache range(s) excluded",
            result.rwx_regions.len(),
            bytes as f64 / (1024.0 * 1024.0),
            result.jit_ranges.len()
        ),
    ));
}

fn scan_class_provenance(
    process: &JavaProcess,
    loaded_sources: Option<&Result<ProvenanceCapture, String>>,
    findings: &mut Vec<Finding>,
    mut progress: impl FnMut(f32),
) {
    let capture = match loaded_sources {
        Some(Ok(capture)) => capture,
        Some(Err(error)) => {
            findings.push(Finding::new(
                Category::Classes,
                Severity::Warn,
                "Class provenance unavailable",
                format!("The classloader agent could not read loaded classes: {error}"),
            ));
            progress(1.0);
            return;
        }
        None => {
            progress(1.0);
            return;
        }
    };
    let known = KnownProvenance::new(process);
    let mut runtime_jars = 0usize;
    let mut hidden_classes = 0usize;
    let mut no_source = 0usize;
    let mut directory_classes = 0usize;
    let mut shown_jars = 0usize;
    let mut shown_hidden = 0usize;
    let mut shown_no_source = 0usize;
    let mut shown_directories = 0usize;

    for source in &capture.sources {
        if known.is_known_source(&source.path) {
            continue;
        }
        runtime_jars += 1;
        if shown_jars >= 30 {
            continue;
        }
        shown_jars += 1;
        let name = source
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| source.path.to_string_lossy().into_owned());
        findings.push(Finding::new(
            Category::Classes,
            Severity::Warn,
            format!("Runtime-added JAR loaded: {name}"),
            source.path.to_string_lossy(),
        ));
    }

    for class in &capture.classes {
        if class.proxy || is_jdk_class(&class.name) {
            continue;
        }
        let source = class.code_source.as_str();
        let source_path = source.strip_prefix("file:").unwrap_or(source);
        let missing_source = source.is_empty() || source == "NONE" || source == "ERROR";
        let source_known = !missing_source && known.is_known_source(Path::new(source_path));
        let source_is_directory =
            !missing_source && Path::new(source_path).is_dir() && !source_known;

        if class.hidden && !source_known {
            hidden_classes += 1;
            if shown_hidden < 40 {
                shown_hidden += 1;
                findings.push(Finding::new(
                    Category::Classes,
                    Severity::Warn,
                    format!("Hidden class defined: {}", class.name),
                    format!("{} · {}", class.loader, class.code_source),
                ));
            }
        }

        if missing_source && class.loader != "BOOTSTRAP" && !class.anonymous {
            no_source += 1;
            if shown_no_source < 40 {
                shown_no_source += 1;
                findings.push(Finding::new(
                    Category::Classes,
                    Severity::Warn,
                    format!("Class without code source: {}", class.name),
                    format!("loader: {}", class.loader),
                ));
            }
        }

        if source_is_directory {
            directory_classes += 1;
            if shown_directories < 20 {
                shown_directories += 1;
                findings.push(Finding::new(
                    Category::Classes,
                    Severity::Warn,
                    format!("Class loaded from directory: {}", class.name),
                    format!("{} · {}", class.loader, class.code_source),
                ));
            }
        }
    }

    findings.push(Finding::new(
        Category::Classes,
        Severity::Info,
        "Class provenance scanned",
        format!(
            "{} loaded classes · {} runtime-added JAR(s) · {} hidden class(es) · {} without source · {} from directories",
            capture.classes.len(),
            runtime_jars,
            hidden_classes,
            no_source,
            directory_classes
        ),
    ));
    progress(1.0);
}

struct KnownProvenance {
    game_dir: Option<String>,
    classpath: Vec<String>,
}

impl KnownProvenance {
    fn new(process: &JavaProcess) -> Self {
        let game_dir = find_mods_dir(process)
            .and_then(|mods| mods.parent().map(Path::to_path_buf))
            .map(|path| path.to_string_lossy().to_ascii_lowercase().replace('/', "\\"));
        let classpath = classpath_entries(process)
            .iter()
            .map(|path| path.to_string_lossy().to_ascii_lowercase().replace('/', "\\"))
            .collect();
        Self {
            game_dir,
            classpath,
        }
    }

    fn is_known_source(&self, path: &Path) -> bool {
        let lower = path.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
        if lower.contains("provenance-agent.jar") || lower.contains("kittyscanner-provenance") {
            return true;
        }
        if lower.starts_with("c:\\windows\\")
            || lower.contains("\\jdk")
            || lower.contains("\\jre")
            || lower.contains("\\java\\")
            || lower.contains("\\zulu")
            || lower.contains("\\temurin")
            || lower.contains("\\corretto")
            || lower.contains("\\graalvm")
            || lower.contains("\\mods\\")
            || lower.contains("\\libraries\\")
            || lower.contains("\\meta\\libraries\\")
            || lower.contains("\\meta\\natives\\")
        {
            return true;
        }
        if let Some(game_dir) = &self.game_dir {
            let prefix = format!("{game_dir}\\");
            if lower == *game_dir || lower.starts_with(&prefix) {
                return true;
            }
        }
        if self.classpath.iter().any(|entry| {
            lower == *entry || lower.starts_with(&format!("{entry}\\"))
        }) {
            return true;
        }
        [
            "theseus",
            "modrinth",
            "curseforge",
            "prism",
            "multimc",
            "authlib-injector",
        ]
        .iter()
        .any(|name| lower.contains(name))
    }
}

fn classpath_entries(process: &JavaProcess) -> Vec<PathBuf> {
    let cwd = process.cwd.as_deref();
    let mut entries = Vec::new();
    let mut index = 0usize;
    while index < process.args.len() {
        let arg = &process.args[index];
        let is_classpath = arg.eq_ignore_ascii_case("-cp")
            || arg.eq_ignore_ascii_case("-classpath")
            || arg.eq_ignore_ascii_case("--class-path")
            || arg.eq_ignore_ascii_case("-p")
            || arg.eq_ignore_ascii_case("--module-path");
        if is_classpath {
            if let Some(value) = process.args.get(index + 1) {
                add_classpath(&mut entries, value, cwd);
            }
        }
        if let Some(value) = arg.strip_prefix("-Djava.class.path=") {
            add_classpath(&mut entries, value, cwd);
        }
        index += 1;
    }
    entries
}

fn add_classpath(entries: &mut Vec<PathBuf>, value: &str, cwd: Option<&Path>) {
    for part in value.split(';') {
        let part = clean_arg(part);
        if part.is_empty() || part == "*" {
            continue;
        }
        entries.push(resolve_path(Path::new(part), cwd));
    }
}

fn is_jdk_class(name: &str) -> bool {
    [
        "java.",
        "javax.",
        "jdk.",
        "sun.",
        "com.sun.",
        "org.w3c.",
        "org.xml.",
        "org.ietf.",
        "org.jcp.",
        "netscape.",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trust {
    Verified,
    Unverified,
    Bad,
    Unknown,
}

impl Trust {
    fn acceptable(self) -> bool {
        matches!(self, Self::Verified)
    }
}

#[derive(Clone, Debug)]
struct SourceStatus {
    trust: Trust,
    label: String,
}

struct SourceStatusCache {
    statuses: HashMap<String, SourceStatus>,
}

impl SourceStatusCache {
    fn new() -> Self {
        Self {
            statuses: HashMap::new(),
        }
    }

    fn status(
        &mut self,
        verify_path: &Path,
        is_mod: bool,
        db: Option<&SignatureDb>,
        online: &mut OnlineValidator,
    ) -> SourceStatus {
        let key = format!(
            "{}:{}",
            if is_mod { "mod" } else { "library" },
            verify_path.to_string_lossy().to_ascii_lowercase()
        );
        if let Some(status) = self.statuses.get(&key) {
            return status.clone();
        }
        let status = verify_source(verify_path, is_mod, db, online);
        self.statuses.insert(key, status.clone());
        status
    }
}

fn verify_source(
    verify_path: &Path,
    is_mod: bool,
    db: Option<&SignatureDb>,
    online: &mut OnlineValidator,
) -> SourceStatus {
    let hashes = match hash_file_full(verify_path) {
        Ok(hashes) => hashes,
        Err(error) => {
            return SourceStatus {
                trust: Trust::Unknown,
                label: format!("could not hash: {error}"),
            };
        }
    };
    let known_bad = db
        .map(|db| db.known_hashes.contains(&hashes.sha256))
        .unwrap_or(false);
    if known_bad {
        return SourceStatus {
            trust: Trust::Bad,
            label: "known malicious hash".to_owned(),
        };
    }
    match online.validate(verify_path, &hashes.sha1, is_mod) {
        OnlineStatus::Verified(repo) => SourceStatus {
            trust: Trust::Verified,
            label: format!("verified via {repo}"),
        },
        OnlineStatus::Unverified => SourceStatus {
            trust: Trust::Unverified,
            label: "unverified online".to_owned(),
        },
        OnlineStatus::Offline => SourceStatus {
            trust: Trust::Unverified,
            label: "unverified (online unavailable)".to_owned(),
        },
        OnlineStatus::Mismatch(repo) => SourceStatus {
            trust: Trust::Bad,
            label: format!("hash mismatch against {repo}"),
        },
        OnlineStatus::KnownBad => SourceStatus {
            trust: Trust::Bad,
            label: "known malicious hash".to_owned(),
        },
    }
}

fn path_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase()
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SourceRef {
    outer: PathBuf,
    chain: Vec<String>,
}

fn source_ref(code_source: &str) -> Option<SourceRef> {
    let text = code_source.trim();
    if text.is_empty() || text == "NONE" || text == "ERROR" {
        return None;
    }
    if let Some(rest) = text.strip_prefix("jar:") {
        let rest = rest.strip_prefix("file:").unwrap_or(rest);
        let mut parts = rest.split("!/");
        let outer = PathBuf::from(decode_file_url(parts.next()?));
        let mut chain = Vec::new();
        for part in parts {
            let part = part.trim_end_matches('/').trim();
            if !part.is_empty() {
                chain.push(part.to_owned());
            }
        }
        return Some(SourceRef { outer, chain });
    }
    let rest = text.strip_prefix("file:").unwrap_or(text);
    Some(SourceRef {
        outer: PathBuf::from(decode_file_url(rest)),
        chain: Vec::new(),
    })
}

fn source_path(code_source: &str) -> Option<PathBuf> {
    source_ref(code_source).map(|source| source.outer)
}

fn decode_file_url(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = &text[index + 1..index + 3];
            if let Ok(value) = u8::from_str_radix(hex, 16) {
                decoded.push(value);
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    let mut out = String::from_utf8_lossy(&decoded).into_owned();
    let trimmed = out.trim_start_matches('/');
    if trimmed.len() != out.len() && trimmed.as_bytes().get(1).copied() == Some(b':') {
        out = trimmed.to_owned();
    }
    out
}

fn same_path(left: &Path, right: &Path) -> bool {
    path_key(left) == path_key(right)
}

fn is_archive(path: &Path) -> bool {
    path.extension()
        .map(|extension| {
            extension.eq_ignore_ascii_case("jar") || extension.eq_ignore_ascii_case("zip")
        })
        .unwrap_or(false)
}

fn read_jar_entry(path: &Path, entry: &str) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    let mut archive = zip::ZipArchive::new(file).ok()?;
    let mut entry = archive.by_name(entry).ok()?;
    let mut bytes = Vec::new();
    entry.read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

fn read_jar_text(path: &Path, entry: &str) -> Option<String> {
    let bytes = read_jar_entry(path, entry)?;
    String::from_utf8(bytes).ok()
}

fn read_archive_text<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    name: &str,
) -> Option<String> {
    let mut entry = archive.by_name(name).ok()?;
    let mut text = String::new();
    entry.read_to_string(&mut text).ok()?;
    Some(text)
}

fn read_class_bytes(path: &Path, class_path: &str) -> Option<Vec<u8>> {
    if path.is_dir() {
        std::fs::read(path.join(class_path)).ok()
    } else if is_archive(path) {
        read_jar_entry(path, class_path)
    } else {
        None
    }
}

fn read_archive_entry_recursive<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    entry: &str,
    depth: usize,
) -> Option<Vec<u8>> {
    if let Ok(mut class_entry) = archive.by_name(entry) {
        let mut class_bytes = Vec::new();
        if class_entry.read_to_end(&mut class_bytes).is_ok() {
            return Some(class_bytes);
        }
    }
    if depth > 3 {
        return None;
    }
    let names: Vec<String> = archive
        .file_names()
        .filter(|name| is_nested_jar_entry(name))
        .map(str::to_owned)
        .collect();
    for name in names {
        let Ok(mut nested_entry) = archive.by_name(&name) else {
            continue;
        };
        let mut nested_bytes = Vec::new();
        if nested_entry.read_to_end(&mut nested_bytes).is_err() {
            continue;
        }
        drop(nested_entry);
        let Ok(mut nested) = zip::ZipArchive::new(std::io::Cursor::new(nested_bytes)) else {
            continue;
        };
        if let Some(found) = read_archive_entry_recursive(&mut nested, entry, depth + 1) {
            return Some(found);
        }
    }
    None
}

fn read_jar_entry_recursive(path: &Path, entry: &str) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    let mut archive = zip::ZipArchive::new(file).ok()?;
    read_archive_entry_recursive(&mut archive, entry, 0)
}

fn read_source_entry(source: &SourceRef, entry: &str) -> Option<Vec<u8>> {
    if source.chain.is_empty() {
        return read_class_bytes(&source.outer, entry)
            .or_else(|| read_jar_entry_recursive(&source.outer, entry));
    }
    let mut bytes = read_jar_entry(&source.outer, &source.chain[0])?;
    for nested in &source.chain[1..] {
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).ok()?;
        let mut nested_entry = archive.by_name(nested).ok()?;
        let mut next = Vec::new();
        nested_entry.read_to_end(&mut next).ok()?;
        bytes = next;
    }
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).ok()?;
    read_archive_entry_recursive(&mut archive, entry, 0)
}

fn read_loaded_class_bytes(code_source: &str, class_path: &str) -> Option<Vec<u8>> {
    let source = source_ref(code_source)?;
    read_source_entry(&source, class_path)
}

fn is_nested_jar_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("meta-inf/") && lower.ends_with(".jar")
}

fn jar_contains_entry(path: &Path, entry: &str) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(mut archive) = zip::ZipArchive::new(file) else {
        return false;
    };
    let exists = archive.by_name(entry).is_ok();
    drop(archive);
    exists
}

fn is_minecraft_jar(path: &Path) -> bool {
    is_archive(path)
        && (jar_contains_entry(path, "net/minecraft/client/main/Main.class")
            || jar_contains_entry(path, "net/minecraft/client/Minecraft.class")
            || jar_contains_entry(path, "net/minecraft/class_310.class"))
}

fn remap_hint(capture: &ProvenanceCapture) -> Option<&'static str> {
    let mut intermediary = false;
    let mut named = false;
    for class in &capture.classes {
        if class.name.starts_with("net.minecraft.class_") {
            intermediary = true;
        }
        if class.name == "net.minecraft.client.Minecraft" {
            named = true;
        }
    }
    if named {
        Some("named")
    } else if intermediary {
        Some("intermediary")
    } else {
        None
    }
}

fn collect_remapped_jars(dir: &Path, depth: usize, out: &mut Vec<(u8, PathBuf)>) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_remapped_jars(&path, depth + 1, out);
            continue;
        }
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if name.starts_with("client-") && name.ends_with(".jar") {
            out.push((0, path));
        }
    }
}

fn find_vanilla_jar(capture: &ProvenanceCapture, process: &JavaProcess) -> Option<PathBuf> {
    let hint = remap_hint(capture);
    let mut candidates: Vec<(u8, PathBuf)> = Vec::new();
    for source in &capture.sources {
        let lower = source.path.to_string_lossy().to_ascii_lowercase();
        let name = source
            .path
            .file_name()
            .map(|name| name.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if lower.contains("\\remappedjars\\") && name.starts_with("client-") {
            let score = if hint.map(|hint| name.contains(hint)).unwrap_or(false) {
                0
            } else {
                1
            };
            candidates.push((score, source.path.clone()));
        }
    }
    for class in &capture.classes {
        if class.name != "net.minecraft.client.main.Main"
            && class.name != "net.minecraft.client.Minecraft"
            && class.name != "net.minecraft.class_310"
        {
            continue;
        }
        let Some(path) = source_path(&class.code_source) else {
            continue;
        };
        let lower = path.to_string_lossy().to_ascii_lowercase();
        if lower.contains("\\processedmods\\") {
            continue;
        }
        if lower.contains("\\versions\\")
            || lower.contains("\\remappedjars\\")
            || lower.contains("\\minecraft\\versions\\")
        {
            candidates.push((0, path));
        } else if lower.contains("\\libraries\\") && is_minecraft_jar(&path) {
            candidates.push((1, path));
        }
    }
    if let Some(cwd) = &process.cwd {
        for root in [Some(cwd.clone()), cwd.parent().map(Path::to_path_buf)] {
            let Some(root) = root else {
                continue;
            };
            for folder in [".fabric", ".quilt"] {
                let dir = root.join(folder).join("remappedJars");
                collect_remapped_jars(&dir, 0, &mut candidates);
            }
        }
    }
    for path in classpath_entries(process) {
        if !is_archive(&path) {
            continue;
        }
        let lower = path.to_string_lossy().to_ascii_lowercase();
        if lower.contains("\\versions\\") || lower.contains("\\remappedjars\\") {
            candidates.push((1, path));
        } else if is_minecraft_jar(&path) {
            candidates.push((3, path));
        }
    }
    let mut seen = HashSet::new();
    candidates.retain(|(_, path)| seen.insert(path_key(path)));
    candidates.sort_by_key(|(score, _)| *score);
    for (_, path) in candidates {
        if is_minecraft_jar(&path) {
            return Some(path);
        }
    }
    None
}

fn vanilla_class_names(path: &Path) -> Option<HashSet<String>> {
    let file = File::open(path).ok()?;
    let archive = zip::ZipArchive::new(file).ok()?;
    let mut names = HashSet::new();
    for name in archive.file_names() {
        if name.ends_with(".class")
            && !name.starts_with("META-INF/versions/")
            && !name.ends_with("module-info.class")
        {
            names.insert(name.to_owned());
        }
    }
    Some(names)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ModIdentity {
    id: String,
    version: String,
}

fn mod_identity(path: &Path) -> Option<ModIdentity> {
    if let Some(text) = read_jar_text(path, "fabric.mod.json") {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(id) = value.get("id").and_then(|id| id.as_str()) {
                let version = value
                    .get("version")
                    .and_then(|version| version.as_str())
                    .unwrap_or("")
                    .to_owned();
                return Some(ModIdentity {
                    id: id.to_owned(),
                    version,
                });
            }
        }
    }
    if let Some(text) = read_jar_text(path, "quilt.mod.json") {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(loader) = value.get("quilt_loader") {
                if let Some(id) = loader.get("id").and_then(|id| id.as_str()) {
                    let version = loader
                        .get("version")
                        .and_then(|version| version.as_str())
                        .unwrap_or("")
                        .to_owned();
                    return Some(ModIdentity {
                        id: id.to_owned(),
                        version,
                    });
                }
            }
        }
    }
    None
}

#[derive(Clone, Debug)]
struct OriginalCandidate {
    identity: Option<ModIdentity>,
    outer: PathBuf,
    name: String,
    nested: bool,
}

fn strip_quotes(value: &str) -> &str {
    value.trim().trim_matches('"').trim_matches('\'')
}

fn forge_identity(text: &str) -> Option<ModIdentity> {
    let mut id = None;
    let mut version = None;
    for line in text.lines() {
        let line = line.trim();
        if id.is_none() {
            if let Some(value) = line.strip_prefix("modId") {
                if let Some(value) = value.strip_prefix('=') {
                    id = Some(strip_quotes(value).to_owned());
                }
            }
        }
        if version.is_none() {
            if let Some(value) = line.strip_prefix("version") {
                if let Some(value) = value.strip_prefix('=') {
                    version = Some(strip_quotes(value).to_owned());
                }
            }
        }
    }
    id.map(|id| ModIdentity {
        id,
        version: version.unwrap_or_default(),
    })
}

fn identity_from_jar_bytes(bytes: &[u8]) -> Option<ModIdentity> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).ok()?;
    if let Some(text) = read_archive_text(&mut archive, "fabric.mod.json") {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(id) = value.get("id").and_then(|id| id.as_str()) {
                let version = value
                    .get("version")
                    .and_then(|version| version.as_str())
                    .unwrap_or("")
                    .to_owned();
                return Some(ModIdentity {
                    id: id.to_owned(),
                    version,
                });
            }
        }
    }
    if let Some(text) = read_archive_text(&mut archive, "quilt.mod.json") {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(loader) = value.get("quilt_loader") {
                if let Some(id) = loader.get("id").and_then(|id| id.as_str()) {
                    let version = loader
                        .get("version")
                        .and_then(|version| version.as_str())
                        .unwrap_or("")
                        .to_owned();
                    return Some(ModIdentity {
                        id: id.to_owned(),
                        version,
                    });
                }
            }
        }
    }
    for entry in ["META-INF/mods.toml", "META-INF/neoforge.mods.toml"] {
        if let Some(text) = read_archive_text(&mut archive, entry) {
            if let Some(identity) = forge_identity(&text) {
                return Some(identity);
            }
        }
    }
    None
}

fn add_original_candidates(
    outer: &Path,
    identity: Option<ModIdentity>,
    candidates: &mut Vec<OriginalCandidate>,
) {
    let name = outer
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    candidates.push(OriginalCandidate {
        identity,
        outer: outer.to_path_buf(),
        name,
        nested: false,
    });
    let Ok(file) = File::open(outer) else {
        return;
    };
    let Ok(mut archive) = zip::ZipArchive::new(file) else {
        return;
    };
    add_nested_original_candidates(&mut archive, outer, candidates, 0);
}

fn add_nested_original_candidates<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    outer: &Path,
    candidates: &mut Vec<OriginalCandidate>,
    depth: usize,
) {
    if depth > 3 {
        return;
    }
    let names: Vec<String> = archive
        .file_names()
        .filter(|name| is_nested_jar_entry(name))
        .map(str::to_owned)
        .collect();
    for entry_name in names {
        let Ok(mut entry) = archive.by_name(&entry_name) else {
            continue;
        };
        let mut bytes = Vec::new();
        if entry.read_to_end(&mut bytes).is_err() {
            continue;
        }
        drop(entry);
        let identity = identity_from_jar_bytes(&bytes);
        let file_name = entry_name.rsplit('/').next().unwrap_or("");
        let name = file_name
            .strip_suffix(".jar")
            .or_else(|| file_name.strip_suffix(".JAR"))
            .unwrap_or(file_name)
            .to_ascii_lowercase();
        candidates.push(OriginalCandidate {
            identity,
            outer: outer.to_path_buf(),
            name,
            nested: true,
        });
        if depth < 3 {
            if let Ok(mut nested) = zip::ZipArchive::new(std::io::Cursor::new(bytes)) {
                add_nested_original_candidates(&mut nested, outer, candidates, depth + 1);
            }
        }
    }
}

fn find_original_candidate<'a>(
    candidates: &'a [OriginalCandidate],
    identity: &ModIdentity,
) -> Option<&'a OriginalCandidate> {
    let exact: Vec<&OriginalCandidate> = candidates
        .iter()
        .filter(|candidate| {
            candidate
                .identity
                .as_ref()
                .map(|candidate| {
                    candidate.id == identity.id && candidate.version == identity.version
                })
                .unwrap_or(false)
        })
        .collect();
    if let Some(candidate) = exact.iter().copied().find(|candidate| !candidate.nested) {
        return Some(candidate);
    }
    if !exact.is_empty() {
        let outer = &exact[0].outer;
        if exact.iter().all(|candidate| same_path(&candidate.outer, outer)) {
            return Some(exact[0]);
        }
    }
    let by_id: Vec<&OriginalCandidate> = candidates
        .iter()
        .filter(|candidate| {
            candidate
                .identity
                .as_ref()
                .map(|candidate| candidate.id == identity.id)
                .unwrap_or(false)
        })
        .collect();
    if let Some(candidate) = by_id.iter().copied().find(|candidate| !candidate.nested) {
        return Some(candidate);
    }
    if !by_id.is_empty() {
        let outer = &by_id[0].outer;
        if by_id.iter().all(|candidate| same_path(&candidate.outer, outer)) {
            return Some(by_id[0]);
        }
    }
    None
}

fn find_original_by_name_candidate<'a>(
    candidates: &'a [OriginalCandidate],
    processed: &Path,
) -> Option<&'a OriginalCandidate> {
    let stem = processed
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if stem.is_empty() {
        return None;
    }
    let matches: Vec<&OriginalCandidate> = candidates
        .iter()
        .filter(|candidate| {
            !candidate.name.is_empty()
                && (stem == candidate.name
                    || stem.starts_with(&(candidate.name.clone() + "-"))
                    || stem.starts_with(&(candidate.name.clone() + ".")))
        })
        .collect();
    if matches.len() == 1 {
        return Some(matches[0]);
    }
    if matches.is_empty() {
        return None;
    }
    let longest = matches
        .iter()
        .map(|candidate| candidate.name.len())
        .max()
        .unwrap_or(0);
    let longest: Vec<&OriginalCandidate> = matches
        .iter()
        .copied()
        .filter(|candidate| candidate.name.len() == longest)
        .collect();
    if longest.len() == 1 {
        return Some(longest[0]);
    }
    let outer = &longest[0].outer;
    if longest.iter().all(|candidate| same_path(&candidate.outer, outer)) {
        Some(longest[0])
    } else {
        None
    }
}

fn is_processed_mod_source(path: &Path) -> bool {
    let lower = path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    lower.contains("\\processedmods\\")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SourceMode {
    Originals,
    Loaded,
}

#[derive(Clone, Debug)]
struct SourceEntry {
    path: PathBuf,
    is_mod: bool,
    verify: PathBuf,
}

struct SourceCatalog {
    entries: Vec<SourceEntry>,
    by_path: HashMap<String, usize>,
    processed_origins: HashMap<String, PathBuf>,
}

impl SourceCatalog {
    fn build(
        process: &JavaProcess,
        capture: &ProvenanceCapture,
        vanilla: Option<&Path>,
        mode: SourceMode,
    ) -> Self {
        let mut catalog = Self {
            entries: Vec::new(),
            by_path: HashMap::new(),
            processed_origins: HashMap::new(),
        };
        let mut originals: Vec<(PathBuf, Option<ModIdentity>)> = Vec::new();
        if let Some(mods) = find_mods_dir(process) {
            let (jars, _) = collect_enabled_mod_jars(&mods);
            for jar in jars {
                if vanilla
                    .map(|vanilla| same_path(vanilla, &jar))
                    .unwrap_or(false)
                    || !is_archive(&jar)
                {
                    continue;
                }
                let identity = mod_identity(&jar);
                originals.push((jar, identity));
            }
        }
        let mut candidates: Vec<OriginalCandidate> = Vec::new();
        for (jar, identity) in &originals {
            add_original_candidates(jar, identity.clone(), &mut candidates);
        }
        let mut processed: Vec<(PathBuf, Option<(PathBuf, bool)>)> = Vec::new();
        for source in &capture.sources {
            if !is_processed_mod_source(&source.path) || !is_archive(&source.path) {
                continue;
            }
            let mapped = mod_identity(&source.path)
                .and_then(|identity| {
                    find_original_candidate(&candidates, &identity)
                        .map(|candidate| (candidate.outer.clone(), candidate.nested))
                })
                .or_else(|| {
                    find_original_by_name_candidate(&candidates, &source.path)
                        .map(|candidate| (candidate.outer.clone(), candidate.nested))
                });
            processed.push((source.path.clone(), mapped));
        }
        let replaced_originals: HashSet<String> = processed
            .iter()
            .filter_map(|(_, mapped)| {
                mapped
                    .as_ref()
                    .filter(|(_, nested)| !*nested)
                    .map(|(outer, _)| path_key(outer))
            })
            .collect();
        for (jar, _) in &originals {
            if mode == SourceMode::Loaded && replaced_originals.contains(&path_key(jar)) {
                continue;
            }
            catalog.add_entry(jar, true, jar, vanilla);
        }
        for (path, mapped) in &processed {
            if let Some((original, _)) = mapped {
                catalog
                    .processed_origins
                    .insert(path_key(path), original.clone());
            }
            if mode == SourceMode::Originals && mapped.is_some() {
                continue;
            }
            let verify = mapped
                .as_ref()
                .map(|(outer, _)| outer.as_path())
                .unwrap_or(path);
            catalog.add_entry(path, true, verify, vanilla);
        }
        for source in &capture.sources {
            if is_processed_mod_source(&source.path)
                || is_own_agent(&source.path)
                || !is_archive(&source.path)
            {
                continue;
            }
            if vanilla
                .map(|vanilla| same_path(vanilla, &source.path))
                .unwrap_or(false)
            {
                continue;
            }
            let is_mod = is_mod_source(&source.path);
            catalog.add_entry(&source.path, is_mod, &source.path, vanilla);
        }
        catalog
    }

    fn add_entry(
        &mut self,
        path: &Path,
        is_mod: bool,
        verify: &Path,
        vanilla: Option<&Path>,
    ) {
        if vanilla
            .map(|vanilla| same_path(vanilla, path))
            .unwrap_or(false)
            || !is_archive(path)
        {
            return;
        }
        let key = path_key(path);
        if self.by_path.contains_key(&key) {
            return;
        }
        let index = self.entries.len();
        self.entries.push(SourceEntry {
            path: path.to_path_buf(),
            is_mod,
            verify: verify.to_path_buf(),
        });
        self.by_path.insert(key, index);
    }

    fn status(
        &self,
        path: &Path,
        cache: &mut SourceStatusCache,
        db: Option<&SignatureDb>,
        online: &mut OnlineValidator,
    ) -> SourceStatus {
        if let Some(index) = self.by_path.get(&path_key(path)) {
            let entry = &self.entries[*index];
            cache.status(&entry.verify, entry.is_mod, db, online)
        } else {
            cache.status(path, is_mod_source(path), db, online)
        }
    }

    fn origin_for(&self, path: &Path) -> Option<PathBuf> {
        self.processed_origins.get(&path_key(path)).cloned()
    }
}

struct ClassIndex {
    by_class: HashMap<String, Vec<usize>>,
}

impl ClassIndex {
    fn build(catalog: &SourceCatalog) -> Self {
        let mut index = Self {
            by_class: HashMap::new(),
        };
        for (source_index, entry) in catalog.entries.iter().enumerate() {
            let Ok(file) = File::open(&entry.path) else {
                continue;
            };
            let Ok(mut archive) = zip::ZipArchive::new(file) else {
                continue;
            };
            index.add_archive(&mut archive, source_index, 0);
        }
        index
    }

    fn add_archive<R: Read + std::io::Seek>(
        &mut self,
        archive: &mut zip::ZipArchive<R>,
        source_index: usize,
        depth: usize,
    ) {
        if depth > 3 {
            return;
        }
        let names: Vec<String> = archive.file_names().map(str::to_owned).collect();
        let mut nested = Vec::new();
        for name in &names {
            if name.ends_with(".class")
                && !name.starts_with("META-INF/versions/")
                && !name.ends_with("module-info.class")
            {
                let sources = self.by_class.entry(name.clone()).or_default();
                if !sources.contains(&source_index) {
                    sources.push(source_index);
                }
            } else if is_nested_jar_entry(name) {
                nested.push(name.clone());
            }
        }
        for name in nested {
            let Ok(mut nested_entry) = archive.by_name(&name) else {
                continue;
            };
            let mut nested_bytes = Vec::new();
            if nested_entry.read_to_end(&mut nested_bytes).is_err() {
                continue;
            }
            drop(nested_entry);
            let Ok(mut nested_archive) = zip::ZipArchive::new(std::io::Cursor::new(nested_bytes))
            else {
                continue;
            };
            self.add_archive(&mut nested_archive, source_index, depth + 1);
        }
    }
}

fn scan_class_matching(
    process: &JavaProcess,
    loaded_sources: Option<&Result<ProvenanceCapture, String>>,
    db: Option<&SignatureDb>,
    findings: &mut Vec<Finding>,
    online: &mut OnlineValidator,
    mut progress: impl FnMut(f32),
) {
    let capture = match loaded_sources {
        Some(Ok(capture)) => capture,
        Some(Err(error)) => {
            findings.push(Finding::new(
                Category::ClassMatching,
                Severity::Warn,
                "Class matching unavailable",
                format!("The classloader agent could not read loaded classes: {error}"),
            ));
            progress(1.0);
            return;
        }
        None => {
            progress(1.0);
            return;
        }
    };
    let Some(vanilla) = find_vanilla_jar(capture, process) else {
        findings.push(Finding::new(
            Category::ClassMatching,
            Severity::Warn,
            "Vanilla client jar not found",
            "Class matching needs the Minecraft jar that the game loaded.",
        ));
        progress(1.0);
        return;
    };
    let Some(vanilla_classes) = vanilla_class_names(&vanilla) else {
        findings.push(Finding::new(
            Category::ClassMatching,
            Severity::Warn,
            "Vanilla client jar could not be read",
            vanilla.to_string_lossy(),
        ));
        progress(1.0);
        return;
    };
    progress(0.08);
    let catalog = SourceCatalog::build(process, capture, Some(&vanilla), SourceMode::Originals);
    let index = ClassIndex::build(&catalog);
    progress(0.16);
    let mut cache = SourceStatusCache::new();
    let mut vanilla_ok = 0usize;
    let mut vanilla_replaced = 0usize;
    let mut matched_verified = 0usize;
    let mut matched_unverified = 0usize;
    let mut unmatched = 0usize;
    let mut skipped = 0usize;
    let mut shown_vanilla = 0usize;
    let mut shown_unverified = 0usize;
    let mut shown_unmatched = 0usize;
    let total = capture.classes.len().max(1);

    for (number, class) in capture.classes.iter().enumerate() {
        let fraction = 0.16 + 0.84 * (number + 1) as f32 / total as f32;
        if class.hidden
            || class.synthetic
            || class.anonymous
            || class.proxy
            || class.name.starts_with('[')
            || is_jdk_class(&class.name)
            || (class.code_source == "NONE" && class.name.contains("$Anonymous$"))
        {
            skipped += 1;
            progress(fraction);
            continue;
        }
        let class_path = format!("{}.class", class.name.replace('.', "/"));
        let loaded_source = source_path(&class.code_source);
        let origin = loaded_source
            .as_ref()
            .and_then(|path| catalog.origin_for(path));
        if vanilla_classes.contains(&class_path) {
            let from_vanilla = loaded_source
                .as_ref()
                .map(|path| same_path(path, &vanilla))
                .unwrap_or(false);
            if from_vanilla {
                vanilla_ok += 1;
                progress(fraction);
                continue;
            }
            let source_bytes = read_loaded_class_bytes(&class.code_source, &class_path);
            let vanilla_bytes = read_jar_entry(&vanilla, &class_path);
            if source_bytes.is_some() && source_bytes == vanilla_bytes {
                vanilla_ok += 1;
            } else {
                vanilla_replaced += 1;
                if shown_vanilla < 500 {
                    shown_vanilla += 1;
                    let detail = format!(
                        "{} · loader: {} · expected vanilla jar: {}",
                        class.code_source,
                        class.loader,
                        vanilla.display()
                    );
                    findings.push(Finding::new(
                        Category::ClassMatching,
                        Severity::Critical,
                        format!("Vanilla class replaced: {}", class.name),
                        detail,
                    ));
                }
            }
            progress(fraction);
            continue;
        }

        let matches = index.by_class.get(&class_path);
        let mut accepted = false;
        let mut saw_candidate = false;
        let mut bad = false;
        let mut labels: Vec<String> = Vec::new();
        let mut loaded_bytes_checked = false;
        let mut loaded_bytes: Option<Vec<u8>> = None;
        if let Some(matches) = matches {
            for source_index in matches {
                let entry = &catalog.entries[*source_index];
                let status = catalog.status(&entry.path, &mut cache, db, online);
                let family = loaded_source
                    .as_ref()
                    .map(|loaded| {
                        same_path(loaded, &entry.path)
                            || origin
                                .as_ref()
                                .map(|origin| same_path(origin, &entry.path))
                                .unwrap_or(false)
                    })
                    .unwrap_or(false);
                let content_match = if family {
                    true
                } else {
                    if !loaded_bytes_checked {
                        loaded_bytes = read_loaded_class_bytes(&class.code_source, &class_path);
                        loaded_bytes_checked = true;
                    }
                    match (
                        &loaded_bytes,
                        read_jar_entry_recursive(&entry.path, &class_path),
                    ) {
                        (Some(loaded), Some(candidate)) => loaded == &candidate,
                        _ => false,
                    }
                };
                saw_candidate = true;
                if !labels.iter().any(|label| label == &status.label) {
                    labels.push(status.label.clone());
                }
                if status.trust == Trust::Bad {
                    bad = true;
                }
                if status.trust.acceptable() && (family || content_match) {
                    accepted = true;
                }
            }
        }
        if !accepted && !saw_candidate {
            let status = if let Some(origin) = origin.as_ref() {
                Some(catalog.status(origin, &mut cache, db, online))
            } else if let Some(loaded) = loaded_source.as_ref() {
                Some(catalog.status(loaded, &mut cache, db, online))
            } else {
                None
            };
            if let Some(status) = status.as_ref() {
                if status.trust.acceptable() {
                    accepted = true;
                }
                if !labels.iter().any(|label| label == &status.label) {
                    labels.push(status.label.clone());
                }
                if status.trust == Trust::Bad {
                    bad = true;
                }
            }
        }
        if accepted {
            matched_verified += 1;
        } else if saw_candidate || origin.is_some() {
            matched_unverified += 1;
            if shown_unverified < 5000 {
                shown_unverified += 1;
                findings.push(Finding::new(
                    Category::ClassMatching,
                    if bad {
                        Severity::Critical
                    } else {
                        Severity::Warn
                    },
                    format!("Class from unverified source: {}", class.name),
                    format!(
                        "{} · loaded from: {}",
                        labels.join(" · "),
                        class.code_source
                    ),
                ));
            }
        } else if loaded_source
            .as_ref()
            .map(|path| is_archive(path) || is_mod_source(path))
            .unwrap_or(false)
        {
            matched_unverified += 1;
            if shown_unverified < 60 {
                shown_unverified += 1;
                findings.push(Finding::new(
                    Category::ClassMatching,
                    if bad {
                        Severity::Critical
                    } else {
                        Severity::Warn
                    },
                    format!("Class from unverified source: {}", class.name),
                    format!(
                        "{} · loaded from: {}",
                        if labels.is_empty() {
                            "source not verified".to_owned()
                        } else {
                            labels.join(" · ")
                        },
                        class.code_source
                    ),
                ));
            }
        } else {
            unmatched += 1;
            if shown_unmatched < 500 {
                shown_unmatched += 1;
                findings.push(Finding::new(
                    Category::ClassMatching,
                    Severity::Critical,
                    format!("Unmatched class: {}", class.name),
                    format!("{} · loader: {}", class.code_source, class.loader),
                ));
            }
        }
        progress(fraction);
    }

    findings.push(Finding::new(
        Category::ClassMatching,
        Severity::Info,
        "Class matching complete",
        format!(
            "{} loaded classes · {} vanilla · {} replaced · {} verified · {} unverified · {} unmatched · {} skipped · {} sources",
            capture.classes.len(),
            vanilla_ok,
            vanilla_replaced,
            matched_verified,
            matched_unverified,
            unmatched,
            skipped,
            catalog.entries.len()
        ),
    ));
    progress(1.0);
}

fn contains_byte_pattern(haystack: &[u8], needle: &str) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
}

fn suspicious_bytecode_labels(bytes: &[u8]) -> Vec<&'static str> {
    let mut labels = Vec::new();
    let instrumentation = contains_byte_pattern(bytes, "java/lang/instrument/Instrumentation");
    let transformer = contains_byte_pattern(bytes, "java/lang/instrument/ClassFileTransformer");
    if instrumentation || transformer {
        labels.push("instrumentation API");
    }
    if contains_byte_pattern(bytes, "retransformClasses")
        || contains_byte_pattern(bytes, "redefineClasses")
    {
        labels.push("runtime retransformation");
    }
    if instrumentation && contains_byte_pattern(bytes, "addTransformer") {
        labels.push("class transformer registration");
    }
    if contains_byte_pattern(bytes, "java/lang/invoke/MethodHandles$Lookup")
        && (contains_byte_pattern(bytes, "defineClass")
            || contains_byte_pattern(bytes, "defineHiddenClass"))
    {
        labels.push("hidden class definition");
    } else if contains_byte_pattern(bytes, "java/lang/ClassLoader")
        && contains_byte_pattern(bytes, "defineClass")
    {
        labels.push("dynamic class definition");
    }
    if contains_byte_pattern(bytes, "sun/misc/Unsafe")
        || contains_byte_pattern(bytes, "jdk/internal/misc/Unsafe")
    {
        labels.push("Unsafe API");
    }
    if (contains_byte_pattern(bytes, "com/sun/tools/attach/VirtualMachine")
        || contains_byte_pattern(bytes, "jdk/attach"))
        && contains_byte_pattern(bytes, "loadAgent")
    {
        labels.push("dynamic agent loading");
    }
    labels
}

fn is_known_class_loader(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "bootstrap"
        || lower.contains("classloaders$appclassloader")
        || lower.contains("classloaders$platformclassloader")
        || lower.contains("knotclassloader")
        || lower.contains("quiltclassloader")
        || lower.contains("moduleclassloader")
        || lower.contains("fmlclassloader")
        || lower.contains("transformingclassloader")
        || lower.contains("launchclassloader")
        || lower.contains("java.net.urlclassloader")
}

fn scan_bytecode_heuristics(
    process: &JavaProcess,
    loaded_sources: Option<&Result<ProvenanceCapture, String>>,
    db: Option<&SignatureDb>,
    findings: &mut Vec<Finding>,
    online: &mut OnlineValidator,
    mut progress: impl FnMut(f32),
) {
    let capture = match loaded_sources {
        Some(Ok(capture)) => capture,
        Some(Err(error)) => {
            findings.push(Finding::new(
                Category::Bytecode,
                Severity::Warn,
                "Bytecode heuristics unavailable",
                format!("The classloader agent could not read loaded classes: {error}"),
            ));
            progress(1.0);
            return;
        }
        None => {
            progress(1.0);
            return;
        }
    };
    let vanilla = find_vanilla_jar(capture, process);
    let catalog = SourceCatalog::build(process, capture, vanilla.as_deref(), SourceMode::Originals);
    progress(0.05);
    let mut cache = SourceStatusCache::new();
    let mut verified = 0usize;
    let mut unverified = 0usize;
    let mut flagged = 0usize;
    let mut skipped = 0usize;
    let mut shown = 0usize;
    let total = capture.classes.len().max(1);

    for (number, class) in capture.classes.iter().enumerate() {
        let fraction = 0.05 + 0.95 * (number + 1) as f32 / total as f32;
        if class.hidden
            || class.synthetic
            || class.anonymous
            || class.proxy
            || class.name.starts_with('[')
            || is_jdk_class(&class.name)
            || class.code_source == "NONE"
            || class.code_source == "ERROR"
        {
            skipped += 1;
            progress(fraction);
            continue;
        }
        let class_path = format!("{}.class", class.name.replace('.', "/"));
        let loaded_source = source_path(&class.code_source);
        if loaded_source
            .as_ref()
            .map(|path| {
                vanilla
                    .as_ref()
                    .map(|vanilla| same_path(path, vanilla))
                    .unwrap_or(false)
            })
            .unwrap_or(false)
        {
            skipped += 1;
            progress(fraction);
            continue;
        }
        let origin = loaded_source
            .as_ref()
            .and_then(|path| catalog.origin_for(path));
        let status = if let Some(path) = origin.as_deref().or(loaded_source.as_deref()) {
            Some(catalog.status(path, &mut cache, db, online))
        } else {
            None
        };
        if status
            .as_ref()
            .map(|status| status.trust.acceptable())
            .unwrap_or(false)
        {
            verified += 1;
            progress(fraction);
            continue;
        }
        unverified += 1;
        let bytes = read_loaded_class_bytes(&class.code_source, &class_path);
        let mut labels = bytes
            .as_deref()
            .map(suspicious_bytecode_labels)
            .unwrap_or_default();
        if !is_known_class_loader(&class.loader) && !labels.contains(&"custom classloader") {
            labels.push("custom classloader");
        }
        if labels.is_empty() {
            progress(fraction);
            continue;
        }
        flagged += 1;
        if shown < 100 {
            shown += 1;
            let severity = if labels.iter().any(|label| {
                matches!(
                    *label,
                    "runtime retransformation"
                        | "dynamic agent loading"
                        | "hidden class definition"
                        | "class transformer registration"
                )
            }) {
                Severity::Critical
            } else {
                Severity::Warn
            };
            let status_label = status
                .as_ref()
                .map(|status| status.label.as_str())
                .unwrap_or("no code source");
            findings.push(Finding::new(
                Category::Bytecode,
                severity,
                format!("Suspicious bytecode in unverified class: {}", class.name),
                format!(
                    "{} · {} · loader: {} · loaded from: {}",
                    labels.join(" · "),
                    status_label,
                    class.loader,
                    class.code_source
                ),
            ));
        }
        progress(fraction);
    }
    findings.push(Finding::new(
        Category::Bytecode,
        Severity::Info,
        "Bytecode heuristics complete",
        format!(
            "{} loaded classes · {} verified · {} unverified · {} flagged · {} skipped",
            capture.classes.len(),
            verified,
            unverified,
            flagged,
            skipped
        ),
    ));
    progress(1.0);
}

fn runtime_thread_role(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.contains("render") {
        "render"
    } else if lower.contains("netty") || lower.contains("io") {
        "network"
    } else if lower.contains("server") {
        "server"
    } else if lower.contains("main") || lower.contains("client") {
        "game"
    } else if lower.contains("worker") || lower.contains("pool") || lower.contains("forkjoin") {
        "worker"
    } else {
        "other"
    }
}

fn runtime_method_role(method: &str) -> Option<&'static str> {
    let lower = method.to_ascii_lowercase();
    if lower.contains("attack") {
        Some("attack")
    } else if lower.contains("interact") || lower.contains("useitem") || lower.contains("use_item") {
        Some("interaction")
    } else if lower.contains("sendpacket") || lower.contains("packet") {
        Some("network")
    } else if lower.contains("render") || lower.contains("draw") {
        Some("render")
    } else if lower.contains("input") || lower.contains("keypressed") || lower.contains("mouse") {
        Some("input")
    } else if lower.contains("tick") || lower.contains("update") {
        Some("tick")
    } else {
        None
    }
}

fn generated_class_name(name: &str) -> bool {
    name.contains("$Lambda$")
        || name.contains("$Proxy")
        || name.starts_with("com.sun.proxy.")
        || name.starts_with("jdk.proxy")
}

fn short_class_name(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn class_source_hash(class: &crate::provenance::LoadedClass) -> Option<(String, u64)> {
    let class_path = format!("{}.class", class.name.replace('.', "/"));
    let bytes = read_loaded_class_bytes(&class.code_source, &class_path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    Some((hex_bytes(digest.as_slice()), bytes.len() as u64))
}

fn scan_runtime_attribution(
    process: &JavaProcess,
    loaded_sources: Option<&Result<ProvenanceCapture, String>>,
    db: Option<&SignatureDb>,
    findings: &mut Vec<Finding>,
    online: &mut OnlineValidator,
    mut progress: impl FnMut(f32),
) {
    let capture = match loaded_sources {
        Some(Ok(capture)) => capture,
        Some(Err(error)) => {
            findings.push(Finding::new(
                Category::Runtime,
                Severity::Warn,
                "Runtime attribution unavailable",
                format!("The classloader agent could not read runtime stacks: {error}"),
            ));
            progress(1.0);
            return;
        }
        None => {
            progress(1.0);
            return;
        }
    };
    if capture.samples.is_empty() {
        findings.push(Finding::new(
            Category::Runtime,
            Severity::Warn,
            "Runtime attribution returned no samples",
            "The agent did not capture any Java stack samples.",
        ));
        progress(1.0);
        return;
    }
    let vanilla = find_vanilla_jar(capture, process);
    let catalog = SourceCatalog::build(process, capture, vanilla.as_deref(), SourceMode::Originals);
    let mut cache = SourceStatusCache::new();
    let class_map: HashMap<&str, &crate::provenance::LoadedClass> = capture
        .classes
        .iter()
        .map(|class| (class.name.as_str(), class))
        .collect();
    let mut class_status: HashMap<String, Option<SourceStatus>> = HashMap::new();
    let mut source_hashes: HashMap<String, Option<(String, u64)>> = HashMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut frames = 0usize;
    let mut verified = 0usize;
    let mut unverified = 0usize;
    let mut flagged = 0usize;
    let mut skipped = 0usize;
    let mut shown = 0usize;

    for sample in &capture.samples {
        for (index, frame) in sample.frames.iter().enumerate() {
            frames += 1;
            if frame.class_name.starts_with('[') || is_jdk_class(&frame.class_name) {
                skipped += 1;
                continue;
            }
            let class = class_map.get(frame.class_name.as_str()).copied();
            let status = if let Some(cached) = class_status.get(&frame.class_name) {
                cached.clone()
            } else {
                let value = if let Some(class) = class {
                    let loaded_source = source_path(&class.code_source);
                    let origin = loaded_source
                        .as_ref()
                        .and_then(|path| catalog.origin_for(path));
                    let target = origin.as_deref().or(loaded_source.as_deref());
                    target.map(|path| catalog.status(path, &mut cache, db, online))
                } else {
                    None
                };
                class_status.insert(frame.class_name.clone(), value.clone());
                value
            };
            if let Some(class) = class {
                if source_path(&class.code_source)
                    .as_ref()
                    .map(|path| {
                        vanilla
                            .as_ref()
                            .map(|vanilla| same_path(path, vanilla))
                            .unwrap_or(false)
                    })
                    .unwrap_or(false)
                {
                    verified += 1;
                    continue;
                }
            }
            if status
                .as_ref()
                .map(|status| status.trust.acceptable())
                .unwrap_or(false)
            {
                verified += 1;
                continue;
            }
            if class.is_none() && generated_class_name(&frame.class_name) {
                skipped += 1;
                continue;
            }
            let thread_role = runtime_thread_role(&sample.thread);
            let method_role = runtime_method_role(&frame.method);
            let interesting = method_role.is_some()
                || matches!(thread_role, "render" | "network" | "game" | "server");
            if !interesting {
                skipped += 1;
                continue;
            }
            unverified += 1;
            let key = format!(
                "{}|{}|{}|{}",
                sample.thread, frame.class_name, frame.method, thread_role
            );
            if !seen.insert(key) {
                continue;
            }
            flagged += 1;
            if shown >= 100 {
                continue;
            }
            shown += 1;
            let source_hash = if let Some(class) = class {
                if let Some(cached) = source_hashes.get(&frame.class_name) {
                    cached.clone()
                } else {
                    let value = class_source_hash(class);
                    source_hashes.insert(frame.class_name.clone(), value.clone());
                    value
                }
            } else {
                None
            };
            let runtime = capture.runtime_bytes.get(&frame.class_name);
            let bytecode = match (runtime, source_hash) {
                (Some(runtime), Some((source, _))) if runtime.hash != source => format!(
                    "runtime bytecode differs from source ({} bytes)",
                    runtime.length
                ),
                (Some(runtime), Some(_)) => {
                    format!("runtime bytecode matches source ({} bytes)", runtime.length)
                }
                (Some(runtime), None) => {
                    format!("runtime bytecode captured ({} bytes)", runtime.length)
                }
                (None, Some((source, length))) => {
                    format!("source bytecode {} ({} bytes)", &source[..12.min(source.len())], length)
                }
                (None, None) => "bytecode not captured".to_owned(),
            };
            let start = index.saturating_sub(2);
            let end = (index + 3).min(sample.frames.len());
            let stack = sample.frames[start..end]
                .iter()
                .map(|frame| format!("{}.{}", short_class_name(&frame.class_name), frame.method))
                .collect::<Vec<_>>()
                .join(" -> ");
            let status_label = status
                .as_ref()
                .map(|status| status.label.as_str())
                .unwrap_or("unattributed");
            let code_source = class
                .map(|class| class.code_source.as_str())
                .unwrap_or("NONE");
            let loader = class.map(|class| class.loader.as_str()).unwrap_or("unknown");
            let location = if frame.file.is_empty() {
                "unknown".to_owned()
            } else {
                format!("{}:{}", frame.file, frame.line)
            };
            let severity = if method_role.is_some()
                || matches!(thread_role, "render" | "network")
            {
                Severity::Critical
            } else {
                Severity::Warn
            };
            findings.push(Finding::new(
                Category::Runtime,
                severity,
                format!(
                    "Unverified runtime frame: {}.{}",
                    frame.class_name, frame.method
                ),
                format!(
                    "thread: {} · role: {} · method: {} · at {} · {} · loader: {} · loaded from: {} · {} · stack: {}",
                    sample.thread,
                    thread_role,
                    method_role.unwrap_or("none"),
                    location,
                    status_label,
                    loader,
                    code_source,
                    bytecode,
                    stack
                ),
            ));
        }
    }
    findings.push(Finding::new(
        Category::Runtime,
        Severity::Info,
        "Runtime attribution complete",
        format!(
            "{} stack sample(s) · {} frame(s) · {} verified · {} unverified · {} flagged · {} skipped",
            capture.samples.len(),
            frames,
            verified,
            unverified,
            flagged,
            skipped
        ),
    ));
    progress(1.0);
}

fn is_refmap_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains(".refmap.") || lower.ends_with(".refmap.json")
}

fn strip_json_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    let mut escape = false;
    let mut line_comment = false;
    let mut block_comment = false;
    while let Some(c) = chars.next() {
        if line_comment {
            if c == '\n' {
                line_comment = false;
                out.push('\n');
            }
            continue;
        }
        if block_comment {
            if c == '*' && chars.peek() == Some(&'/') {
                chars.next();
                block_comment = false;
            }
            continue;
        }
        if in_string {
            out.push(c);
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
            continue;
        }
        if c == '/' {
            if chars.peek() == Some(&'/') {
                chars.next();
                line_comment = true;
                continue;
            }
            if chars.peek() == Some(&'*') {
                chars.next();
                block_comment = true;
                continue;
            }
        }
        out.push(c);
    }
    strip_trailing_commas(&out)
}

fn strip_trailing_commas(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut in_string = false;
    let mut escape = false;
    let mut index = 0usize;
    while index < chars.len() {
        let c = chars[index];
        if in_string {
            out.push(c);
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
            index += 1;
            continue;
        }
        if c == ',' {
            let mut next = index + 1;
            while next < chars.len() && chars[next].is_whitespace() {
                next += 1;
            }
            if next < chars.len() && (chars[next] == '}' || chars[next] == ']') {
                index += 1;
                continue;
            }
        }
        out.push(c);
        index += 1;
    }
    out
}

fn parse_mixin_json(text: &str) -> Option<serde_json::Value> {
    serde_json::from_str(text)
        .ok()
        .or_else(|| serde_json::from_str(&strip_json_comments(text)).ok())
}

fn add_mixin_config_name(configs: &mut HashSet<String>, name: &str) {
    let name = name.trim().replace('\\', "/");
    let name = name.trim_start_matches('/').to_owned();
    if !name.is_empty() {
        configs.insert(name);
    }
}

fn collect_mod_mixin_configs(value: &serde_json::Value, configs: &mut HashSet<String>) {
    if let Some(array) = value.get("mixins").and_then(|mixins| mixins.as_array()) {
        for entry in array {
            if let Some(name) = entry.as_str() {
                add_mixin_config_name(configs, name);
            } else if let Some(name) = entry.get("config").and_then(|name| name.as_str()) {
                add_mixin_config_name(configs, name);
            }
        }
    }
    if let Some(loader) = value.get("quilt_loader") {
        if let Some(array) = loader.get("mixins").and_then(|mixins| mixins.as_array()) {
            for entry in array {
                if let Some(name) = entry.as_str() {
                    add_mixin_config_name(configs, name);
                } else if let Some(name) = entry.get("config").and_then(|name| name.as_str()) {
                    add_mixin_config_name(configs, name);
                }
            }
        }
    }
}

fn mixin_config_names<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
) -> Vec<String> {
    let names: Vec<String> = archive.file_names().map(str::to_owned).collect();
    let mut configs: HashSet<String> = HashSet::new();
    for name in &names {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".json")
            && !lower.ends_with("fabric.mod.json")
            && !lower.ends_with("quilt.mod.json")
            && !is_refmap_name(name)
            && lower
                .rsplit('/')
                .next()
                .map(|file_name| file_name.contains("mixin"))
                .unwrap_or(false)
        {
            configs.insert(name.clone());
        }
    }
    for metadata in ["fabric.mod.json", "quilt.mod.json"] {
        if let Some(name) = names
            .iter()
            .find(|name| name.eq_ignore_ascii_case(metadata))
        {
            if let Some(text) = read_archive_text(archive, name) {
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                    collect_mod_mixin_configs(&value, &mut configs);
                }
            }
        }
    }
    if let Some(name) = names
        .iter()
        .find(|name| name.eq_ignore_ascii_case("META-INF/MANIFEST.MF"))
    {
        if let Some(text) = read_archive_text(archive, name) {
            for line in text.lines() {
                if let Some((key, value)) = line.split_once(':') {
                    if key.trim().eq_ignore_ascii_case("MixinConfigs") {
                        for part in value.split(',') {
                            add_mixin_config_name(&mut configs, part);
                        }
                    }
                }
            }
        }
    }
    let mut out: Vec<String> = configs
        .into_iter()
        .filter(|name| !is_refmap_name(name))
        .collect();
    out.sort();
    out
}

struct MixinScanState {
    configs: usize,
    mixins: usize,
    verified: usize,
    unverified: usize,
    bad: usize,
    errors: usize,
    seen_configs: HashSet<String>,
    seen_mixins: HashSet<String>,
}

impl MixinScanState {
    fn new() -> Self {
        Self {
            configs: 0,
            mixins: 0,
            verified: 0,
            unverified: 0,
            bad: 0,
            errors: 0,
            seen_configs: HashSet::new(),
            seen_mixins: HashSet::new(),
        }
    }
}

fn scan_mixin_archive<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    source_status: &SourceStatus,
    verify_key: &str,
    display: &str,
    depth: usize,
    findings: &mut Vec<Finding>,
    state: &mut MixinScanState,
) {
    if depth > 3 {
        return;
    }
    let config_names = mixin_config_names(archive);
    for config_name in config_names {
        if is_refmap_name(&config_name) {
            continue;
        }
        let text = match read_archive_text(archive, &config_name) {
            Some(text) => text,
            None => {
                state.errors += 1;
                continue;
            }
        };
        let value: serde_json::Value = match parse_mixin_json(&text) {
            Some(value) => value,
            None => {
                state.errors += 1;
                continue;
            }
        };
        let config_key = format!("{verify_key}|{config_name}");
        if !state.seen_configs.insert(config_key) {
            continue;
        }
        state.configs += 1;
        let package = value
            .get("package")
            .and_then(|package| package.as_str())
            .unwrap_or("");
        let mut entries: HashSet<String> = HashSet::new();
        for key in ["mixins", "client", "server"] {
            if let Some(array) = value.get(key).and_then(|array| array.as_array()) {
                for item in array {
                    if let Some(item) = item.as_str() {
                        entries.insert(item.to_owned());
                    }
                }
            }
        }
        for mixin in entries {
            let full = if mixin.contains('.') || package.is_empty() {
                mixin
            } else {
                format!("{package}.{mixin}")
            };
            let mixin_key = format!("{verify_key}|{config_name}|{full}");
            if !state.seen_mixins.insert(mixin_key) {
                continue;
            }
            state.mixins += 1;
            if source_status.trust.acceptable() {
                state.verified += 1;
            } else if source_status.trust == Trust::Bad {
                state.bad += 1;
                findings.push(Finding::new(
                    Category::Mixins,
                    Severity::Critical,
                    format!("Mixin from malicious source: {full}"),
                    format!("{config_name} · {display} · {}", source_status.label),
                ));
            } else {
                state.unverified += 1;
                findings.push(Finding::new(
                    Category::Mixins,
                    Severity::Warn,
                    format!("Unverified mixin: {full}"),
                    format!("{config_name} · {display} · {}", source_status.label),
                ));
            }
        }
    }
    let nested_names: Vec<String> = archive
        .file_names()
        .filter(|name| is_nested_jar_entry(name))
        .map(str::to_owned)
        .collect();
    for entry_name in nested_names {
        let Ok(mut nested_entry) = archive.by_name(&entry_name) else {
            continue;
        };
        let mut nested_bytes = Vec::new();
        if nested_entry.read_to_end(&mut nested_bytes).is_err() {
            continue;
        }
        drop(nested_entry);
        let Ok(mut nested) = zip::ZipArchive::new(std::io::Cursor::new(nested_bytes)) else {
            continue;
        };
        let nested_display = format!("{display}!/{entry_name}");
        scan_mixin_archive(
            &mut nested,
            source_status,
            verify_key,
            &nested_display,
            depth + 1,
            findings,
            state,
        );
    }
}

fn scan_mixins(
    process: &JavaProcess,
    loaded_sources: Option<&Result<ProvenanceCapture, String>>,
    db: Option<&SignatureDb>,
    findings: &mut Vec<Finding>,
    online: &mut OnlineValidator,
    mut progress: impl FnMut(f32),
) {
    let empty = ProvenanceCapture {
        sources: Vec::new(),
        classes: Vec::new(),
        samples: Vec::new(),
        runtime_bytes: HashMap::new(),
    };
    let capture = match loaded_sources {
        Some(Ok(capture)) => capture,
        Some(Err(error)) => {
            findings.push(Finding::new(
                Category::Mixins,
                Severity::Warn,
                "Mixin scan partially unavailable",
                format!("The classloader agent could not read loaded sources: {error}"),
            ));
            &empty
        }
        None => &empty,
    };
    let vanilla = find_vanilla_jar(capture, process);
    let catalog = SourceCatalog::build(process, capture, vanilla.as_deref(), SourceMode::Loaded);
    progress(0.05);
    let mut cache = SourceStatusCache::new();
    let mut state = MixinScanState::new();
    let total = catalog.entries.len().max(1);

    for (number, entry) in catalog.entries.iter().enumerate() {
        let Ok(file) = File::open(&entry.path) else {
            progress(0.05 + 0.9 * (number + 1) as f32 / total as f32);
            continue;
        };
        let Ok(mut archive) = zip::ZipArchive::new(file) else {
            progress(0.05 + 0.9 * (number + 1) as f32 / total as f32);
            continue;
        };
        let source_status = cache.status(&entry.verify, entry.is_mod, db, online);
        let verify_key = path_key(&entry.verify);
        let display = entry.path.to_string_lossy().into_owned();
        scan_mixin_archive(
            &mut archive,
            &source_status,
            &verify_key,
            &display,
            0,
            findings,
            &mut state,
        );
        progress(0.05 + 0.9 * (number + 1) as f32 / total as f32);
    }
    findings.push(Finding::new(
        Category::Mixins,
        Severity::Info,
        "Mixin scan complete",
        format!(
            "{} config(s) · {} mixin(s) · {} verified · {} unverified · {} malicious · {} config error(s)",
            state.configs,
            state.mixins,
            state.verified,
            state.unverified,
            state.bad,
            state.errors
        ),
    ));
    progress(1.0);
}


fn is_known_native_module(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    lower.starts_with("c:\\windows\\")
        || lower.contains("\\jdk")
        || lower.contains("\\jre")
        || lower.contains("\\java\\")
        || lower.contains("\\zulu")
        || lower.contains("\\temurin")
        || lower.contains("\\corretto")
        || lower.contains("\\graalvm")
        || lower.contains("\\meta\\natives\\")
        || lower.contains("\\natives\\")
        || lower.contains("\\lwjgl")
        || lower.contains("\\openal")
        || lower.contains("\\glfw")
        || lower.contains("\\jemalloc")
        || lower.contains("\\jna")
        || lower.contains("\\netty")
        || lower.contains("\\lz4")
        || lower.contains("\\zstd")
        || lower.contains("\\jinput")
        || lower.contains("\\discord")
        || lower.contains("\\tracy")
        || lower.contains("\\renderdoc")
}

fn scan_jvm_agents(
    process: &JavaProcess,
    loaded_sources: Option<&Result<ProvenanceCapture, String>>,
    findings: &mut Vec<Finding>,
    mut progress: impl FnMut(f32),
) {
    let mut agents: BTreeMap<String, AgentRecord> = BTreeMap::new();
    for arg in &process.args {
        let trimmed = arg.trim().trim_matches('"');
        let lower = trimmed.to_ascii_lowercase();
        let (prefix, native_agent) = if lower.starts_with("-javaagent:") {
            ("-javaagent:", false)
        } else if lower.starts_with("-agentpath:") {
            ("-agentpath:", true)
        } else if lower.starts_with("-agentlib:") {
            ("-agentlib:", true)
        } else {
            continue;
        };
        let raw = &trimmed[prefix.len()..];
        let path_part = raw.split('=').next().unwrap_or(raw).trim().trim_matches('"');
        if path_part.is_empty() {
            continue;
        }
        let path = PathBuf::from(path_part);
        if is_own_agent(&path) {
            continue;
        }
        let key = path.to_string_lossy().to_ascii_lowercase();
        agents.entry(key).or_insert_with(|| AgentRecord {
            path,
            source: "command line".to_owned(),
            manifest_class: None,
            native_agent,
        });
    }
    progress(0.1);

    match loaded_sources {
        Some(Ok(capture)) => {
            let sources = &capture.sources;
            let total = sources.len().max(1);
            for (index, source) in sources.iter().enumerate() {
                if !is_own_agent(&source.path) {
                    if let Some(class) = read_agent_manifest(&source.path) {
                        let key = source.path.to_string_lossy().to_ascii_lowercase();
                        let entry = agents.entry(key).or_insert_with(|| AgentRecord {
                            path: source.path.clone(),
                            source: "loaded jar".to_owned(),
                            manifest_class: None,
                            native_agent: false,
                        });
                        entry.manifest_class = Some(class);
                        if entry.source != "command line" {
                            entry.source = "loaded jar".to_owned();
                        }
                    }
                }
                progress(0.1 + 0.9 * (index + 1) as f32 / total as f32);
            }
        }
        Some(Err(error)) => {
            findings.push(Finding::new(
                Category::Agents,
                Severity::Warn,
                "Loaded agent JAR scan unavailable",
                format!("The classloader agent could not read loaded jar sources: {error}"),
            ));
        }
        None => {}
    }
    progress(1.0);

    let mut count = 0usize;
    for agent in agents.values() {
        let name = agent
            .path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| agent.path.to_string_lossy().into_owned());
        let known = is_known_launcher_agent(&agent.path);
        let lower = name.to_ascii_lowercase();
        let debug = lower.contains("jdwp");
        let (severity, title) = if debug {
            (Severity::Warn, "Debug JVM agent")
        } else if known {
            (
                Severity::Info,
                if agent.native_agent {
                    "Launcher native agent"
                } else {
                    "Launcher Java agent"
                },
            )
        } else {
            (
                Severity::Critical,
                if agent.native_agent {
                    "Native JVM agent"
                } else {
                    "Loaded JVM agent"
                },
            )
        };
        let mut detail = format!("{} · {}", agent.source, agent.path.display());
        if let Some(class) = &agent.manifest_class {
            detail = format!("Agent-Class: {class} · {detail}");
        }
        findings.push(Finding::new(
            Category::Agents,
            severity,
            format!("{title}: {name}"),
            detail,
        ));
        count += 1;
    }
    if count == 0 {
        findings.push(Finding::new(
            Category::Agents,
            Severity::Info,
            "No runtime JVM agents detected",
            "No command-line agents or loaded agent JARs were found.",
        ));
    } else {
        findings.push(Finding::new(
            Category::Agents,
            Severity::Info,
            format!("{count} runtime JVM agent(s) detected"),
            "Command-line agents and loaded agent JARs reviewed.",
        ));
    }
}

struct AgentRecord {
    path: PathBuf,
    source: String,
    manifest_class: Option<String>,
    native_agent: bool,
}

fn is_own_agent(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains("provenance-agent.jar") || lower.contains("kittyscanner-provenance")
}

fn is_known_launcher_agent(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    ["theseus", "modrinth", "curseforge", "prism", "multimc", "authlib-injector"]
        .iter()
        .any(|name| lower.contains(name))
}

fn read_agent_manifest(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut archive = zip::ZipArchive::new(file).ok()?;
    let mut manifest = archive.by_name("META-INF/MANIFEST.MF").ok()?;
    let mut text = String::new();
    manifest.read_to_string(&mut text).ok()?;
    let mut entries = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(' ') {
            current.push_str(rest);
        } else {
            if !current.is_empty() {
                entries.push(std::mem::take(&mut current));
            }
            current.push_str(line);
        }
    }
    if !current.is_empty() {
        entries.push(current);
    }
    for entry in entries {
        let Some((key, value)) = entry.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "agent-class" | "premain-class" | "launcher-agent-class"
        ) {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_owned());
            }
        }
    }
    None
}

fn scan_dns(db: Option<&SignatureDb>, findings: &mut Vec<Finding>) {
    let terms = db.map(|db| db.dns_terms.as_slice()).unwrap_or(&[]);
    let cache = match read_dns_cache() {
        Ok(cache) => cache,
        Err(error) => {
            findings.push(Finding::new(
                Category::Dns,
                Severity::Warn,
                "DNS cache could not be read",
                error,
            ));
            return;
        }
    };

    let mut domains = HashSet::new();
    for line in cache.text.lines() {
        if let Some(domain) = dns_domain_from_line(line, cache.plain_entries) {
            domains.insert(domain);
        }
    }

    let lower_output = cache.text.to_ascii_lowercase();
    let mut hits = 0;
    for term in terms {
        let matched_domains: Vec<&str> = domains
            .iter()
            .filter(|domain| domain.contains(term))
            .map(String::as_str)
            .collect();
        let found = !matched_domains.is_empty() || lower_output.contains(term);
        if !found {
            continue;
        }
        hits += 1;
        let detail = if matched_domains.is_empty() {
            format!("Matched DNS cache entry containing \"{term}\".")
        } else {
            matched_domains
                .into_iter()
                .take(6)
                .collect::<Vec<_>>()
                .join(", ")
        };
        findings.push(Finding::new(
            Category::Dns,
            Severity::Critical,
            format!("Known client DNS entry: {term}"),
            detail,
        ));
    }

    if domains.is_empty() {
        findings.push(Finding::new(
            Category::Dns,
            Severity::Info,
            "DNS cache is empty",
            "No cached DNS records were returned.",
        ));
    } else if hits == 0 {
        findings.push(Finding::new(
            Category::Dns,
            Severity::Info,
            "DNS cache looks clean",
            format!(
                "Checked {} cached record name(s) against the client-domain list.",
                domains.len()
            ),
        ));
    } else {
        findings.push(Finding::new(
            Category::Dns,
            Severity::Info,
            "DNS cache checked",
            format!("{} cached record name(s) were present.", domains.len()),
        ));
    }
}

struct DnsCacheText {
    text: String,
    plain_entries: bool,
}

fn dns_domain_from_line(line: &str, plain: bool) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if plain {
        trimmed
    } else {
        trimmed.rsplit_once(':')?.1.trim()
    };
    let candidate = candidate.trim_matches('.').to_ascii_lowercase();
    if candidate.contains('.')
        && !candidate.contains(char::is_whitespace)
        && candidate.len() <= 253
    {
        Some(candidate)
    } else {
        None
    }
}

#[cfg(windows)]
fn read_dns_cache_native() -> Vec<String> {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    }

    #[repr(C)]
    struct DnsCacheEntry {
        next: *mut DnsCacheEntry,
        name: *mut u16,
        _w_type: u16,
        _w_data_length: u16,
        _dw_flags: u32,
    }

    let module_name: Vec<u16> = "dnsapi.dll\0".encode_utf16().collect();
    let (module, loaded_here) = unsafe {
        let existing = GetModuleHandleW(module_name.as_ptr());
        if existing.is_null() {
            (LoadLibraryW(module_name.as_ptr()), true)
        } else {
            (existing, false)
        }
    };
    if module.is_null() {
        return Vec::new();
    }
    let proc_name = b"DnsGetCacheDataTable\0";
    let procedure = unsafe { GetProcAddress(module, proc_name.as_ptr()) };
    if procedure.is_null() {
        if loaded_here {
            unsafe {
                FreeLibrary(module);
            }
        }
        return Vec::new();
    }

    type GetCacheDataTable = unsafe extern "system" fn(*mut *mut DnsCacheEntry) -> i32;
    let get_cache: GetCacheDataTable = unsafe { std::mem::transmute(procedure) };
    let mut head: *mut DnsCacheEntry = std::ptr::null_mut();
    let status = unsafe { get_cache(&mut head) };
    if status == 0 || head.is_null() {
        if loaded_here {
            unsafe {
                FreeLibrary(module);
            }
        }
        return Vec::new();
    }

    let mut names = Vec::new();
    let mut node = head;
    let mut guard = 0usize;
    unsafe {
        while !node.is_null() && guard < 100_000 {
            let entry = &*node;
            if !entry.name.is_null() {
                let mut length = 0usize;
                while length < 512 && *entry.name.add(length) != 0 {
                    length += 1;
                }
                if length > 0 {
                    let slice = std::slice::from_raw_parts(entry.name, length);
                    names.push(String::from_utf16_lossy(slice));
                }
            }
            node = entry.next;
            guard += 1;
        }
    }
    if loaded_here {
        unsafe {
            FreeLibrary(module);
        }
    }
    names
}

#[cfg(not(windows))]
fn read_dns_cache_native() -> Vec<String> {
    Vec::new()
}

fn read_dns_cache() -> Result<DnsCacheText, String> {
    let native = read_dns_cache_native();
    if !native.is_empty() {
        return Ok(DnsCacheText {
            text: native.join("\n"),
            plain_entries: true,
        });
    }

    let ipconfig_error = match run_hidden("ipconfig", &["/displaydns"]) {
        Ok(text) => {
            if text
                .lines()
                .any(|line| dns_domain_from_line(line, false).is_some())
            {
                return Ok(DnsCacheText {
                    text,
                    plain_entries: false,
                });
            }
            if text.trim().is_empty() {
                "ipconfig returned no cached records".to_owned()
            } else {
                "ipconfig did not return a readable cache dump".to_owned()
            }
        }
        Err(error) => error,
    };

    let script = "Get-DnsClientCache -ErrorAction Stop | Select-Object -ExpandProperty Entry";
    match run_hidden(
        "powershell.exe",
        &[
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ],
    ) {
        Ok(text) => Ok(DnsCacheText {
            text,
            plain_entries: true,
        }),
        Err(error) => Err(format!(
            "{ipconfig_error}; PowerShell fallback failed: {error}"
        )),
    }
}

fn scan_javaw_memory(
    process: &JavaProcess,
    db: &SignatureDb,
    findings: &mut Vec<Finding>,
    mut progress: impl FnMut(f32),
    cancel: &AtomicBool,
) {
    #[cfg(windows)]
    {
        match memory_scan(process.pid, db, &mut progress, cancel) {
            Ok(result) => {
                let mut matched: Vec<_> = result
                    .hits
                    .into_iter()
                    .filter_map(|(id, hit)| db.patterns.get(id).map(|pattern| (pattern, hit)))
                    .collect();
                matched.sort_by(|(a, ah), (b, bh)| {
                    b.confidence
                        .cmp(&a.confidence)
                        .then_with(|| bh.count.cmp(&ah.count))
                        .then_with(|| a.text.cmp(&b.text))
                });

                let had_matches = !matched.is_empty();
                let log_text = if had_matches {
                    read_latest_log(process)
                } else {
                    None
                };
                let mut detections = 0usize;
                for (pattern, hit) in matched {
                    let log_count = log_text
                        .as_ref()
                        .map(|log| {
                            let needle = pattern.text.to_ascii_lowercase();
                            log.matches(&needle).count().min(u32::MAX as usize) as u32
                        })
                        .unwrap_or(0);
                    let remaining = hit.count.saturating_sub(log_count);
                    if remaining == 0 {
                        continue;
                    }
                    detections += 1;
                    let detail = if log_count > 0 {
                        format!(
                            "{remaining} occurrence(s) in scanned JVM memory ({log_count} excluded from latest.log)"
                        )
                    } else {
                        format!("{remaining} occurrence(s) in scanned JVM memory")
                    };
                    let title = if pattern.clients.is_empty() {
                        format!("Cheat signature: {}", pattern.text)
                    } else {
                        format!(
                            "{} signature: {}",
                            pattern.clients.replace('|', ", "),
                            pattern.text
                        )
                    };
                    findings.push(Finding::new(
                        Category::Javaw,
                        Severity::Critical,
                        title,
                        detail,
                    ));
                }

                if detections == 0 {
                    if had_matches && log_text.is_some() {
                        findings.push(Finding::new(
                            Category::Javaw,
                            Severity::Info,
                            "No unexplained cheat strings found",
                            "Every matched string was also present in latest.log.",
                        ));
                    } else {
                        findings.push(Finding::new(
                            Category::Javaw,
                            Severity::Info,
                            "No known cheat strings found",
                            "The loaded signature list did not match this process's memory.",
                        ));
                    }
                }
                return;
            }
            Err(error) => {
                findings.push(Finding::new(
                    Category::Javaw,
                    Severity::Warn,
                    "Could not read process memory",
                    error,
                ));
                return;
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (process, db, progress, cancel);
        findings.push(Finding::new(
            Category::Javaw,
            Severity::Warn,
            "JVM memory scanning is Windows-only",
            "Process memory scanning is not available on this platform.",
        ));
    }
}

#[derive(Clone, Copy)]
struct MemoryHit {
    count: u32,
}

struct MemoryScanResult {
    hits: HashMap<usize, MemoryHit>,
}

#[cfg(windows)]
fn memory_scan(
    pid: u32,
    db: &SignatureDb,
    progress: &mut impl FnMut(f32),
    cancel: &AtomicBool,
) -> Result<MemoryScanResult, String> {
    use std::ffi::c_void;
    use std::mem::size_of;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn ReadProcessMemory(
            process: *mut c_void,
            base: *const c_void,
            buffer: *mut c_void,
            size: usize,
            read: *mut usize,
        ) -> i32;
        fn VirtualQueryEx(
            process: *mut c_void,
            address: *const c_void,
            info: *mut MemoryBasicInformation,
            length: usize,
        ) -> usize;
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    struct MemoryBasicInformation {
        BaseAddress: *mut c_void,
        AllocationBase: *mut c_void,
        AllocationProtect: u32,
        _padding1: u32,
        RegionSize: usize,
        State: u32,
        Protect: u32,
        Type: u32,
        _padding2: u32,
    }

    const PROCESS_VM_READ: u32 = 0x0010;
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_PRIVATE: u32 = 0x20000;
    const MEM_MAPPED: u32 = 0x40000;
    const MEM_IMAGE: u32 = 0x1000000;
    const PAGE_GUARD: u32 = 0x100;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_WRITECOPY: u32 = 0x08;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;

    let handle = unsafe {
        OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid)
    };
    let handle = if handle.is_null() {
        unsafe {
            OpenProcess(
                PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        }
    } else {
        handle
    };
    if handle.is_null() {
        return Err("Windows denied process memory access.".to_owned());
    }

    let result = (|| {
        let mut regions = Vec::new();
        let mut address = 0usize;
        loop {
            let mut info: MemoryBasicInformation = unsafe { std::mem::zeroed() };
            let queried = unsafe {
                VirtualQueryEx(
                    handle,
                    address as *const c_void,
                    &mut info,
                    size_of::<MemoryBasicInformation>(),
                )
            };
            if queried == 0 {
                break;
            }
            let base = info.BaseAddress as usize;
            let size = info.RegionSize;
            let writable = matches!(
                info.Protect & 0xFF,
                PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
            );
            let include = match info.Type {
                MEM_PRIVATE => true,
                MEM_MAPPED => writable,
                MEM_IMAGE => false,
                _ => false,
            };
            if info.State == MEM_COMMIT
                && info.Protect & PAGE_GUARD == 0
                && info.Protect & 0xFF != PAGE_NOACCESS
                && is_readable_protection(info.Protect)
                && include
                && size > 0
            {
                regions.push((base, size));
            }
            let next = base.saturating_add(size);
            if next <= address {
                break;
            }
            address = next;
        }

        let total_bytes: u64 = regions.iter().map(|(_, size)| *size as u64).sum();
        let mut scanned = 0u64;
        let mut hits = HashMap::<usize, MemoryHit>::new();
        let overlap = db
            .max_ascii_len
            .max(db.max_utf16_len)
            .saturating_sub(1)
            .min(4096);
        let chunk_size = 4 * 1024 * 1024;
        let mut buffer = vec![0u8; chunk_size + overlap];
        let mut carry = Vec::<u8>::new();

        for (base, size) in regions {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let mut offset = 0usize;
            while offset < size {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let wanted = (size - offset).min(chunk_size);
                let prefix_len = carry.len();
                buffer[..prefix_len].copy_from_slice(&carry);
                let mut read = 0usize;
                let ok = unsafe {
                    ReadProcessMemory(
                        handle,
                        (base + offset) as *const c_void,
                        buffer[prefix_len..prefix_len + wanted].as_mut_ptr() as *mut c_void,
                        wanted,
                        &mut read,
                    )
                };
                if ok == 0 || read == 0 {
                    break;
                }
                let end = prefix_len + read;
                for m in db.ascii.find_iter(&buffer[..end]) {
                    let id = m.pattern().as_usize();
                    let hit = hits.entry(id).or_insert(MemoryHit { count: 0 });
                    hit.count = hit.count.saturating_add(1);
                }
                for m in db.utf16.find_iter(&buffer[..end]) {
                    let id = m.pattern().as_usize();
                    let hit = hits.entry(id).or_insert(MemoryHit { count: 0 });
                    hit.count = hit.count.saturating_add(1);
                }
                carry.clear();
                if overlap > 0 {
                    let keep = overlap.min(end);
                    carry.extend_from_slice(&buffer[end - keep..end]);
                }
                offset += read;
                scanned += read as u64;
                if total_bytes > 0 {
                    progress((scanned as f32 / total_bytes as f32).clamp(0.0, 1.0));
                }
                if hits.len() > 50_000 {
                    break;
                }
            }
        }

        Ok(MemoryScanResult { hits })
    })();

    unsafe {
        CloseHandle(handle);
    }
    result
}

#[cfg(windows)]
fn is_readable_protection(protect: u32) -> bool {
    matches!(
        protect & 0xFF,
        0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80
    )
}

fn scan_mod_folder(
    process: &JavaProcess,
    db: Option<&SignatureDb>,
    findings: &mut Vec<Finding>,
    online: &mut OnlineValidator,
    mut progress: impl FnMut(f32),
) {
    let Some(mods_dir) = find_mods_dir(process) else {
        findings.push(Finding::new(
            Category::Mods,
            Severity::Warn,
            "Mods folder not found",
            "Could not locate the mods folder used by this Java process.",
        ));
        progress(1.0);
        return;
    };

    let (files, disabled) = collect_enabled_mod_jars(&mods_dir);
    if files.is_empty() {
        let detail = if disabled > 0 {
            format!(
                "{} · {disabled} disabled jar(s) skipped",
                mods_dir.to_string_lossy()
            )
        } else {
            mods_dir.to_string_lossy().into_owned()
        };
        findings.push(Finding::new(
            Category::Mods,
            Severity::Info,
            "No enabled mod jars found",
            detail,
        ));
        progress(1.0);
        return;
    }

    findings.push(Finding::new(
        Category::Mods,
        Severity::Info,
        "Mods folder found",
        mods_dir.to_string_lossy(),
    ));

    let known_hashes = db.map(|db| &db.known_hashes);
    let started = process_start_time(process);
    let total = files.len();
    let mut verified = 0usize;
    let mut unverified = 0usize;
    let mut changed = 0usize;
    let mut bad = 0usize;

    for (index, path) in files.iter().enumerate() {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());

        let hashes = match hash_file_full(path) {
            Ok(hashes) => hashes,
            Err(error) => {
                findings.push(Finding::new(
                    Category::Mods,
                    Severity::Warn,
                    format!("Could not hash mod: {name}"),
                    format!("{} · {error}", path.to_string_lossy()),
                ));
                progress((index + 1) as f32 / total as f32);
                continue;
            }
        };

        let known_bad = known_hashes
            .map(|set| set.contains(&hashes.sha256))
            .unwrap_or(false);
        let modified_after_start = started
            .and_then(|start| {
                path.metadata()
                    .and_then(|meta| meta.modified())
                    .ok()
                    .map(|modified| modified > start + Duration::from_secs(30))
            })
            .unwrap_or(false);

        let online_status = if known_bad {
            OnlineStatus::KnownBad
        } else {
            online.validate(path, &hashes.sha1, true)
        };

        let mut severity = Severity::Info;
        let mut mismatch = false;
        let mut status = match online_status {
            OnlineStatus::KnownBad => {
                bad += 1;
                severity = Severity::Critical;
                "known malicious hash".to_owned()
            }
            OnlineStatus::Verified(repo) => {
                verified += 1;
                format!("verified via {repo}")
            }
            OnlineStatus::Mismatch(repo) => {
                bad += 1;
                mismatch = true;
                severity = Severity::Critical;
                format!("hash mismatch against {repo}")
            }
            OnlineStatus::Unverified => {
                unverified += 1;
                "unverified online".to_owned()
            }
            OnlineStatus::Offline => {
                unverified += 1;
                "unverified (online unavailable)".to_owned()
            }
        };

        if modified_after_start {
            status = format!("changed after launch · {status}");
            changed += 1;
            if severity == Severity::Info {
                severity = Severity::Warn;
            }
        }

        let title = if known_bad {
            format!("Known malicious mod: {name}")
        } else if mismatch {
            format!("Mod hash mismatch: {name}")
        } else if modified_after_start {
            format!("Mod changed after launch: {name}")
        } else {
            format!("Mod: {name}")
        };
        let detail = format!("{status} · {}", path.to_string_lossy());
        findings.push(Finding::new(Category::Mods, severity, title, detail));

        progress((index + 1) as f32 / total as f32);
    }

    let mut detail = format!(
        "{verified} verified · {unverified} unverified · {changed} changed after launch · {bad} malicious/mismatched"
    );
    if disabled > 0 {
        detail.push_str(&format!(" · {disabled} disabled skipped"));
    }
    findings.push(Finding::new(
        Category::Mods,
        Severity::Info,
        format!(
            "{total} enabled mod jar{} checked",
            if total == 1 { "" } else { "s" }
        ),
        detail,
    ));
}

fn scan_loaded_libraries(
    loaded_sources: Option<&Result<ProvenanceCapture, String>>,
    process: &JavaProcess,
    db: Option<&SignatureDb>,
    findings: &mut Vec<Finding>,
    online: &mut OnlineValidator,
    mut progress: impl FnMut(f32),
) {
    let sources: Vec<LoadedSource> = match loaded_sources {
        Some(Ok(capture)) => capture.sources.clone(),
        Some(Err(error)) => {
            findings.push(Finding::new(
                Category::Libraries,
                Severity::Warn,
                "Loaded-library provenance unavailable; using classpath fallback",
                format!(
                    "The classloader agent could not read loaded jar sources: {error}. Hash and online verification will use the process classpath instead."
                ),
            ));
            classpath_entries(process)
                .into_iter()
                .filter(|path| is_archive(path))
                .map(|path| LoadedSource {
                    path,
                    class_count: 1,
                })
                .collect()
        }
        None => classpath_entries(process)
            .into_iter()
            .filter(|path| is_archive(path))
            .map(|path| LoadedSource {
                path,
                class_count: 1,
            })
            .collect(),
    };

    let files: Vec<&LoadedSource> = sources
        .iter()
        .filter(|source| source.class_count > 0 && !is_mod_source(&source.path))
        .collect();

    if files.is_empty() {
        findings.push(Finding::new(
            Category::Libraries,
            Severity::Info,
            "No loaded libraries found",
            "No library jars were reported by the running JVM.",
        ));
        progress(1.0);
        return;
    }

    let known_hashes = db.map(|db| &db.known_hashes);
    let started = process_start_time(process);
    let total = files.len();
    let mut verified = 0usize;
    let mut unverified = 0usize;
    let mut changed = 0usize;
    let mut bad = 0usize;

    for (index, source) in files.iter().enumerate() {
        let path = &source.path;
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());

        let hashes = match hash_file_full(path) {
            Ok(hashes) => hashes,
            Err(error) => {
                findings.push(Finding::new(
                    Category::Libraries,
                    Severity::Warn,
                    format!("Could not hash library: {name}"),
                    format!("{} · {error}", path.to_string_lossy()),
                ));
                progress((index + 1) as f32 / total as f32);
                continue;
            }
        };

        let known_bad = known_hashes
            .map(|set| set.contains(&hashes.sha256))
            .unwrap_or(false);
        let modified_after_start = started
            .and_then(|start| {
                path.metadata()
                    .and_then(|meta| meta.modified())
                    .ok()
                    .map(|modified| modified > start + Duration::from_secs(30))
            })
            .unwrap_or(false);

        let online_status = if known_bad {
            OnlineStatus::KnownBad
        } else {
            online.validate(path, &hashes.sha1, false)
        };

        let mut severity = Severity::Info;
        let mut mismatch = false;
        let mut status = match online_status {
            OnlineStatus::KnownBad => {
                bad += 1;
                severity = Severity::Critical;
                "known malicious hash".to_owned()
            }
            OnlineStatus::Verified(repo) => {
                verified += 1;
                format!("verified via {repo}")
            }
            OnlineStatus::Mismatch(repo) => {
                bad += 1;
                mismatch = true;
                severity = Severity::Critical;
                format!("hash mismatch against {repo}")
            }
            OnlineStatus::Unverified => {
                unverified += 1;
                "unverified online".to_owned()
            }
            OnlineStatus::Offline => {
                unverified += 1;
                "unverified (online unavailable)".to_owned()
            }
        };

        if modified_after_start {
            status = format!("changed after launch · {status}");
            changed += 1;
            if severity == Severity::Info {
                severity = Severity::Warn;
            }
        }

        let title = if known_bad {
            format!("Known malicious library: {name}")
        } else if mismatch {
            format!("Library hash mismatch: {name}")
        } else if modified_after_start {
            format!("Library changed after launch: {name}")
        } else {
            format!("Library: {name}")
        };
        let detail = format!("{status} · {}", path.to_string_lossy());
        findings.push(Finding::new(Category::Libraries, severity, title, detail));

        progress((index + 1) as f32 / total as f32);
    }

    findings.push(Finding::new(
        Category::Libraries,
        Severity::Info,
        format!(
            "{total} loaded library jar{} checked",
            if total == 1 { "" } else { "s" }
        ),
        format!(
            "{verified} verified · {unverified} unverified · {changed} changed after launch · {bad} malicious/mismatched"
        ),
    ));
}

fn archive_agent_hostile_reason<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
) -> Option<String> {
    let names: Vec<String> = archive.file_names().map(str::to_owned).collect();
    let native_payload = names.iter().any(|name| {
        let lower = name.to_ascii_lowercase();
        lower.ends_with(".bin")
            || lower.ends_with(".dll")
            || lower.ends_with(".so")
            || lower.ends_with(".dylib")
    });
    let prelaunch = names
        .iter()
        .find(|name| name.eq_ignore_ascii_case("fabric.mod.json"))
        .and_then(|name| read_archive_text(archive, name))
        .map(|text| text.contains("\"preLaunch\""))
        .unwrap_or(false);
    if !native_payload && !prelaunch {
        return None;
    }
    let mut runtime = false;
    let mut halt = false;
    let mut process = false;
    let mut classloader = false;
    let mut network = false;
    let mut crypto = false;
    for name in names.iter().filter(|name| name.ends_with(".class")) {
        let Ok(mut entry) = archive.by_name(name) else {
            continue;
        };
        let mut bytes = Vec::new();
        if entry.read_to_end(&mut bytes).is_err() {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        runtime |= text.contains("java/lang/Runtime");
        halt |= text.contains("halt");
        process |= text.contains("java/lang/ProcessBuilder")
            || text.contains("java/lang/ProcessHandle")
            || text.contains("java/lang/Process");
        classloader |= text.contains("java/lang/ClassLoader")
            && (text.contains("defineClass") || text.contains("getPlatformClassLoader"));
        network |= text.contains("java/net/Socket")
            || text.contains("javax/net/ssl/SSLSocketFactory");
        crypto |= text.contains("javax/crypto") || text.contains("SecretKeySpec");
        if runtime && halt && process && classloader && network && crypto {
            break;
        }
    }
    let mut score = 0u32;
    let mut reasons = Vec::new();
    if native_payload {
        score += 2;
        reasons.push("native payload");
    }
    if runtime && halt {
        score += 2;
        reasons.push("runtime shutdown");
    }
    if process {
        score += 1;
        reasons.push("process control");
    }
    if classloader {
        score += 1;
        reasons.push("classloader manipulation");
    }
    if network && crypto {
        score += 1;
        reasons.push("authenticated network code");
    }
    if score >= 4 {
        Some(reasons.join(", "))
    } else {
        None
    }
}

fn push_blocked(blocked: &mut Vec<(String, String)>, display: String, reason: String) {
    if !blocked.iter().any(|(existing, _)| existing == &display) {
        blocked.push((display, reason));
    }
}

fn inspect_nested_unsafe<R: Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    display: &str,
    depth: usize,
    known: Option<&HashSet<String>>,
    blocked: &mut Vec<(String, String)>,
) {
    if depth > 3 {
        return;
    }
    let names: Vec<String> = archive
        .file_names()
        .filter(|name| is_nested_jar_entry(name))
        .map(str::to_owned)
        .collect();
    for name in names {
        let Ok(mut entry) = archive.by_name(&name) else {
            continue;
        };
        let mut bytes = Vec::new();
        if entry.read_to_end(&mut bytes).is_err() {
            continue;
        }
        drop(entry);
        let nested_display = format!("{display}!/{name}");
        if let Some(known) = known {
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let digest = hasher.finalize();
            if known.contains(&hex_bytes(digest.as_slice())) {
                push_blocked(
                    blocked,
                    nested_display.clone(),
                    "known malicious hash".to_owned(),
                );
            }
        }
        let Ok(mut nested) = zip::ZipArchive::new(std::io::Cursor::new(bytes)) else {
            continue;
        };
        if let Some(reason) = archive_agent_hostile_reason(&mut nested) {
            push_blocked(blocked, nested_display.clone(), reason);
        }
        inspect_nested_unsafe(
            &mut nested,
            &nested_display,
            depth + 1,
            known,
            blocked,
        );
    }
}

fn inspect_mod_jar(path: &Path, known: Option<&HashSet<String>>) -> Vec<(String, String)> {
    let display = path.to_string_lossy().into_owned();
    let mut blocked = Vec::new();
    if let Some(known) = known {
        if let Ok(hashes) = hash_file_full(path) {
            if known.contains(&hashes.sha256) {
                push_blocked(
                    &mut blocked,
                    display.clone(),
                    "known malicious hash".to_owned(),
                );
            }
        }
    }
    let Ok(file) = File::open(path) else {
        return blocked;
    };
    let Ok(mut archive) = zip::ZipArchive::new(file) else {
        return blocked;
    };
    if let Some(reason) = archive_agent_hostile_reason(&mut archive) {
        push_blocked(&mut blocked, display.clone(), reason);
    }
    inspect_nested_unsafe(&mut archive, &display, 0, known, &mut blocked);
    blocked
}

fn preflight_agent_block(
    process: &JavaProcess,
    db: Option<&SignatureDb>,
) -> Vec<(String, String)> {
    let Some(mods) = find_mods_dir(process) else {
        return Vec::new();
    };
    let (jars, _) = collect_enabled_mod_jars(&mods);
    let known = db.map(|db| &db.known_hashes);
    let mut blocked = Vec::new();
    for jar in jars {
        for (display, reason) in inspect_mod_jar(&jar, known) {
            push_blocked(&mut blocked, display, reason);
        }
    }
    blocked
}

fn recent_mod_names(process: &JavaProcess) -> Vec<String> {
    let Some(mods) = find_mods_dir(process) else {
        return Vec::new();
    };
    let (mut jars, _) = collect_enabled_mod_jars(&mods);
    jars.sort_by_key(|path| {
        std::cmp::Reverse(
            std::fs::metadata(path)
                .and_then(|metadata| metadata.modified())
                .ok(),
        )
    });
    jars.into_iter()
        .take(5)
        .filter_map(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .collect()
}

fn find_latest_log(process: &JavaProcess) -> Option<PathBuf> {
    let cwd = process.cwd.as_deref();
    let mut dirs = Vec::new();
    if let Some(game_dir) = arg_value(&process.args, "--gameDir") {
        dirs.push(resolve_path(Path::new(clean_arg(game_dir)), cwd));
    }
    if let Some(cwd) = cwd {
        dirs.push(cwd.to_path_buf());
    }
    for dir in dirs {
        let log = dir.join("logs").join("latest.log");
        if log.is_file() {
            return Some(log);
        }
    }
    None
}

fn read_latest_log(process: &JavaProcess) -> Option<String> {
    let path = find_latest_log(process)?;
    let bytes = std::fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).to_ascii_lowercase())
}

fn find_mods_dir(process: &JavaProcess) -> Option<PathBuf> {
    let cwd = process.cwd.as_deref();
    let mut candidates = Vec::new();

    if let Some(game_dir) = arg_value(&process.args, "--gameDir") {
        candidates.push(resolve_path(Path::new(clean_arg(game_dir)), cwd));
    }
    for flag in [
        "-Dfabric.modsFolder",
        "-Dfml.modDir",
        "-Dforge.modDir",
        "-Dforge.mods",
    ] {
        if let Some(value) = arg_value(&process.args, flag) {
            for part in clean_arg(value).split(';') {
                let part = part.trim();
                if !part.is_empty() {
                    candidates.push(resolve_path(Path::new(part), cwd));
                }
            }
        }
    }
    if let Some(cwd) = cwd {
        candidates.push(cwd.to_path_buf());
    }

    for candidate in candidates {
        if !candidate.is_dir() {
            continue;
        }
        if candidate
            .file_name()
            .map(|name| name.eq_ignore_ascii_case("mods"))
            .unwrap_or(false)
        {
            return Some(candidate);
        }
        let mods = candidate.join("mods");
        if mods.is_dir() {
            return Some(mods);
        }
        for sub in [".minecraft", "minecraft", "game"] {
            let mods = candidate.join(sub).join("mods");
            if mods.is_dir() {
                return Some(mods);
            }
        }
        if let Some(parent) = candidate.parent() {
            let mods = parent.join("mods");
            if mods.is_dir() {
                return Some(mods);
            }
        }
    }

    None
}

fn collect_enabled_mod_jars(dir: &Path) -> (Vec<PathBuf>, usize) {
    fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>, disabled: &mut usize) {
        if depth > 2 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if name.ends_with(".disabled") || name.contains(".disabled.") {
                if file_type.is_file() && name.contains(".jar") {
                    *disabled += 1;
                }
                continue;
            }
            let path = entry.path();
            if file_type.is_dir() {
                walk(&path, depth + 1, out, disabled);
            } else if file_type.is_file()
                && path
                    .extension()
                    .map(|ext| ext.eq_ignore_ascii_case("jar"))
                    .unwrap_or(false)
            {
                out.push(path);
            }
        }
    }

    let mut files = Vec::new();
    let mut disabled = 0usize;
    walk(dir, 0, &mut files, &mut disabled);
    files.sort();
    (files, disabled)
}

fn resolve_path(path: &Path, cwd: Option<&Path>) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(cwd) = cwd {
        cwd.join(path)
    } else {
        path.to_path_buf()
    }
}

fn clean_arg(value: &str) -> &str {
    value.trim().trim_matches('"').trim()
}

fn is_mod_source(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase().replace('\\', "/");
    lower.contains("/mods/")
        || lower.contains("/.fabric/")
        || lower.contains("/.quilt/")
        || lower.contains("/remappedjars/")
        || lower.contains("/mods-")
}

struct FileHashes {
    sha1: String,
    sha256: String,
}

fn hash_file_full(path: &Path) -> Result<FileHashes, String> {
    let mut file = File::open(path).map_err(|error| error.to_string())?;
    let mut sha256 = Sha256::new();
    let mut sha1 = Sha1::new();
    let mut buffer = [0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        sha256.update(&buffer[..read]);
        sha1.update(&buffer[..read]);
    }
    Ok(FileHashes {
        sha1: format!("{:x}", sha1.finalize()),
        sha256: format!("{:x}", sha256.finalize()),
    })
}

enum FetchResult {
    Ok(String),
    NotFound,
    Other,
    Offline,
}

struct OnlineValidator {
    agent: ureq::Agent,
    available: bool,
}

#[derive(Clone, Debug)]
enum OnlineStatus {
    Verified(String),
    Unverified,
    Mismatch(String),
    KnownBad,
    Offline,
}

impl OnlineValidator {
    fn new() -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(2))
            .timeout_read(Duration::from_secs(3))
            .build();
        Self {
            agent,
            available: true,
        }
    }

    fn validate(&mut self, path: &Path, sha1: &str, is_mod: bool) -> OnlineStatus {
        if !self.available {
            return OnlineStatus::Offline;
        }

        if is_mod {
            let url = format!(
                "https://api.modrinth.com/v2/version_file/{sha1}?algorithm=sha1"
            );
            match self.fetch(&url) {
                FetchResult::Ok(_) => return OnlineStatus::Verified("Modrinth".to_owned()),
                FetchResult::Offline => return OnlineStatus::Offline,
                FetchResult::NotFound | FetchResult::Other => {}
            }
        }

        if !is_mod {
            if let Some(relative) = library_relative_path(path) {
                let mut saw_hash = false;
                for (name, base) in repositories_for(path) {
                    let url = format!("{base}{relative}.sha1");
                    match self.fetch(&url) {
                        FetchResult::Ok(body) => {
                            let expected = body
                                .split_whitespace()
                                .next()
                                .unwrap_or("")
                                .trim()
                                .to_ascii_lowercase();
                            if expected.len() == 40 {
                                saw_hash = true;
                                if expected == sha1 {
                                    return OnlineStatus::Verified(name.to_owned());
                                }
                            }
                        }
                        FetchResult::Offline => return OnlineStatus::Offline,
                        FetchResult::NotFound | FetchResult::Other => {}
                    }
                }
                if saw_hash {
                    return OnlineStatus::Mismatch("Maven".to_owned());
                }
            }
        }

        OnlineStatus::Unverified
    }

    fn fetch(&mut self, url: &str) -> FetchResult {
        if !self.available {
            return FetchResult::Offline;
        }
        match self
            .agent
            .get(url)
            .set("User-Agent", "KittyScanner/1.0 (local provenance check)")
            .call()
        {
            Ok(response) => match response.into_string() {
                Ok(body) => FetchResult::Ok(body),
                Err(_) => FetchResult::Other,
            },
            Err(ureq::Error::Status(404, _)) => FetchResult::NotFound,
            Err(ureq::Error::Status(_, _)) => FetchResult::Other,
            Err(ureq::Error::Transport(_)) => {
                self.available = false;
                FetchResult::Offline
            }
        }
    }
}

fn library_relative_path(path: &Path) -> Option<String> {
    let components: Vec<String> = path
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    let index = components
        .iter()
        .position(|component| component.eq_ignore_ascii_case("libraries"))?;
    let tail = &components[index + 1..];
    if tail.is_empty() {
        return None;
    }
    Some(tail.join("/"))
}

fn repositories_for(path: &Path) -> Vec<(&'static str, &'static str)> {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    let mut repos = Vec::new();
    if lower.contains("fabric") {
        repos.push(("Fabric", "https://maven.fabricmc.net/"));
    }
    if lower.contains("quilt") {
        repos.push(("Quilt", "https://maven.quiltmc.org/repository/release/"));
    }
    if lower.contains("neoforge") {
        repos.push(("NeoForged", "https://maven.neoforged.net/releases/"));
    }
    if lower.contains("minecraftforge") {
        repos.push(("Forge", "https://maven.minecraftforge.net/"));
    }
    if lower.contains("mojang")
        || lower.contains("lwjgl")
        || lower.contains("brigadier")
        || lower.contains("datafixerupper")
    {
        repos.push(("Mojang", "https://libraries.minecraft.net/"));
    }
    repos.push(("Maven Central", "https://repo1.maven.org/maven2/"));
    repos.push(("Mojang", "https://libraries.minecraft.net/"));
    let mut seen = HashSet::new();
    repos.retain(|(_, base)| seen.insert(*base));
    repos.truncate(4);
    repos
}

fn arg_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        if arg.eq_ignore_ascii_case(flag) {
            return args.get(index + 1).map(String::as_str);
        }
        if let Some(rest) = arg.strip_prefix(flag) {
            if let Some(rest) = rest.strip_prefix('=') {
                return Some(rest);
            }
        }
        index += 1;
    }
    None
}

fn process_start_time(process: &JavaProcess) -> Option<SystemTime> {
    if process.started_at == 0 {
        None
    } else {
        Some(SystemTime::UNIX_EPOCH + Duration::from_secs(process.started_at))
    }
}

fn truncate(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_owned();
    }
    let mut out: String = value.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(windows)]
fn run_hidden(program: &str, args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;

    let output = std::process::Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|error| error.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if !output.status.success() && stdout.trim().is_empty() {
        return Err(format!(
            "{program} exited with {}",
            output.status.code().map(|c| c.to_string()).unwrap_or_else(|| "unknown".to_owned())
        ));
    }
    Ok(stdout)
}

#[cfg(not(windows))]
fn run_hidden(_program: &str, _args: &[&str]) -> Result<String, String> {
    Err("This scanner is Windows-only.".to_owned())
}
