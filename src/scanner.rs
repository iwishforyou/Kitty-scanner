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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    Javaw,
    Jvm,
    Agents,
    Native,
    Rwx,
    Classes,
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
            Self::Dns => 6,
            Self::Hosts => 7,
            Self::Mods => 8,
            Self::Libraries => 9,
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

    let loaded_sources = if options.library || options.jvm_agents || options.class_provenance {
        Some(capture_loaded_sources(process))
    } else {
        None
    };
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
}

fn plan_steps(options: ScanOptions) -> Vec<(StepKind, f32)> {
    let mut weights = Vec::new();
    if options.javaw_strings {
        weights.push((StepKind::JavawStrings, 49.0));
    }
    if options.mods {
        weights.push((StepKind::Mods, 12.0));
    }
    if options.library {
        weights.push((StepKind::Libraries, 9.0));
    }
    if options.jvm_agents {
        weights.push((StepKind::JvmAgents, 7.0));
    }
    if options.native_code {
        weights.push((StepKind::Native, 6.0));
    }
    if options.rwx_memory {
        weights.push((StepKind::Rwx, 3.0));
    }
    if options.class_provenance {
        weights.push((StepKind::Classes, 7.0));
    }
    if options.dnscache {
        weights.push((StepKind::Dns, 3.0));
    }
    if options.hosts_file {
        weights.push((StepKind::Hosts, 2.0));
    }
    if options.jvm_args {
        weights.push((StepKind::JvmArgs, 4.0));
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

    findings.push(Finding::new(
        Category::Native,
        Severity::Info,
        "Native code scanned",
        format!(
            "{} native module(s) inspected · {} unknown · {} manually mapped image(s)",
            result.modules.len(),
            unknown,
            result.manual_images.len()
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
            "{} writable-executable region(s) · {:.1} MB",
            result.rwx_regions.len(),
            bytes as f64 / (1024.0 * 1024.0)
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
    let sources = match loaded_sources {
        Some(Ok(capture)) => &capture.sources,
        Some(Err(error)) => {
            findings.push(Finding::new(
                Category::Libraries,
                Severity::Warn,
                "Loaded-library provenance unavailable",
                format!(
                    "The classloader agent could not read loaded jar sources: {error}"
                ),
            ));
            progress(1.0);
            return;
        }
        None => {
            progress(1.0);
            return;
        }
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
