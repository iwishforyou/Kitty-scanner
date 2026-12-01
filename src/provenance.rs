use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};


use crate::scanner::JavaProcess;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const AGENT_LAUNCHER: &[u8] = include_bytes!("../assets/agent/AttachLauncher.class");
const AGENT_JAR: &[u8] = include_bytes!("../assets/agent/provenance-agent.jar");

#[derive(Clone, Debug)]
pub struct LoadedSource {
    pub path: PathBuf,
    pub class_count: u64,
}

#[derive(Clone, Debug)]
pub struct LoadedClass {
    pub name: String,
    pub loader: String,
    pub code_source: String,
    pub hidden: bool,
    pub synthetic: bool,
    pub anonymous: bool,
    pub proxy: bool,
}

#[derive(Clone, Debug)]
pub struct StackFrame {
    pub class_name: String,
    pub method: String,
    pub file: String,
    pub line: i32,
}

#[derive(Clone, Debug)]
pub struct StackSample {
    pub thread: String,
    pub frames: Vec<StackFrame>,
}

#[derive(Clone, Debug)]
pub struct RuntimeBytes {
    pub hash: String,
    pub length: u64,
}

#[derive(Clone, Debug)]
pub struct ProvenanceCapture {
    pub sources: Vec<LoadedSource>,
    pub classes: Vec<LoadedClass>,
    pub samples: Vec<StackSample>,
    pub runtime_bytes: HashMap<String, RuntimeBytes>,
}

pub fn capture_loaded_sources(
    process: &JavaProcess,
    sample_runtime: bool,
) -> Result<ProvenanceCapture, String> {
    #[cfg(not(windows))]
    {
        let _ = (process, sample_runtime);
        Err("Classloader capture is Windows-only.".to_owned())
    }

    #[cfg(windows)]
    {
        let java = find_attach_java(process).ok_or_else(|| {
            "No Java installation with the attach API was found. Install a JDK and try again."
                .to_owned()
        })?;

        let temp = std::env::temp_dir().join("kittyscanner-provenance");
        fs::create_dir_all(&temp).map_err(|e| e.to_string())?;
        fs::write(
            temp.join("AttachLauncher.class"),
            AGENT_LAUNCHER,
        )
        .map_err(|e| e.to_string())?;
        let agent_path = temp.join("provenance-agent.jar");
        fs::write(&agent_path, AGENT_JAR).map_err(|e| e.to_string())?;

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let report = temp.join(format!("report-{}-{}.tsv", process.pid, stamp));
        let stack_report = temp.join(format!("stacks-{}-{}.tsv", process.pid, stamp));
        let bytecode_report = temp.join(format!("bytecode-{}-{}.tsv", process.pid, stamp));
        let stack_done = PathBuf::from(format!("{}.done", stack_report.display()));

        let mut child = Command::new(&java)
            .arg("--add-modules")
            .arg("jdk.attach")
            .arg("-cp")
            .arg(&temp)
            .arg("AttachLauncher")
            .arg(process.pid.to_string())
            .arg(&agent_path)
            .arg(&report)
            .arg(&stack_report)
            .arg(&bytecode_report)
            .arg(if sample_runtime { "3000" } else { "0" })
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;

        let started = Instant::now();
        let status = loop {
            match child.try_wait().map_err(|e| e.to_string())? {
                Some(status) => break status,
                None if started.elapsed() > Duration::from_secs(20) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Timed out while attaching to the JVM.".to_owned());
                }
                None => thread::sleep(Duration::from_millis(80)),
            }
        };

        if !status.success() {
            return Err(format!(
                "The attach agent failed (exit {}). The JVM may block the attach API.",
                status.code().map(|c| c.to_string()).unwrap_or_else(|| "unknown".to_owned())
            ));
        }

        let text = fs::read_to_string(&report).map_err(|e| e.to_string())?;
        let _ = fs::remove_file(&report);

        let (samples, runtime_bytes) = if sample_runtime {
            let started = Instant::now();
            while !stack_done.exists() && started.elapsed() < Duration::from_secs(10) {
                thread::sleep(Duration::from_millis(50));
            }
            let stack_text = fs::read_to_string(&stack_report).unwrap_or_default();
            let bytecode_text = fs::read_to_string(&bytecode_report).unwrap_or_default();
            let samples = parse_stack_samples(&stack_text);
            let runtime_bytes = parse_runtime_bytes(&bytecode_text);
            let _ = fs::remove_file(&stack_report);
            let _ = fs::remove_file(&bytecode_report);
            let _ = fs::remove_file(&stack_done);
            (samples, runtime_bytes)
        } else {
            (Vec::new(), HashMap::new())
        };

        let mut sources: HashMap<PathBuf, u64> = HashMap::new();
        let mut classes = Vec::new();
        for line in text.lines() {
            let mut fields = line.split('\t');
            let Some(name) = fields.next() else { continue };
            let Some(loader) = fields.next() else { continue };
            let Some(code_source) = fields.next() else { continue };
            let hidden = fields.next().map(|value| value == "true").unwrap_or(false);
            let synthetic = fields.next().map(|value| value == "true").unwrap_or(false);
            let anonymous = fields.next().map(|value| value == "true").unwrap_or(false);
            let proxy = fields.next().map(|value| value == "true").unwrap_or(false);
            let code_source = code_source.trim().to_owned();
            let lower_source = code_source.to_ascii_lowercase();
            if lower_source.contains("provenance-agent.jar")
                || lower_source.contains("kittyscanner-provenance")
            {
                continue;
            }
            if code_source.is_empty() || code_source == "NONE" || code_source == "ERROR" {
                classes.push(LoadedClass {
                    name: name.to_owned(),
                    loader: loader.to_owned(),
                    code_source,
                    hidden,
                    synthetic,
                    anonymous,
                    proxy,
                });
                continue;
            }
            let path_text = code_source.strip_prefix("file:").unwrap_or(&code_source);
            let path = PathBuf::from(path_text);
            if path.is_file()
                && path
                    .extension()
                    .map(|extension| {
                        extension.eq_ignore_ascii_case("jar")
                            || extension.eq_ignore_ascii_case("zip")
                    })
                    .unwrap_or(false)
            {
                *sources.entry(path).or_insert(0) += 1;
            }
            classes.push(LoadedClass {
                name: name.to_owned(),
                loader: loader.to_owned(),
                code_source,
                hidden,
                synthetic,
                anonymous,
                proxy,
            });
        }

        let mut out: Vec<LoadedSource> = sources
            .into_iter()
            .map(|(path, class_count)| LoadedSource { path, class_count })
            .collect();
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(ProvenanceCapture {
            sources: out,
            classes,
            samples,
            runtime_bytes,
        })
    }
}

fn parse_stack_samples(text: &str) -> Vec<StackSample> {
    let mut samples = Vec::new();
    let mut current: Option<StackSample> = None;
    for line in text.lines() {
        let mut fields = line.split('\t');
        match fields.next() {
            Some("S") => {
                if let Some(sample) = current.take() {
                    samples.push(sample);
                }
                let thread = fields.next().unwrap_or("").to_owned();
                current = Some(StackSample {
                    thread,
                    frames: Vec::new(),
                });
            }
            Some("F") => {
                if let Some(sample) = current.as_mut() {
                    let class_name = fields.next().unwrap_or("").to_owned();
                    let method = fields.next().unwrap_or("").to_owned();
                    let file = fields.next().unwrap_or("").to_owned();
                    let line = fields.next().and_then(|value| value.parse().ok()).unwrap_or(-1);
                    sample.frames.push(StackFrame {
                        class_name,
                        method,
                        file,
                        line,
                    });
                }
            }
            _ => {}
        }
    }
    if let Some(sample) = current {
        samples.push(sample);
    }
    samples
}

fn parse_runtime_bytes(text: &str) -> HashMap<String, RuntimeBytes> {
    let mut bytes = HashMap::new();
    for line in text.lines() {
        let mut fields = line.split('\t');
        if fields.next() != Some("B") {
            continue;
        }
        let Some(name) = fields.next() else {
            continue;
        };
        let Some(hash) = fields.next() else {
            continue;
        };
        let length = fields.next().and_then(|value| value.parse().ok()).unwrap_or(0);
        bytes.insert(
            name.to_owned(),
            RuntimeBytes {
                hash: hash.to_owned(),
                length,
            },
        );
    }
    bytes
}

#[cfg(windows)]
fn find_attach_java(process: &JavaProcess) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(exe) = &process.exe {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("java.exe"));
        }
    }
    if let Some(java_home) = std::env::var_os("JAVA_HOME") {
        candidates.push(PathBuf::from(java_home).join("bin").join("java.exe"));
    }
    for root in [
        r"C:\Program Files\Eclipse Adoptium",
        r"C:\Program Files\Java",
        r"C:\Program Files\Microsoft",
        r"C:\Program Files\Zulu",
        r"C:\Program Files\Amazon Corretto",
    ] {
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                candidates.push(entry.path().join("bin").join("java.exe"));
            }
        }
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(';') {
            if !dir.is_empty() {
                candidates.push(PathBuf::from(dir).join("java.exe"));
            }
        }
    }

    let mut seen = std::collections::HashSet::new();
    for candidate in candidates {
        if !candidate.is_file() || !seen.insert(candidate.clone()) {
            continue;
        }
        let result = Command::new(&candidate)
            .arg("--add-modules")
            .arg("jdk.attach")
            .arg("-version")
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if result.map(|status| status.success()).unwrap_or(false) {
            return Some(candidate);
        }
    }
    None
}
