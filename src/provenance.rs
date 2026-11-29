use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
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

pub fn capture_loaded_sources(process: &JavaProcess) -> Result<Vec<LoadedSource>, String> {
    #[cfg(not(windows))]
    {
        let _ = process;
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
        fs::write(temp.join("AttachLauncher.class"), AGENT_LAUNCHER)
            .map_err(|e| e.to_string())?;
        let agent_path = temp.join("provenance-agent.jar");
        fs::write(&agent_path, AGENT_JAR).map_err(|e| e.to_string())?;

        let report = temp.join(format!(
            "report-{}-{}.tsv",
            process.pid,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        ));

        let mut child = Command::new(&java)
            .arg("--add-modules")
            .arg("jdk.attach")
            .arg("-cp")
            .arg(&temp)
            .arg("AttachLauncher")
            .arg(process.pid.to_string())
            .arg(&agent_path)
            .arg(&report)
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

        let mut sources: HashMap<PathBuf, u64> = HashMap::new();
        for line in text.lines() {
            let mut fields = line.split('\t');
            let Some(_name) = fields.next() else { continue };
            let Some(_loader) = fields.next() else { continue };
            let Some(code_source) = fields.next() else { continue };
            let _hidden = fields.next();
            let code_source = code_source.trim();
            if code_source.is_empty()
                || code_source == "NONE"
                || code_source == "ERROR"
                || !code_source.starts_with("file:")
                    && !Path::new(code_source).is_absolute()
            {
                continue;
            }
            let path = PathBuf::from(code_source);
            if !path.is_file()
                || !path
                    .extension()
                    .map(|e| e.eq_ignore_ascii_case("jar") || e.eq_ignore_ascii_case("zip"))
                    .unwrap_or(false)
            {
                continue;
            }
            if path
                .file_name()
                .map(|name| name.eq_ignore_ascii_case("provenance-agent.jar"))
                .unwrap_or(false)
            {
                continue;
            }
            *sources.entry(path).or_insert(0) += 1;
        }

        let mut out: Vec<LoadedSource> = sources
            .into_iter()
            .map(|(path, class_count)| LoadedSource { path, class_count })
            .collect();
        out.sort_by(|a, b| a.path.cmp(&b.path));
        if out.is_empty() {
            return Err("The agent returned no loaded jar sources.".to_owned());
        }
        Ok(out)
    }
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
