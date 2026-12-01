#![allow(dead_code)]

#[path = "../src/scanner.rs"]
mod scanner;
#[path = "../src/provenance.rs"]
mod provenance;
#[path = "../src/native.rs"]
mod native;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use scanner::{list_java_processes, start_scan, ScanEvent, ScanOptions};

fn main() {
    let wanted_pid = std::env::args()
        .nth(1)
        .and_then(|value| value.parse::<u32>().ok());
    let processes = list_java_processes().expect("process list");
    for process in &processes {
        println!(
            "PID {} Ãƒâ€šÃ‚Â· {} Ãƒâ€šÃ‚Â· {:?} Ãƒâ€šÃ‚Â· {:?}",
            process.pid,
            process.short_label(),
            process.cwd,
            process.exe
        );
        println!("  {}", process.command_line());
    }
    let process = if let Some(pid) = wanted_pid {
        processes.into_iter().find(|process| process.pid == pid)
    } else if processes.len() == 1 {
        processes.into_iter().next()
    } else {
        eprintln!(
            "Refusing to guess: {} Java processes are running. Pass the PID to scan.",
            processes.len()
        );
        return;
    };
    let Some(process) = process else {
        eprintln!("Requested Java process was not found.");
        return;
    };
    println!("\nScanning PID {} ...", process.pid);
    let ctx = eframe::egui::Context::default();
    let receiver = start_scan(
        process,
        ScanOptions {
            javaw_strings: true,
            library: true,
            mods: true,
            dnscache: true,
            jvm_args: true,
            jvm_agents: true,
            native_code: true,
            rwx_memory: true,
            hosts_file: true,
            class_provenance: true,
            class_matching: true,
            mixins: true,
            bytecode_heuristics: true,
            runtime_attribution: true,
        },
        ctx,
        Arc::new(AtomicBool::new(false)),
    );
    while let Ok(event) = receiver.recv() {
        match event {
            ScanEvent::Progress(value) => print!("\rprogress {:.0}%   ", value * 100.0),
            ScanEvent::Failed(error) => {
                println!("\nFAILED: {error}");
                break;
            }
            ScanEvent::Done(report) => {
                println!(
                    "\nDONE in {:.1}s Ãƒâ€šÃ‚Â· {} issues Ãƒâ€šÃ‚Â· {} total findings\n",
                    report.duration.as_secs_f32(),
                    report.issues(),
                    report.findings.len()
                );
                let mut by_category = std::collections::BTreeMap::new();
                for finding in &report.findings {
                    by_category
                        .entry(finding.category.title())
                        .or_insert_with(Vec::new)
                        .push(finding);
                }
                for (category, findings) in by_category {
                    println!("== {category} ==");
                    for finding in findings.into_iter().take(40) {
                        println!(
                            "  [{:?}] {} ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â {}",
                            finding.severity, finding.title, finding.detail
                        );
                    }
                }
                break;
            }
        }
    }
}
