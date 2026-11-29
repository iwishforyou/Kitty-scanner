use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

fn main() {
    let mut system = System::new().expect("system info");
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_cwd(UpdateKind::Always)
            .with_exe(UpdateKind::Always),
    );
    for (pid, process) in system.processes() {
        let name = process.name().to_string_lossy().to_lowercase();
        if name.contains("java") {
            println!(
                "pid={} name={:?} exe={:?} cwd={:?} cmd={:?} start={}",
                pid.as_u32(),
                process.name(),
                process.exe(),
                process.cwd(),
                process.cmd(),
                process.start_time()
            );
        }
    }
}
