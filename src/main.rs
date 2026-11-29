#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod app;
mod avatar;
mod background;
mod native;
mod paint;
mod provenance;
mod scanner;
mod theme;

use eframe::egui;

fn main() -> eframe::Result {
    #[cfg(target_os = "windows")]
    ensure_elevated();

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1160.0, 760.0])
        .with_decorations(false)
        .with_resizable(false)
        .with_title("Kitty Scanner");
    if let Some(icon) = avatar::window_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "Kitty Scanner",
        options,
        Box::new(|cc| {
            #[cfg(target_os = "windows")]
            remove_window_border(cc);
            Ok(Box::new(app::KittyScannerApp::new(cc)))
        }),
    )
}

#[cfg(target_os = "windows")]
fn ensure_elevated() {
    use std::ffi::OsStr;
    use std::iter::once;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    const SW_SHOWNORMAL: i32 = 1;

    #[link(name = "shell32")]
    extern "system" {
        fn IsUserAnAdmin() -> i32;
        fn ShellExecuteW(
            hwnd: isize,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> isize;
    }

    if unsafe { IsUserAnAdmin() } != 0 {
        return;
    }
    if std::env::var_os("KITTY_SCANNER_ELEVATION_ATTEMPTED").is_some() {
        return;
    }
    std::env::set_var("KITTY_SCANNER_ELEVATION_ATTEMPTED", "1");

    let Ok(exe) = std::env::current_exe() else {
        std::process::exit(1);
    };
    let exe: Vec<u16> = exe.as_os_str().encode_wide().chain(once(0)).collect();
    let operation: Vec<u16> = OsStr::new("runas")
        .encode_wide()
        .chain(once(0))
        .collect();
    let cwd = std::env::current_dir()
        .ok()
        .map(|dir| dir.as_os_str().encode_wide().chain(once(0)).collect::<Vec<u16>>());
    let cwd_ptr = cwd
        .as_ref()
        .map(|value| value.as_ptr())
        .unwrap_or(ptr::null());

    let result = unsafe {
        ShellExecuteW(
            0,
            operation.as_ptr(),
            exe.as_ptr(),
            ptr::null(),
            cwd_ptr,
            SW_SHOWNORMAL,
        )
    };
    std::process::exit(if result > 32 { 0 } else { 1 });
}

#[cfg(target_os = "windows")]
fn remove_window_border(cc: &eframe::CreationContext<'_>) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    const GWL_STYLE: i32 = -16;
    const WS_MAXIMIZEBOX: isize = 0x0001_0000;
    const WS_THICKFRAME: isize = 0x0004_0000;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;

    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;

    #[link(name = "user32")]
    extern "system" {
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, index: i32, value: isize) -> isize;
        fn SetWindowPos(
            hwnd: isize,
            insert_after: isize,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            flags: u32,
        ) -> i32;
    }

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            attribute: u32,
            value: *const core::ffi::c_void,
            size: u32,
        ) -> i32;
    }

    let Ok(handle) = cc.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return;
    };
    let hwnd = win32.hwnd.get();

    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        let fixed_style = style & !(WS_THICKFRAME | WS_MAXIMIZEBOX);
        if fixed_style != style {
            SetWindowLongPtrW(hwnd, GWL_STYLE, fixed_style);
            SetWindowPos(
                hwnd,
                0,
                0,
                0,
                0,
                0,
                SWP_NOSIZE
                    | SWP_NOMOVE
                    | SWP_NOZORDER
                    | SWP_NOACTIVATE
                    | SWP_FRAMECHANGED,
            );
        }

        DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&DWMWA_COLOR_NONE as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
    }
}

