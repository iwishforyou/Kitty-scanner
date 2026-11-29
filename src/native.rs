use std::path::Path;

#[derive(Clone, Debug)]
pub struct NativeModule {
    pub name: String,
    pub path: String,
    pub base: usize,
    pub size: usize,
}

#[derive(Clone, Debug)]
pub struct ManualImage {
    pub base: usize,
    pub region_size: usize,
    pub image_size: u64,
    pub machine: u16,
}

#[derive(Clone, Debug)]
pub struct MemoryRegion {
    pub base: usize,
    pub size: usize,
    pub protection: u32,
    pub region_type: u32,
}

#[derive(Clone, Debug, Default)]
pub struct NativeScan {
    pub modules: Vec<NativeModule>,
    pub manual_images: Vec<ManualImage>,
    pub rwx_regions: Vec<MemoryRegion>,
}

#[cfg(windows)]
pub fn scan(pid: u32, mut progress: impl FnMut(f32)) -> Result<NativeScan, String> {
    use std::ffi::c_void;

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

    #[link(name = "psapi")]
    extern "system" {
        fn EnumProcessModulesEx(
            process: *mut c_void,
            modules: *mut *mut c_void,
            size: u32,
            needed: *mut u32,
            filter: u32,
        ) -> i32;
        fn GetModuleFileNameExW(
            process: *mut c_void,
            module: *mut c_void,
            filename: *mut u16,
            size: u32,
        ) -> u32;
        fn GetModuleInformation(
            process: *mut c_void,
            module: *mut c_void,
            info: *mut ModuleInfo,
            size: u32,
        ) -> i32;
    }

    #[repr(C)]
    struct ModuleInfo {
        base: *mut c_void,
        size: u32,
        entry: *mut c_void,
    }

    #[repr(C)]
    struct MemoryBasicInformation {
        base: *mut c_void,
        allocation_base: *mut c_void,
        allocation_protect: u32,
        _padding1: u32,
        region_size: usize,
        state: u32,
        protect: u32,
        region_type: u32,
        _padding2: u32,
    }

    const PROCESS_VM_READ: u32 = 0x0010;
    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const LIST_MODULES_ALL: u32 = 0x03;
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_IMAGE: u32 = 0x1000000;
    const PAGE_EXECUTE: u32 = 0x10;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;

    let handle = unsafe {
        let handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
        if handle.is_null() {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
                0,
                pid,
            )
        } else {
            handle
        }
    };
    if handle.is_null() {
        return Err("Windows denied access to the process for native scanning.".to_owned());
    }

    let result = (|| {
        let mut modules = Vec::new();
        let mut capacity = 1024usize;
        loop {
            let mut handles = vec![std::ptr::null_mut(); capacity];
            let mut needed = 0u32;
            let ok = unsafe {
                EnumProcessModulesEx(
                    handle,
                    handles.as_mut_ptr(),
                    (capacity * std::mem::size_of::<*mut c_void>()) as u32,
                    &mut needed,
                    LIST_MODULES_ALL,
                )
            };
            if ok == 0 {
                return Err("Could not enumerate the process's native modules.".to_owned());
            }
            let needed_count =
                needed as usize / std::mem::size_of::<*mut c_void>();
            if needed_count > capacity {
                capacity = needed_count + 16;
                continue;
            }
            handles.truncate(needed_count);
            for module in handles {
                let mut info = ModuleInfo {
                    base: std::ptr::null_mut(),
                    size: 0,
                    entry: std::ptr::null_mut(),
                };
                let info_ok = unsafe {
                    GetModuleInformation(
                        handle,
                        module,
                        &mut info,
                        std::mem::size_of::<ModuleInfo>() as u32,
                    )
                };
                if info_ok == 0 {
                    continue;
                }
                let mut name_buffer = vec![0u16; 32_768];
                let length = unsafe {
                    GetModuleFileNameExW(
                        handle,
                        module,
                        name_buffer.as_mut_ptr(),
                        name_buffer.len() as u32,
                    )
                };
                if length == 0 {
                    continue;
                }
                let path = String::from_utf16_lossy(&name_buffer[..length as usize]);
                let name = Path::new(&path)
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.clone());
                modules.push(NativeModule {
                    name,
                    path,
                    base: info.base as usize,
                    size: info.size as usize,
                });
            }
            break;
        }
        modules.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.base.cmp(&b.base)));
        modules.dedup_by(|a, b| a.base == b.base && a.path == b.path);

        progress(0.45);

        let mut manual_images = Vec::new();
        let mut rwx_regions = Vec::new();
        let mut address = 0usize;
        loop {
            let mut info = MemoryBasicInformation {
                base: std::ptr::null_mut(),
                allocation_base: std::ptr::null_mut(),
                allocation_protect: 0,
                _padding1: 0,
                region_size: 0,
                state: 0,
                protect: 0,
                region_type: 0,
                _padding2: 0,
            };
            let queried = unsafe {
                VirtualQueryEx(
                    handle,
                    address as *const c_void,
                    &mut info,
                    std::mem::size_of::<MemoryBasicInformation>(),
                )
            };
            if queried == 0 {
                break;
            }
            let base = info.base as usize;
            let size = info.region_size;
            let executable = matches!(
                info.protect & 0xFF,
                PAGE_EXECUTE
                    | PAGE_EXECUTE_READ
                    | PAGE_EXECUTE_READWRITE
                    | PAGE_EXECUTE_WRITECOPY
            );
            let writable_executable = matches!(
                info.protect & 0xFF,
                PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
            );
            if info.state == MEM_COMMIT
                && info.protect & 0x100 == 0
                && writable_executable
                && size >= 0x1000
            {
                rwx_regions.push(MemoryRegion {
                    base,
                    size,
                    protection: info.protect,
                    region_type: info.region_type,
                });
            }
            if info.state == MEM_COMMIT
                && info.protect & 0x100 == 0
                && executable
                && info.region_type != MEM_IMAGE
                && size >= 0x1000
            {
                let read_size = size.min(0x1000);
                let mut buffer = vec![0u8; read_size];
                let mut read = 0usize;
                let ok = unsafe {
                    ReadProcessMemory(
                        handle,
                        base as *const c_void,
                        buffer.as_mut_ptr() as *mut c_void,
                        read_size,
                        &mut read,
                    )
                };
                if ok != 0 && read >= 0x40 {
                    if let Some((offset, image_size, machine)) =
                        find_pe(&buffer[..read])
                    {
                        manual_images.push(ManualImage {
                            base: base + offset,
                            region_size: size,
                            image_size,
                            machine,
                        });
                    }
                }
            }

            let next = base.saturating_add(size);
            if next <= address {
                break;
            }
            address = next;
            if address > 0x7FFF_FFFF_FFFF {
                break;
            }
        }
        manual_images.sort_by_key(|image| image.base);
        manual_images.dedup_by_key(|image| image.base);
        rwx_regions.retain(|region| {
            !manual_images.iter().any(|image| {
                image.base >= region.base && image.base < region.base.saturating_add(region.size)
            })
        });
        rwx_regions.sort_by_key(|region| region.base);
        rwx_regions.dedup_by_key(|region| region.base);

        progress(1.0);
        Ok(NativeScan {
            modules,
            manual_images,
            rwx_regions,
        })
    })();

    unsafe {
        CloseHandle(handle);
    }
    result
}

#[cfg(not(windows))]
pub fn scan(_pid: u32, _progress: impl FnMut(f32)) -> Result<NativeScan, String> {
    Err("Native code scanning is Windows-only.".to_owned())
}

#[cfg(windows)]
fn find_pe(data: &[u8]) -> Option<(usize, u64, u16)> {
    if data.len() < 0x40 {
        return None;
    }
    let last = data.len().saturating_sub(0x40);
    let mut offset = 0usize;
    while offset <= last {
        if data[offset] == b'M' && data[offset + 1] == b'Z' {
            if let Some(result) = parse_pe_at(data, offset) {
                return Some(result);
            }
        }
        offset += 4;
    }
    None
}

#[cfg(windows)]
fn parse_pe_at(data: &[u8], offset: usize) -> Option<(usize, u64, u16)> {
    if offset + 0x40 > data.len() {
        return None;
    }
    let header = u32::from_le_bytes(data[offset + 0x3C..offset + 0x40].try_into().ok()?) as usize;
    if header < 0x40 {
        return None;
    }
    let pe = offset.checked_add(header)?;
    if pe + 0x40 > data.len() || &data[pe..pe + 4] != b"PE\0\0" {
        return None;
    }
    let coff = pe + 4;
    let machine = u16::from_le_bytes(data[coff..coff + 2].try_into().ok()?);
    if !matches!(machine, 0x14C | 0x8664 | 0xAA64) {
        return None;
    }
    let sections = u16::from_le_bytes(data[coff + 2..coff + 4].try_into().ok()?);
    if sections == 0 || sections > 96 {
        return None;
    }
    let optional_size =
        u16::from_le_bytes(data[coff + 16..coff + 18].try_into().ok()?) as usize;
    let optional = coff + 20;
    if optional_size < 0x40 || optional + 0x40 > data.len() {
        return None;
    }
    let magic = u16::from_le_bytes(data[optional..optional + 2].try_into().ok()?);
    if !matches!(magic, 0x10B | 0x20B) {
        return None;
    }
    let image_size =
        u32::from_le_bytes(data[optional + 56..optional + 60].try_into().ok()?) as u64;
    if image_size == 0 || image_size > 0x4000_0000 {
        return None;
    }
    Some((offset, image_size, machine))
}
