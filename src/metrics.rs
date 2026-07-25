use serde::Serialize;
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Clone, Debug, Default, Serialize)]
pub struct DiskMetrics {
    pub path: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub free_bytes: u64,
    pub used_percent: f32,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SystemMetrics {
    pub host_name: String,
    pub cpu_used_percent: Option<f32>,
    pub ram_used_percent: Option<f32>,
    pub ram_total_bytes: u64,
    pub ram_available_bytes: u64,
    pub disk_count: usize,
    pub disks: Vec<DiskMetrics>,
    pub sampled_at_ms: u64,
    pub error: Option<String>,
}

#[derive(Default)]
struct CpuSample {
    idle: u64,
    total: u64,
}

pub fn start_monitor(snapshot: Arc<RwLock<SystemMetrics>>) {
    tokio::spawn(async move {
        let mut previous_cpu = None;
        loop {
            let metrics = collect(&mut previous_cpu);
            *snapshot.write().await = metrics;
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });
}

fn collect(previous_cpu: &mut Option<CpuSample>) -> SystemMetrics {
    #[cfg(windows)]
    {
        collect_windows(previous_cpu)
    }
    #[cfg(not(windows))]
    {
        let _ = previous_cpu;
        SystemMetrics {
            host_name: std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_else(|_| "unknown".to_owned()),
            sampled_at_ms: now_ms(),
            error: Some("Windows system metrics are unavailable on this platform".to_owned()),
            ..SystemMetrics::default()
        }
    }
}

#[cfg(windows)]
fn collect_windows(previous_cpu: &mut Option<CpuSample>) -> SystemMetrics {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows::Win32::System::Threading::GetSystemTimes;
    use windows::core::HSTRING;

    let mut result = SystemMetrics {
        host_name: hostname(),
        sampled_at_ms: now_ms(),
        ..SystemMetrics::default()
    };

    let mut idle = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    if unsafe { GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)) }.is_ok() {
        let idle_ticks = filetime_value(idle);
        let total_ticks = filetime_value(kernel).saturating_add(filetime_value(user));
        if let Some(previous) = previous_cpu.replace(CpuSample {
            idle: idle_ticks,
            total: total_ticks,
        }) {
            let idle_delta = idle_ticks.saturating_sub(previous.idle) as f64;
            let total_delta = total_ticks.saturating_sub(previous.total) as f64;
            if total_delta > 0.0 {
                result.cpu_used_percent =
                    Some(((1.0 - idle_delta / total_delta) * 100.0).clamp(0.0, 100.0) as f32);
            }
        } else {
            // The first sample is a baseline, not a meaningful CPU reading.
            result.error = Some("CPU baseline sample in progress".to_owned());
        }
    }

    let mut memory = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..MEMORYSTATUSEX::default()
    };
    if unsafe { GlobalMemoryStatusEx(&mut memory) }.is_ok() {
        result.ram_total_bytes = memory.ullTotalPhys;
        result.ram_available_bytes = memory.ullAvailPhys;
        if memory.ullTotalPhys > 0 {
            result.ram_used_percent = Some(
                ((memory.ullTotalPhys.saturating_sub(memory.ullAvailPhys) as f64
                    / memory.ullTotalPhys as f64)
                    * 100.0)
                    .clamp(0.0, 100.0) as f32,
            );
        }
    }

    let drives = logical_drives();
    result.disks = drives
        .into_iter()
        .filter_map(|path| {
            let wide = HSTRING::from(&path);
            let mut available = 0u64;
            let mut total = 0u64;
            let mut free = 0u64;
            if unsafe {
                GetDiskFreeSpaceExW(
                    &wide,
                    Some(&mut available),
                    Some(&mut total),
                    Some(&mut free),
                )
            }
            .is_err()
            {
                return None;
            }
            let used_percent = if total == 0 {
                0.0
            } else {
                ((total.saturating_sub(free) as f64 / total as f64) * 100.0) as f32
            };
            Some(DiskMetrics {
                path,
                total_bytes: total,
                available_bytes: available,
                free_bytes: free,
                used_percent,
            })
        })
        .collect();
    result.disk_count = result.disks.len();
    result
}

#[cfg(windows)]
fn hostname() -> String {
    use windows::Win32::System::SystemInformation::{
        ComputerNamePhysicalDnsHostname, GetComputerNameExW,
    };
    let mut buffer = [0u16; 256];
    let mut size = buffer.len() as u32;
    if unsafe {
        GetComputerNameExW(
            ComputerNamePhysicalDnsHostname,
            Some(windows::core::PWSTR(buffer.as_mut_ptr())),
            &mut size,
        )
    }
    .is_ok()
    {
        String::from_utf16_lossy(&buffer[..size as usize])
    } else {
        "unknown".to_owned()
    }
}

#[cfg(windows)]
fn logical_drives() -> Vec<String> {
    use windows::Win32::Storage::FileSystem::GetLogicalDrives;
    let mask = unsafe { GetLogicalDrives() };
    (0..26)
        .filter(|bit| mask & (1u32 << bit) != 0)
        .map(|bit| format!("{}:\\", (b'A' + bit as u8) as char))
        .collect()
}

#[cfg(windows)]
fn filetime_value(value: windows::Win32::Foundation::FILETIME) -> u64 {
    ((value.dwHighDateTime as u64) << 32) | value.dwLowDateTime as u64
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
