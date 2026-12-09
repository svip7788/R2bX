use std::time::Instant;

use r2bx_panel::machine::{MachineStatus, NetSpeed, Usage, V2bXStatus};

pub struct StatusCollector {
    prev_cpu: Option<(u64, u64)>,
    prev_net: Option<(u64, u64, Instant)>,
}

impl StatusCollector {
    pub fn new() -> Self {
        Self {
            prev_cpu: read_cpu_ticks(),
            prev_net: read_net_bytes().map(|(r, t)| (r, t, Instant::now())),
        }
    }

    pub fn collect(&mut self) -> MachineStatus {
        let cpu = match (self.prev_cpu, read_cpu_ticks()) {
            (Some((pt, pi)), Some((ct, ci))) if ct > pt => {
                self.prev_cpu = Some((ct, ci));
                let dt = (ct - pt) as f64;
                let di = ci.saturating_sub(pi) as f64;
                (((dt - di) / dt) * 100.0).clamp(0.0, 100.0)
            }
            (_, cur) => {
                self.prev_cpu = cur;
                0.0
            }
        };

        let (mem, swap) = read_meminfo();
        let disk = read_root_disk();
        let net = match (self.prev_net, read_net_bytes()) {
            (Some((pr, pt, ts)), Some((cr, ct))) => {
                let dt = ts.elapsed().as_secs_f64().max(0.1);
                self.prev_net = Some((cr, ct, Instant::now()));
                Some(NetSpeed {
                    in_speed: cr.saturating_sub(pr) as f64 / dt,
                    out_speed: ct.saturating_sub(pt) as f64 / dt,
                })
            }
            (_, cur) => {
                self.prev_net = cur.map(|(r, t)| (r, t, Instant::now()));
                None
            }
        };

        MachineStatus {
            cpu,
            mem,
            swap,
            disk,
            net,
            v2bx: V2bXStatus {
                status: "running".to_string(),
                version: String::new(),
                core: V2bXStatus::CORE,
            },
        }
    }
}

#[cfg(target_os = "linux")]
fn read_cpu_ticks() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/stat").ok()?;
    let line = text.lines().next()?;
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse().ok())
        .collect();
    if nums.len() < 4 {
        return None;
    }
    let total: u64 = nums.iter().sum();
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
    Some((total, idle))
}

#[cfg(not(target_os = "linux"))]
fn read_cpu_ticks() -> Option<(u64, u64)> {
    None
}

#[cfg(target_os = "linux")]
fn read_meminfo() -> (Usage, Usage) {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return (Usage { total: 0, used: 0 }, Usage { total: 0, used: 0 });
    };
    let mut mem_total = 0u64;
    let mut mem_avail = 0u64;
    let mut swap_total = 0u64;
    let mut swap_free = 0u64;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let key = parts.next().unwrap_or("");
        let val_kb: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        match key {
            "MemTotal:" => mem_total = val_kb * 1024,
            "MemAvailable:" => mem_avail = val_kb * 1024,
            "SwapTotal:" => swap_total = val_kb * 1024,
            "SwapFree:" => swap_free = val_kb * 1024,
            _ => {}
        }
    }
    (
        Usage {
            total: mem_total,
            used: mem_total.saturating_sub(mem_avail),
        },
        Usage {
            total: swap_total,
            used: swap_total.saturating_sub(swap_free),
        },
    )
}

#[cfg(not(target_os = "linux"))]
fn read_meminfo() -> (Usage, Usage) {
    (Usage { total: 0, used: 0 }, Usage { total: 0, used: 0 })
}

#[cfg(unix)]
fn read_root_disk() -> Usage {
    use std::ffi::CString;
    let path = CString::new("/").unwrap();
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut st) } == 0 {
        let total = (st.f_blocks as u64).saturating_mul(st.f_frsize as u64);
        let avail = (st.f_bavail as u64).saturating_mul(st.f_frsize as u64);
        return Usage {
            total,
            used: total.saturating_sub(avail),
        };
    }
    Usage { total: 0, used: 0 }
}

#[cfg(not(unix))]
fn read_root_disk() -> Usage {
    Usage { total: 0, used: 0 }
}

#[cfg(target_os = "linux")]
fn read_net_bytes() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/net/dev").ok()?;
    let mut rx = 0u64;
    let mut tx = 0u64;
    for line in text.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim();
        if iface == "lo" || iface.starts_with("docker") || iface.starts_with("veth") {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|s| s.parse().ok())
            .collect();
        if cols.len() >= 9 {
            rx = rx.saturating_add(cols[0]);
            tx = tx.saturating_add(cols[8]);
        }
    }
    Some((rx, tx))
}

#[cfg(not(target_os = "linux"))]
fn read_net_bytes() -> Option<(u64, u64)> {
    None
}
