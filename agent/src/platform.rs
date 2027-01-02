use anyhow::{Context, Result, bail, ensure};
use std::fs;
use std::path::Path;

pub const HOOKS: [(&str, &str, &str); 4] = [
    ("sched", "sched_process_exit", "on_exit"),
    ("sched", "sched_process_fork", "on_fork"),
    ("sched", "sched_process_exec", "on_exec"),
    ("sock", "inet_sock_set_state", "on_state"),
];

// Only data fields read directly by ebpf/events.c are layout-sensitive.
const SOCKET_FIELDS: [(&str, usize, usize); 10] = [
    ("skaddr", 8, 8),
    ("newstate", 20, 4),
    ("sport", 24, 2),
    ("dport", 26, 2),
    ("family", 28, 2),
    ("protocol", 30, 2),
    ("saddr", 32, 4),
    ("daddr", 36, 4),
    ("saddr_v6", 40, 16),
    ("daddr_v6", 56, 16),
];

fn field_matches(format: &str, name: &str, offset: usize, size: usize) -> bool {
    format.lines().any(|line| {
        let mut columns = line.split(';').map(str::trim);
        let field = columns
            .next()
            .and_then(|decl| decl.strip_prefix("field:"))
            .and_then(|decl| decl.split_whitespace().last())
            .and_then(|decl| decl.split('[').next());
        field == Some(name)
            && columns.next() == Some(format!("offset:{offset}").as_str())
            && columns.next() == Some(format!("size:{size}").as_str())
    })
}

fn check_layout(root: &Path) -> Result<bool> {
    let mut short_fork = false;
    for (group, event, _) in HOOKS {
        let dir = root.join(group).join(event);
        fs::read_to_string(dir.join("id"))
            .with_context(|| format!("cannot read {group}/{event}/id"))?
            .trim()
            .parse::<u32>()?;
        let format = fs::read_to_string(dir.join("format"))
            .with_context(|| format!("cannot read {group}/{event}/format"))?;
        match event {
            "sched_process_fork" => {
                short_fork = field_matches(&format, "child_pid", 20, 4);
                ensure!(
                    short_fork || field_matches(&format, "child_pid", 44, 4),
                    "unsupported sched_process_fork child_pid layout"
                );
            }
            "inet_sock_set_state" => {
                for (field, offset, size) in SOCKET_FIELDS {
                    ensure!(
                        field_matches(&format, field, offset, size),
                        "unsupported inet_sock_set_state {field} layout"
                    );
                }
            }
            _ => {}
        }
    }
    Ok(short_fork)
}

fn supported_release(release: &str) -> bool {
    let mut parts = release.split('.');
    match (
        parts.next().and_then(|x| x.parse::<u32>().ok()),
        parts.next().and_then(|x| x.parse::<u32>().ok()),
    ) {
        (Some(major), Some(minor)) => (major, minor) >= (5, 15),
        _ => false,
    }
}

fn has_caps(status: &str) -> bool {
    let Some(caps) = status
        .lines()
        .find_map(|s| s.strip_prefix("CapEff:"))
        .and_then(|raw| u64::from_str_radix(raw.trim(), 16).ok())
    else {
        return false;
    };
    const REQUIRED: u64 = (1 << 38) | (1 << 39);
    caps & REQUIRED == REQUIRED || caps & (1 << 21) != 0
}

pub fn check() -> Result<bool> {
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "requires x86_64 Linux"
    );
    let release = fs::read_to_string("/proc/sys/kernel/osrelease")?;
    ensure!(supported_release(&release), "Linux 5.15 or newer required");
    let capabilities = has_caps(&fs::read_to_string("/proc/self/status")?);
    let root = [
        "/sys/kernel/tracing/events",
        "/sys/kernel/debug/tracing/events",
    ]
    .into_iter()
    .map(Path::new)
    .find(|p| p.is_dir())
    .context("tracefs events missing or inaccessible (mount tracefs and grant read access)")
    .and_then(check_layout);
    if !capabilities {
        let detail = root.err().map(|e| format!("; {e:#}")).unwrap_or_default();
        bail!("missing effective CAP_BPF and/or CAP_PERFMON{detail}")
    }
    root
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fail_closed() {
        assert!(supported_release("6.18.6-generic"));
        assert!(!supported_release("5.14.20"));
        assert!(!supported_release("invalid"));
        assert!(!has_caps("CapEff:\t0000008000000000"));
        assert!(has_caps("CapEff:\t000000c000000000"));
    }
    #[test]
    fn validates_array_layout() {
        let line = "\tfield:__u8 saddr_v6[16];\toffset:40;\tsize:16;\tsigned:0;";
        assert!(field_matches(line, "saddr_v6", 40, 16));
        assert!(!field_matches(line, "saddr", 40, 16));
        assert!(!field_matches(line, "saddr_v6", 44, 16));
    }
}
