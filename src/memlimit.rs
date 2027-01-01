//! How much memory this process may use (its cgroup v2 limit), and what
//! the parts that grow with it take of that: the edge cache's memory tier
//! is sized from it, so that a node under `MemoryHigh=` is not throttled
//! by the kernel for holding a cache larger than the limit itself.

use std::path::Path;

/// Where cgroup v2 is mounted.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// What the memory tier of the edge cache may take of the limit.
const CACHE_SHARE: u64 = 4;
/// The least the memory tier is cut to, however low the limit.
pub const CACHE_FLOOR: usize = 32 << 20;

/// The cgroup v2 path of this process, from `/proc/self/cgroup`: the
/// `0::<path>` line (the unified hierarchy). None on a host with cgroup v1 only.
pub fn cgroup_path(proc_self_cgroup: &str) -> Option<&str> {
    proc_self_cgroup.lines().find_map(|l| l.strip_prefix("0::")).map(str::trim).filter(|p| p.starts_with('/'))
}

/// A `memory.high` / `memory.max` value: bytes, or None for `max` (no limit)
/// and for anything unreadable.
pub fn parse_limit(value: &str) -> Option<u64> {
    value.trim().parse::<u64>().ok().filter(|&n| n > 0)
}

/// The memory limit of the cgroup at `path` and of every cgroup above it
/// (a limit on a parent holds for its children too): at each level
/// `memory.high`, where the kernel starts throttling, and `memory.max`,
/// where it reclaims or kills; the lowest of all of them. `read` gives a file's contents (relative to the
/// cgroup mount), None when it cannot be read.
pub fn limit_of(path: &str, read: impl Fn(&str) -> Option<String>) -> Option<u64> {
    let mut lowest: Option<u64> = None;
    let mut dir = path.trim_end_matches('/');
    loop {
        let level = ["memory.high", "memory.max"].iter().filter_map(|file| read(&format!("{dir}/{file}")).as_deref().and_then(parse_limit)).min();
        if let Some(limit) = level {
            lowest = Some(lowest.map_or(limit, |l| l.min(limit)));
        }
        if dir.is_empty() {
            return lowest;
        }
        dir = &dir[..dir.rfind('/').unwrap_or(0)];
    }
}

/// This process's memory limit (see [`limit_of`]), None when it has none or
/// it cannot be found.
pub fn own_limit() -> Option<u64> {
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = cgroup_path(&cgroup)?;
    limit_of(path, |file| std::fs::read_to_string(Path::new(CGROUP_ROOT).join(file.trim_start_matches('/'))).ok())
}

/// The memory of the machine, `MemTotal` of `/proc/meminfo`.
pub fn installed() -> Option<u64> {
    let info = std::fs::read_to_string("/proc/meminfo").ok()?;
    info.lines().find_map(|l| l.strip_prefix("MemTotal:"))?.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()?.checked_mul(1024)
}

/// The size of the cache's memory tier: what was asked for, but no more
/// than a quarter of the memory limit (and never cut below [`CACHE_FLOOR`]).
pub fn cache_bytes(configured: usize, limit: Option<u64>) -> usize {
    match limit {
        Some(limit) => {
            let cap = usize::try_from(limit / CACHE_SHARE).unwrap_or(usize::MAX).max(CACHE_FLOOR);
            configured.min(cap)
        }
        None => configured,
    }
}

/// The allocator and how it hands memory back, for the log at startup.
#[cfg(target_os = "linux")]
pub fn allocator() -> String {
    use tikv_jemalloc_ctl::raw;
    // SAFETY: these `opt.*` names are jemalloc's, of these types (bool, ssize_t)
    let (background, dirty, muzzy) = unsafe {
        (
            raw::read::<bool>(b"opt.background_thread\0").ok(),
            raw::read::<isize>(b"opt.dirty_decay_ms\0").ok(),
            raw::read::<isize>(b"opt.muzzy_decay_ms\0").ok(),
        )
    };
    let show = |v: Option<String>| v.unwrap_or_else(|| "?".into());
    format!(
        "jemalloc (background_thread {}, dirty_decay_ms {}, muzzy_decay_ms {})",
        show(background.map(|b| b.to_string())),
        show(dirty.map(|d| d.to_string())),
        show(muzzy.map(|m| m.to_string()))
    )
}

#[cfg(not(target_os = "linux"))]
pub fn allocator() -> String {
    "the system allocator".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[cfg(target_os = "linux")]
    #[test]
    fn jemalloc_takes_its_options() {
        // the global allocator and its `_rjem_malloc_conf` (src/main.rs) are this binary's, tests included
        if std::env::var_os("_RJEM_MALLOC_CONF").is_some() {
            return;
        }
        assert_eq!(allocator(), "jemalloc (background_thread true, dirty_decay_ms 5000, muzzy_decay_ms 0)");
    }

    const MIB: u64 = 1 << 20;

    fn files(list: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = list.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |f| map.get(f).cloned()
    }

    #[test]
    fn finds_the_unified_cgroup() {
        assert_eq!(cgroup_path("0::/system.slice/fucf.service\n"), Some("/system.slice/fucf.service"));
        // hybrid hosts list the v1 controllers too
        assert_eq!(cgroup_path("12:memory:/system.slice/fucf.service\n0::/system.slice/fucf.service\n"), Some("/system.slice/fucf.service"));
        assert_eq!(cgroup_path("0::/\n"), Some("/"));
        assert_eq!(cgroup_path("4:memory:/x\n3:cpu:/x\n"), None);
        assert_eq!(cgroup_path(""), None);
    }

    #[test]
    fn reads_limits() {
        assert_eq!(parse_limit("272629760\n"), Some(260 * MIB));
        assert_eq!(parse_limit("max\n"), None);
        assert_eq!(parse_limit(""), None);
        assert_eq!(parse_limit("0"), None);
    }

    #[test]
    fn memory_high_first_then_memory_max_then_the_parents() {
        let unit = "/system.slice/fucf.service";
        // what install-node.sh sets: MemoryHigh below MemoryMax
        let set = files(&[
            ("/system.slice/fucf.service/memory.high", "272629760\n"),
            ("/system.slice/fucf.service/memory.max", "335544320\n"),
            ("/system.slice/memory.high", "max\n"),
            ("/system.slice/memory.max", "max\n"),
        ]);
        assert_eq!(limit_of(unit, set), Some(260 * MIB));
        // MemoryMax alone
        let max_only = files(&[("/system.slice/fucf.service/memory.high", "max"), ("/system.slice/fucf.service/memory.max", "335544320")]);
        assert_eq!(limit_of(unit, max_only), Some(320 * MIB));
        // none at all, or nothing readable
        let none = files(&[("/system.slice/fucf.service/memory.high", "max"), ("/system.slice/fucf.service/memory.max", "max")]);
        assert_eq!(limit_of(unit, none), None);
        assert_eq!(limit_of(unit, files(&[])), None);
        // MemoryMax below MemoryHigh (a misconfiguration, but the kernel goes by the lower)
        let inverted = files(&[("/system.slice/fucf.service/memory.high", "536870912"), ("/system.slice/fucf.service/memory.max", "335544320")]);
        assert_eq!(limit_of(unit, inverted), Some(320 * MIB));
        // a tighter parent (a container, a slice) holds for the unit too
        let parent = files(&[("/system.slice/fucf.service/memory.high", "1073741824"), ("/system.slice/memory.max", "536870912")]);
        assert_eq!(limit_of(unit, parent), Some(512 * MIB));
        // in a container's own cgroup namespace the process is at the root
        let root = files(&[("/memory.max", "536870912")]);
        assert_eq!(limit_of("/", &root), Some(512 * MIB));
        assert_eq!(limit_of(unit, root), Some(512 * MIB));
    }

    #[test]
    fn the_cache_takes_a_quarter_of_the_limit() {
        let mib = |n: u64| (n * MIB) as usize;
        // the default 512 MiB under MemoryHigh=260M, 450M and 700M
        assert_eq!(cache_bytes(mib(512), Some(260 * MIB)), mib(65));
        assert_eq!(cache_bytes(mib(512), Some(450 * MIB)), mib(450) / 4);
        assert_eq!(cache_bytes(mib(512), Some(700 * MIB)), mib(175));
        // what fits is left as it is
        assert_eq!(cache_bytes(mib(64), Some(700 * MIB)), mib(64));
        // no limit: as configured
        assert_eq!(cache_bytes(mib(512), None), mib(512));
        // a tiny limit cuts it to the floor, not below
        assert_eq!(cache_bytes(mib(512), Some(64 * MIB)), CACHE_FLOOR);
        // but a cache asked to be smaller than the floor stays so
        assert_eq!(cache_bytes(mib(8), Some(64 * MIB)), mib(8));
    }
}
