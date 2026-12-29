//! What the system says of the machine and of this process: the processor, the memory,
//! the files and the disks (decision 0105). What it does not say is `None`.
//!
//! It is Linux that says it, in `/proc` and in the cgroup (version 2). With a limit there,
//! as a container has, what counts is the limit, and what the cgroup that has it uses.

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::process::{Resource, getrlimit};
use rustix::time::{ClockId, clock_gettime};

/// Gives what a file says, if it is there. The tests have files of their own.
type Files<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Those of the system.
pub fn system(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// How much was worked until a moment: what was done between two is their difference.
#[derive(Debug, Clone)]
pub struct Worked {
    at: Instant,
    /// How many processors the machine has, and how long they were busy and in all, in a
    /// unit of its own.
    machine: Option<(usize, u64, u64)>,
    /// How many there are to use, if there is a limit, and how long they were used.
    limit: Option<(f64, Duration)>,
    /// How long this process used them.
    process: Duration,
}

/// The processor, between two moments.
#[derive(Debug, PartialEq)]
pub struct Processor {
    pub limited: bool,
    pub cores: Option<f64>,
    /// Which part of them was busy, from 0 to 1, and which this process kept so.
    pub used: Option<f64>,
    pub used_by_server: Option<f64>,
}

impl Worked {
    pub fn now(files: Files<'_>) -> Worked {
        let machine = files("/proc/stat").and_then(|stat| processors(&stat));
        let limit = limit(files, "cpu.max", |text| {
            let (quota, period) = text.trim().split_once(' ')?;
            Some(quota.parse::<f64>().ok()? / period.parse::<f64>().ok()?)
        });
        // One that is more than the machine has limits nothing.
        let limit = limit.filter(|(cores, _)| machine.is_none_or(|(has, ..)| *cores < has as f64));
        let limit = limit.and_then(|(cores, group)| {
            let used = field(&files(&format!("{group}/cpu.stat"))?, "usage_usec")?;
            Some((cores, Duration::from_micros(used)))
        });
        let process = clock_gettime(ClockId::ProcessCPUTime);
        Worked {
            at: Instant::now(),
            machine,
            limit,
            process: Duration::try_from(process).unwrap_or_default(),
        }
    }

    /// What was done since an earlier moment.
    pub fn since(&self, before: &Worked) -> Processor {
        let took = self.at.duration_since(before.at).as_secs_f64();
        let of_the_machine = self.machine.map(|(cores, ..)| cores as f64);
        let cores = self.limit.map(|(cores, _)| cores).or(of_the_machine);
        let part = |now: Duration, before: Duration| {
            let could = took * cores.filter(|cores| *cores > 0.0)?;
            let used = now.saturating_sub(before).as_secs_f64();
            (could > 0.0).then(|| (used / could).min(1.0))
        };
        let used = match (self.limit, before.limit) {
            (Some((_, now)), Some((_, before))) => part(now, before),
            (Some(_), None) => None,
            (None, _) => self.machine.zip(before.machine).and_then(|(now, before)| {
                let all = now.2.checked_sub(before.2).filter(|all| *all > 0)?;
                Some(now.1.saturating_sub(before.1) as f64 / all as f64)
            }),
        };
        Processor {
            limited: self.limit.is_some(),
            cores,
            used,
            used_by_server: part(self.process, before.process),
        }
    }
}

/// How many processors `/proc/stat` has, how long they were busy and how long in all.
fn processors(stat: &str) -> Option<(usize, u64, u64)> {
    let mut lines = stat.lines().take_while(|line| line.starts_with("cpu"));
    let all = lines.next()?.split_whitespace().skip(1);
    // user, nice, system, idle, iowait, irq, softirq and steal. The two after them are in
    // the first two already.
    let all: Vec<u64> = all.take(8).map_while(|time| time.parse().ok()).collect();
    let idle = all.get(3)? + all.get(4)?;
    let total = all.iter().sum::<u64>();
    Some((lines.count(), total.saturating_sub(idle), total))
}

/// The least of a limit, of the cgroup of this process and those above it, and the folder of
/// the one that has it. `read` gives none for `max`.
fn limit(files: Files<'_>, name: &str, read: fn(&str) -> Option<f64>) -> Option<(f64, String)> {
    let groups = files("/proc/self/cgroup")?;
    let own = groups.lines().find_map(|line| line.strip_prefix("0::"))?;
    // One that is outside of what a container sees begins with `/..`.
    let own = if own.contains("..") { "/" } else { own };
    let above = Path::new(own).ancestors().filter_map(Path::to_str);
    let limits = above.filter_map(|group| {
        let group = format!("/sys/fs/cgroup{}", group.trim_end_matches('/'));
        Some((read(&files(&format!("{group}/{name}"))?)?, group))
    });
    limits.min_by(|(one, _), (other, _)| one.total_cmp(other))
}

/// The number of a field in lines of a name and a number, as `MemTotal: 5 kB` or `file 5`.
fn field(text: &str, name: &str) -> Option<u64> {
    let mut lines = text.lines().filter_map(|line| {
        let (field, rest) = line.split_once([' ', ':'])?;
        (field == name).then(|| rest.split_whitespace().next())?
    });
    lines.next()?.parse().ok()
}

/// The memory, in bytes.
#[derive(Debug, PartialEq)]
pub struct Memory {
    pub limited: bool,
    pub total: Option<u64>,
    pub used: Option<u64>,
    /// What this process has in it.
    pub server: Option<u64>,
}

pub fn memory(files: Files<'_>) -> Memory {
    let kib = |text: &str, name| Some(field(text, name)? << 10);
    let machine = files("/proc/meminfo").unwrap_or_default();
    let total = kib(&machine, "MemTotal");
    let limit = limit(files, "memory.max", |text| text.trim().parse().ok());
    let limit = limit.map(|(bytes, group)| (bytes as u64, group));
    let limit = limit.filter(|(bytes, _)| total.is_none_or(|total| *bytes < total));
    let server = files("/proc/self/status").and_then(|status| kib(&status, "VmRSS"));
    match limit {
        Some((bytes, group)) => {
            let read = |name| files(&format!("{group}/{name}"));
            let current: Option<u64> =
                read("memory.current").and_then(|text| text.trim().parse().ok());
            // What is kept of files and nobody uses is given to who asks for memory.
            let kept = read("memory.stat").and_then(|stat| field(&stat, "inactive_file"));
            Memory {
                limited: true,
                total: Some(bytes),
                used: current.map(|current| current.saturating_sub(kept.unwrap_or(0))),
                server,
            }
        }
        None => Memory {
            limited: false,
            total,
            used: total
                .zip(kib(&machine, "MemAvailable"))
                .map(|(total, free)| total.saturating_sub(free)),
            server,
        },
    }
}

/// The mean load of the machine in 1, 5 and 15 minutes.
pub fn load(files: Files<'_>) -> Option<[f64; 3]> {
    let load = files("/proc/loadavg")?;
    let means: Vec<f64> = (load.split_whitespace().take(3))
        .map_while(|mean| mean.parse().ok())
        .collect();
    means.try_into().ok()
}

/// How many files this process has open, and how many it may.
pub fn open_files() -> (Option<u64>, Option<u64>) {
    // One of them is the folder that is being read.
    let open = std::fs::read_dir("/proc/self/fd").ok();
    let open = open.map(|files| (files.count() as u64).saturating_sub(1));
    (open, getrlimit(Resource::Nofile).current)
}

/// A disk, in bytes, and what it is used for.
#[derive(Debug)]
pub struct Disk {
    device: u64,
    pub used_for: Vec<&'static str>,
    pub total: u64,
    pub used: u64,
    /// What who is no administrator may still write.
    pub free: u64,
}

/// The disks that these folders are in, once each. One that cannot be looked at is left out.
pub fn disks(folders: &[(&'static str, impl AsRef<Path>)]) -> Vec<Disk> {
    let mut disks: Vec<Disk> = Vec::new();
    for (used_for, folder) in folders {
        let Ok(device) = std::fs::metadata(folder).map(|folder| folder.dev()) else {
            continue;
        };
        if let Some(disk) = disks.iter_mut().find(|disk| disk.device == device) {
            disk.used_for.push(used_for);
        } else if let Ok(disk) = rustix::fs::statvfs(folder.as_ref()) {
            let bytes = |blocks: u64| blocks.saturating_mul(disk.f_frsize);
            disks.push(Disk {
                device,
                used_for: vec![used_for],
                total: bytes(disk.f_blocks),
                used: bytes(disk.f_blocks.saturating_sub(disk.f_bfree)),
                free: bytes(disk.f_bavail),
            });
        }
    }
    disks
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAT: &str = "cpu  10 0 20 60 10 0 0 0 5 0\ncpu0 5 0 10 30 5 0 0 0 5 0\n\
                        cpu1 5 0 10 30 5 0 0 0 0 0\nintr 5\n";
    const MEMORY: &str = "MemTotal:  1000 kB\nMemFree: 1 kB\nMemAvailable: 400 kB\n";

    fn of<'a>(files: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        |path| {
            let found = files.iter().find(|(name, _)| *name == path);
            found.map(|(_, text)| (*text).to_owned())
        }
    }

    #[test]
    fn without_a_limit_it_is_the_machine() {
        let files = [
            ("/proc/stat", STAT),
            ("/proc/meminfo", MEMORY),
            ("/proc/self/status", "Name:\tserver\nVmRSS:\t  12 kB\n"),
            ("/proc/loadavg", "0.50 1.25 2.00 1/200 7\n"),
            ("/proc/self/cgroup", "0::/a.slice/b.service\n"),
            ("/sys/fs/cgroup/a.slice/b.service/cpu.max", "max 100000\n"),
            ("/sys/fs/cgroup/a.slice/b.service/memory.max", "max\n"),
            // More than there is.
            ("/sys/fs/cgroup/a.slice/memory.max", "99999999\n"),
        ];
        let files = of(&files);
        let before = Worked::now(&files);
        assert_eq!((before.machine, before.limit), (Some((2, 30, 100)), None));
        let mut now = before.clone();
        now.at += Duration::from_secs(10);
        now.machine = Some((2, 60, 200));
        now.process += Duration::from_secs(2);
        let expected = Processor {
            limited: false,
            cores: Some(2.0),
            used: Some(0.3),
            used_by_server: Some(0.1),
        };
        assert_eq!(now.since(&before), expected);
        // Nothing went by: nobody knows.
        assert_eq!(before.since(&before).used, None);
        assert_eq!(before.since(&before).used_by_server, None);
        let expected = Memory {
            limited: false,
            total: Some(1000 << 10),
            used: Some(600 << 10),
            server: Some(12 << 10),
        };
        assert_eq!(memory(&files), expected);
        assert_eq!(load(&files), Some([0.5, 1.25, 2.0]));
    }

    #[test]
    fn the_least_limit_counts_with_what_its_cgroup_uses() {
        let files = [
            ("/proc/stat", STAT),
            ("/proc/meminfo", MEMORY),
            ("/proc/self/cgroup", "1:name=systemd:/x\n0::/a/b\n"),
            ("/sys/fs/cgroup/a/b/cpu.max", "150000 100000\n"),
            ("/sys/fs/cgroup/a/cpu.max", "50000 100000\n"),
            (
                "/sys/fs/cgroup/a/cpu.stat",
                "usage_usec 3000000\nuser_usec 1\n",
            ),
            ("/sys/fs/cgroup/a/b/memory.max", "500000\n"),
            ("/sys/fs/cgroup/a/b/memory.current", "300000\n"),
            (
                "/sys/fs/cgroup/a/b/memory.stat",
                "anon 5\ninactive_file 100000\n",
            ),
        ];
        let files = of(&files);
        let before = Worked::now(&files);
        assert_eq!(before.limit, Some((0.5, Duration::from_secs(3))));
        let mut now = before.clone();
        now.at += Duration::from_secs(10);
        now.limit = Some((0.5, Duration::from_secs(4)));
        now.process += Duration::from_secs(1);
        let expected = Processor {
            limited: true,
            cores: Some(0.5),
            used: Some(0.2),
            used_by_server: Some(0.2),
        };
        assert_eq!(now.since(&before), expected);
        let memory = memory(&files);
        assert!(memory.limited);
        assert_eq!((memory.total, memory.used), (Some(500_000), Some(200_000)));
    }

    #[test]
    fn what_the_system_does_not_say_is_not_known() {
        let none = |_: &str| None;
        let worked = Worked::now(&none);
        let now = worked.since(&worked);
        assert_eq!(
            (now.cores, now.used, now.used_by_server),
            (None, None, None)
        );
        let memory = memory(&none);
        assert_eq!(
            (memory.total, memory.used, memory.server),
            (None, None, None)
        );
        assert_eq!(load(&none), None);
        assert!(disks(&[("configuration", "/there/is/none")]).is_empty());
    }

    #[test]
    fn two_folders_of_a_disk_are_one_disk() {
        let folder = env!("CARGO_MANIFEST_DIR");
        let disks = disks(&[("audit_trail", folder), ("configuration", folder)]);
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].used_for, ["audit_trail", "configuration"]);
        assert!(disks[0].total >= disks[0].used + disks[0].free);
        assert!(disks[0].total > 0);
    }
}
