//! The benchmarks' report file, in perf-report's format, version 1
//! (<https://github.com/tinkworks/perf-report/blob/main/docs/report.md>).
//!
//! Each benchmark run with `--report FILE` adds its metrics to that file, so the runs of several make
//! one report. Built with the feature `work-count` they add how many bytes the scan read per input
//! byte, which is the same on every machine; without it, the speed. Never both: counting takes time.

use std::path::Path;

use serde_json::{Value, json};

/// Adds the speed of the metric `name` to the report at `path`.
#[cfg(not(feature = "work-count"))]
pub(crate) fn add_speed(path: &Path, name: &str, mib_per_second: f64) -> Result<(), String> {
    add(path, &format!("{name}: speed"), mib_per_second, "MiB/s", "higher")
}

/// Runs `scan` over `input_len` bytes and adds how many bytes it read for each to the report at `path`.
#[cfg(feature = "work-count")]
pub(crate) fn add_count(path: &Path, name: &str, input_len: usize, scan: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    let mut result = Ok(());
    let read = erk_scan::bytes_read(|| result = scan());
    result?;
    if read == 0 || input_len == 0 {
        return Err(format!("{name}: {read} bytes counted for {input_len} of input"));
    }
    add(path, &format!("{name}: bytes read per input byte"), read as f64 / input_len as f64, "bytes/byte", "lower")
}

/// Adds one metric to the report at `path`, or starts one there.
fn add(path: &Path, name: &str, value: f64, unit: &str, better: &str) -> Result<(), String> {
    let at = |err: &dyn std::fmt::Display| format!("{}: {err}", path.display());
    let report = match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|err| at(&err))?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => json!({"version": 1, "machine": machine()?, "metrics": []}),
        Err(err) => return Err(at(&err)),
    };
    let report = with_metric(report, name, value, unit, better).map_err(|err| at(&err))?;
    std::fs::write(path, format!("{report:#}\n")).map_err(|err| at(&err))
}

/// `report` with one more metric. perf-report refuses a name twice and a value that is no number.
fn with_metric(mut report: Value, name: &str, value: f64, unit: &str, better: &str) -> Result<Value, String> {
    if !value.is_finite() {
        return Err(format!("{name:?} is {value}"));
    }
    let metrics = report.get_mut("metrics").and_then(Value::as_array_mut).ok_or("not a report")?;
    if metrics.iter().any(|metric| metric.get("name").and_then(Value::as_str) == Some(name)) {
        return Err(format!("already has {name:?}"));
    }
    metrics.push(json!({"name": name, "value": value, "unit": unit, "better": better}));
    Ok(report)
}

/// The kind of machine this is, named as perf-report itself names it. An error on Windows, which has
/// neither of the sources read here.
fn machine() -> Result<Value, String> {
    if cfg!(target_os = "windows") {
        return Err("can't describe a Windows machine for a report".to_owned());
    }
    let (cpu, memory) = if cfg!(target_os = "macos") {
        (sysctl("machdep.cpu.brand_string")?, sysctl("hw.memsize")?.parse::<u64>().ok())
    } else {
        let read = |path: &str| std::fs::read_to_string(path).map_err(|err| format!("{path}: {err}"));
        // Arm's cpuinfo has no name for the model.
        let cpu = field(&read("/proc/cpuinfo")?, "model name").unwrap_or(std::env::consts::ARCH).to_owned();
        (cpu, memory_bytes(&read("/proc/meminfo")?))
    };
    let memory = memory.ok_or("can't read how much memory there is")?;
    let cpus = std::thread::available_parallelism().map_err(|err| format!("can't count the cpus: {err}"))?;
    Ok(json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "cpu": cpu,
        "cpus": cpus.get(),
        "memory_gib": memory.saturating_add(1 << 29) >> 30,
    }))
}

#[expect(clippy::disallowed_methods, reason = "macOS names its processor through sysctl; reading it directly takes unsafe code")]
fn sysctl(name: &str) -> Result<String, String> {
    let out = std::process::Command::new("/usr/sbin/sysctl").args(["-n", name]).output().map_err(|err| format!("sysctl {name}: {err}"))?;
    if !out.status.success() {
        return Err(format!("sysctl {name}: {}", out.status));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// The value of the first line of `text` that is `key: value`.
fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().filter_map(|line| line.split_once(':')).find(|(k, _)| k.trim() == key).map(|(_, value)| value.trim())
}

fn memory_bytes(meminfo: &str) -> Option<u64> {
    field(meminfo, "MemTotal")?.strip_suffix("kB")?.trim().parse::<u64>().ok()?.checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_has_the_fields_perf_report_reads_and_no_other() {
        let empty = json!({"version": 1, "machine": {"os": "an os"}, "metrics": []});
        let one = with_metric(empty, "scan: speed", 12.5, "MiB/s", "higher").expect("adds");
        let report = with_metric(one, "scan: bytes", 4.0, "bytes/byte", "lower").expect("adds");
        assert_eq!(
            report,
            json!({
                "version": 1,
                "machine": {"os": "an os"},
                "metrics": [
                    {"name": "scan: speed", "value": 12.5, "unit": "MiB/s", "better": "higher"},
                    {"name": "scan: bytes", "value": 4.0, "unit": "bytes/byte", "better": "lower"},
                ],
            })
        );
    }

    #[test]
    fn a_machine_has_the_fields_perf_report_reads_and_no_other_or_is_refused_on_windows() {
        let machine = machine();
        if cfg!(target_os = "windows") {
            assert!(machine.is_err());
            return;
        }
        let machine = machine.expect("this machine");
        let machine = machine.as_object().expect("an object");
        let mut fields: Vec<&str> = machine.keys().map(String::as_str).collect();
        fields.sort_unstable();
        assert_eq!(fields, ["arch", "cpu", "cpus", "memory_gib", "os"]);
        assert!(machine.get("cpu").and_then(Value::as_str).is_some_and(|cpu| !cpu.is_empty()));
        assert!(machine.get("cpus").and_then(Value::as_u64).is_some_and(|cpus| cpus > 0));
    }

    #[test]
    fn a_name_twice_a_value_that_is_no_number_and_another_file_are_refused() {
        let one = with_metric(json!({"metrics": []}), "a", 1.0, "MiB/s", "higher").expect("adds");
        assert!(with_metric(one.clone(), "a", 2.0, "MiB/s", "higher").is_err());
        assert!(with_metric(one, "b", f64::INFINITY, "MiB/s", "higher").is_err());
        assert!(with_metric(json!([]), "a", 1.0, "MiB/s", "higher").is_err());
    }

    #[test]
    fn memory_is_read_from_meminfo() {
        assert_eq!(memory_bytes("MemTotal:       32795852 kB\nMemFree: 1 kB\n"), Some(32_795_852 * 1024));
        assert_eq!(memory_bytes("MemFree: 1 kB\n"), None);
    }
}
