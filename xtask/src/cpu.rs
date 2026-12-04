//! CPU-specific builds (`--cpu` on `build native`, `dist`, `dev`).
//!
//! | `--cpu`        | rustc                                    | target dir       | package suffix | published |
//! |----------------|------------------------------------------|------------------|----------------|-----------|
//! | avx2 (default) | `.cargo/config.toml`: target-cpu=x86-64-v3 | target/release   | (none)         | GitHub    |
//! | avx512         | RUSTFLAGS=-C target-cpu=x86-64-v4         | target/avx512    | -avx512        | GitHub (Linux) |
//! | native         | RUSTFLAGS=-C target-cpu=native            | target/native    | -native        | local     |
//! | generic        | RUSTFLAGS=-C target-cpu=x86-64            | target/generic   | -compat        | local     |
//!
//! RUSTFLAGS replaces the config's rustflags, and each build has its own target folder, so building
//! one never rebuilds or overwrites another (`target/release` stays the default build).

use std::path::PathBuf;

use crate::runner::root;

pub const CHOICES: &[&str] = &["avx2", "avx512", "native", "generic"];

pub struct CpuTarget {
    pub id: &'static str,
    /// `RUSTFLAGS` for this build; None = the config's default (x86-64-v3).
    pub rustflags: Option<&'static str>,
    /// `--target-dir`; None = `target`.
    pub target_dir: Option<&'static str>,
    /// Appended to the package name.
    pub suffix: &'static str,
    /// CPU flags the binaries need, as `/proc/cpuinfo` names them (checked by `start.sh` and `smoke-dist`).
    pub flags: &'static [&'static str],
    /// Who it is for (README.txt, cpu.txt).
    pub who: &'static str,
}

/// x86-64-v3: AVX, AVX2, BMI1/2, F16C, FMA, LZCNT (`abm`), MOVBE.
const V3: &[&str] = &["avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "abm", "movbe"];
/// x86-64-v4 adds AVX-512 F/BW/CD/DQ/VL.
const V4: &[&str] = &["avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "abm", "movbe", "avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"];

pub fn target(id: &str) -> CpuTarget {
    match id {
        "avx512" => CpuTarget {
            id: "avx512",
            rustflags: Some("-C target-cpu=x86-64-v4"),
            target_dir: Some("target/avx512"),
            suffix: "-avx512",
            flags: V4,
            who: "x86-64 CPUs with AVX-512 (x86-64-v4): Intel Ice Lake / Tiger Lake / Rocket Lake (11th gen Core), Sapphire Rapids and other Xeons, AMD Zen 4 and newer. Faster; not for Intel 12th gen Core and newer (AVX-512 is off there)",
        },
        "native" => CpuTarget {
            id: "native",
            rustflags: Some("-C target-cpu=native"),
            target_dir: Some("target/native"),
            suffix: "-native",
            flags: &[],
            who: "exactly the CPU of the machine that built it (and identical ones); may not start on any other",
        },
        "generic" => CpuTarget {
            id: "generic",
            rustflags: Some("-C target-cpu=x86-64"),
            target_dir: Some("target/generic"),
            suffix: "-compat",
            flags: &[],
            who: "any x86-64 CPU (no vector code: slower), for CPUs without AVX2",
        },
        _ => CpuTarget {
            id: "avx2",
            rustflags: None,
            target_dir: None,
            suffix: "",
            flags: V3,
            who: "x86-64 CPUs with AVX2 (x86-64-v3): Intel Core since 2013 (Haswell) and current Intel and AMD CPUs, AMD since 2015",
        },
    }
}

impl CpuTarget {
    /// Where `cargo build --release` puts this build's programs.
    pub fn bin_dir(&self) -> PathBuf {
        root().join(self.target_dir.unwrap_or("target")).join("release")
    }

}

/// `--cpu` value of a task (default avx2).
pub fn of(v: &crate::tasks::Values) -> CpuTarget {
    target(v.get("cpu").map(String::as_str).unwrap_or("avx2"))
}

#[cfg(target_arch = "x86_64")]
fn has_flag(f: &str) -> bool {
    use std::arch::is_x86_feature_detected as d;
    match f {
        "avx" => d!("avx"),
        "avx2" => d!("avx2"),
        "bmi1" => d!("bmi1"),
        "bmi2" => d!("bmi2"),
        "f16c" => d!("f16c"),
        "fma" => d!("fma"),
        "abm" => d!("lzcnt"),
        "movbe" => d!("movbe"),
        "avx512f" => d!("avx512f"),
        "avx512bw" => d!("avx512bw"),
        "avx512cd" => d!("avx512cd"),
        "avx512dq" => d!("avx512dq"),
        "avx512vl" => d!("avx512vl"),
        _ => false,
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn has_flag(_: &str) -> bool {
    false
}

/// `cpu.txt` in a package: which build it is and what it needs.
pub fn cpu_txt(t: &CpuTarget) -> String {
    format!(
        "build: {}\nrustflags: {}\nflags: {}\nfor: {}\n",
        t.id,
        t.rustflags.unwrap_or("-C target-cpu=x86-64-v3"),
        t.flags.join(" "),
        t.who
    )
}

/// Reads `flags:` from a package's `cpu.txt` (empty if none).
pub fn flags_of_cpu_txt(text: &str) -> Vec<String> {
    text.lines().find_map(|l| l.strip_prefix("flags:")).map(|f| f.split_whitespace().map(str::to_string).collect()).unwrap_or_default()
}

/// The flags this machine lacks (names as in `/proc/cpuinfo`).
pub fn missing_flags(flags: &[String]) -> Vec<String> {
    flags.iter().filter(|f| !has_flag(f)).cloned().collect()
}
