//! Which SIMD instructions this binary was compiled for, and a start-up check that the CPU has
//! them. Release packages are built for x86-64-v3 (AVX2, `.cargo/config.toml`) or x86-64-v4
//! (AVX-512, `cargo xtask dist --cpu avx512`); Plonky3's BabyBear field uses its vectorized code only
//! when compiled with those features. On a CPU without them the program would die with a bare
//! "illegal instruction"; `cpu_guard` says what is wrong instead. (The package's start script checks
//! first; this is the second line for the programs run directly.)

/// `"avx512"`, `"avx2"` or `"none"` (scalar field arithmetic): the vector code this build uses.
pub const fn simd_level() -> &'static str {
    if cfg!(target_feature = "avx512f") {
        "avx512"
    } else if cfg!(target_feature = "avx2") {
        "avx2"
    } else {
        "none"
    }
}

/// What this CPU supports: `(avx2, avx512)` (both false off x86-64).
pub fn cpu_has() -> (bool, bool) {
    #[cfg(target_arch = "x86_64")]
    {
        (std::arch::is_x86_feature_detected!("avx2"), std::arch::is_x86_feature_detected!("avx512f"))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        (false, false)
    }
}

/// `{"simd":"avx2","cpu":{"avx2":true,"avx512":true}}`: the build and what this CPU supports, as
/// printed by `aggregator --build-info` (works even where the build cannot run).
pub fn build_info_json() -> String {
    let (avx2, avx512) = cpu_has();
    format!(r#"{{"simd":"{}","cpu":{{"avx2":{avx2},"avx512":{avx512}}}}}"#, simd_level())
}

/// Exit with a clear message if this binary needs CPU features the machine does not have.
/// Call it first in `main`.
pub fn cpu_guard() {
    #[cfg(target_arch = "x86_64")]
    {
        let missing: &str = if cfg!(target_feature = "avx512f") && !std::arch::is_x86_feature_detected!("avx512f") {
            "AVX-512 (avx512f)"
        } else if cfg!(target_feature = "avx2") && !std::arch::is_x86_feature_detected!("avx2") {
            "AVX2"
        } else {
            ""
        };
        if !missing.is_empty() {
            eprintln!(
                "error: this build of voter-stark needs a CPU with {missing}, which this machine does not have.\n\
                 Use the standard package (needs AVX2: Intel 2013+ / AMD 2015+), or build for this machine:\n\
                 cargo xtask build native --cpu generic   (or: cargo xtask dist --cpu generic)"
            );
            std::process::exit(2);
        }
    }
}
