//! CPU-1 / CPU-4: refuse to run, with a message, on a CPU that lacks a feature
//! this binary was compiled to require — instead of dying with SIGILL.
//!
//! `.cargo/config.toml` compiles the aarch64 targets with `+aes` (the ARMv8
//! Crypto Extension, absent on some ARMv8.0 cores). A binary built with a
//! target feature may execute those instructions anywhere, so the only honest
//! guard is to check the CPU *before* doing any work. `std`'s
//! `is_*_feature_detected!` macros cannot be used for this: they answer
//! `true` at compile time for every feature the build enabled, which is
//! exactly the case being guarded. The check therefore reads the hardware
//! directly — CPUID on x86_64, `AT_HWCAP` on Linux/aarch64.
//!
//! On x86_64 no feature is required any more (the +aes,+avx2,+pclmulqdq floor
//! was removed); the x86_64 arm stays so that re-adding a floor cannot bring
//! back a silent SIGILL. The check runs first in `main`; it is best effort —
//! code that runs before `main` (the Rust runtime's own start-up) is outside it.

/// Features this binary was compiled to require that the running CPU lacks.
/// Empty means the binary can run here.
pub fn missing_features() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut missing: Vec<&'static str> = Vec::new();

    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: CPUID is available on every x86_64 CPU.
        #[allow(unused_variables)]
        let leaf1 = unsafe { std::arch::x86_64::__cpuid(1) };
        #[allow(unused_variables)]
        let max_leaf = unsafe { std::arch::x86_64::__cpuid(0) }.eax;
        #[cfg(target_feature = "aes")]
        if leaf1.ecx & (1 << 25) == 0 {
            missing.push("aes (AES-NI)");
        }
        #[cfg(target_feature = "pclmulqdq")]
        if leaf1.ecx & (1 << 1) == 0 {
            missing.push("pclmulqdq");
        }
        #[cfg(target_feature = "avx2")]
        {
            // AVX2 needs the CPU bit (leaf 7, EBX bit 5) AND OS support for the
            // YMM state (OSXSAVE, leaf 1 ECX bit 27).
            let leaf7_ebx = if max_leaf >= 7 {
                unsafe { std::arch::x86_64::__cpuid_count(7, 0) }.ebx
            } else {
                0
            };
            if leaf7_ebx & (1 << 5) == 0 || leaf1.ecx & (1 << 27) == 0 {
                missing.push("avx2");
            }
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux", target_feature = "aes"))]
    {
        // HWCAP_AES is bit 3 of AT_HWCAP on Linux/aarch64.
        const HWCAP_AES: libc::c_ulong = 1 << 3;
        let hwcap = unsafe { libc::getauxval(libc::AT_HWCAP) };
        if hwcap & HWCAP_AES == 0 {
            missing.push("aes (ARMv8 Crypto Extension)");
        }
    }

    missing
}

/// Exit 1 with a one-line explanation when the CPU lacks a required feature.
pub fn require_supported_cpu() {
    let missing = missing_features();
    if missing.is_empty() {
        return;
    }
    eprintln!(
        "error: this tallow binary was compiled for CPUs with {}, and this CPU does not \
         report {}. Install a build for this CPU, or build from source without that \
         target feature (see docs/ops/platform-build.md).",
        missing.join(", "),
        if missing.len() == 1 { "it" } else { "them" }
    );
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    /// The machine that built and runs the tests can, by definition, run the
    /// binary — so nothing may be reported missing here.
    #[test]
    fn build_host_satisfies_its_own_features() {
        assert!(super::missing_features().is_empty(), "{:?}", super::missing_features());
    }
}
