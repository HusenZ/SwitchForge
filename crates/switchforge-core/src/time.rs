//! Simulated time. All times are integer picoseconds so that serialization
//! delays at 100+ Gb/s stay exact and event ordering never depends on floats.

/// Picoseconds per second.
pub const PS_PER_SEC: u64 = 1_000_000_000_000;
/// Picoseconds per nanosecond.
pub const PS_PER_NS: u64 = 1_000;

/// Simulated time in picoseconds since the start of the simulation.
pub type SimTime = u64;

/// Time to serialize `bytes` onto a link of `bandwidth_bps` bits per second,
/// rounded up to the next whole picosecond.
///
/// `bandwidth_bps` must be non-zero (configuration validation guarantees this).
pub fn serialization_delay_ps(bytes: u64, bandwidth_bps: u64) -> SimTime {
    debug_assert!(bandwidth_bps > 0);
    let bits = u128::from(bytes) * 8;
    let num = bits * u128::from(PS_PER_SEC);
    let bw = u128::from(bandwidth_bps);
    let ps = num.div_ceil(bw);
    u64::try_from(ps).unwrap_or(u64::MAX)
}

/// Formats picoseconds with an adaptive unit (for human-readable output only).
pub fn format_ps(ps: u64) -> String {
    if ps >= PS_PER_SEC {
        format!("{:.3} s", ps as f64 / PS_PER_SEC as f64)
    } else if ps >= 1_000_000_000 {
        format!("{:.3} ms", ps as f64 / 1e9)
    } else if ps >= 1_000_000 {
        format!("{:.3} us", ps as f64 / 1e6)
    } else if ps >= 1_000 {
        format!("{:.3} ns", ps as f64 / 1e3)
    } else {
        format!("{ps} ps")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_delays() {
        // 1500 bytes at 1 Gb/s = 12 us.
        assert_eq!(serialization_delay_ps(1500, 1_000_000_000), 12_000_000);
        // 64 bytes at 100 Gb/s = 5.12 ns.
        assert_eq!(serialization_delay_ps(64, 100_000_000_000), 5_120);
        // 1 byte at 3 b/s = 8/3 s, rounded up.
        assert_eq!(serialization_delay_ps(1, 3), 2_666_666_666_667);
    }

    #[test]
    fn no_overflow_on_extremes() {
        assert!(serialization_delay_ps(u64::MAX, 1) == u64::MAX);
        assert_eq!(serialization_delay_ps(0, 1), 0);
    }
}
