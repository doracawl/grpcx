//! Congestion-control law: the selectable algorithm and the
//! integer CUBIC curve helpers.

/// Congestion-control algorithm (RFC 9002 §7 base
/// machinery; the growth/reduction law is selectable).
/// CUBIC is the default per the v4 bootstrap charter
/// ("CUBIC default, NewReno fallback").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CongestionAlgorithm {
    /// RFC 9438: β = 0.7, cubic regrowth around the last
    /// congestion point, fast convergence, TCP-friendly
    /// region (which governs at loopback RTTs — K sits
    /// seconds out, so the Reno estimator leads).
    #[default]
    Cubic,
    /// RFC 9002 §7 sample algorithm: halve on loss, linear
    /// recovery. The phase-2 behavior, kept as fallback.
    NewReno,
}

/// Integer cube root: the largest `r` with `r³ ≤ n`
/// (binary search, ~21 iterations, u128 cubes — no floats;
/// `no_std`).
pub(crate) fn icbrt(n: u64) -> u64 {
    // ∛(u64::MAX) < 2 642 246.
    let (mut lo, mut hi) = (0u64, 2_642_246u64);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if (mid as u128).pow(3) <= n as u128 {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// CUBIC window at `d_ms` milliseconds from the curve's
/// inflection point K (signed: negative = concave approach
/// below `w_max`, positive = convex probe above it), in
/// bytes. `W(t) = w_max + C·(t−K)³` with C = 0.4 seg/s³ =
/// 4·(d_ms)³/10¹⁰ segments.
pub(crate) fn cubic_window(w_max_bytes: usize, d_ms: i64, budget: usize) -> usize {
    let cube = (d_ms as i128).pow(3);
    let delta = (4 * cube * budget as i128) / 10_000_000_000;
    let w = w_max_bytes as i128 + delta;
    if w < 0 { 0 } else { w as usize }
}

/// CUBIC K in ms: time to regain `w_max` after a β = 0.7
/// reduction — `K = ∛(w_max_seg·(1−β)/C)` seconds =
/// `∛(0.75·w_max_seg)·1000` ms = `∛(750 000 000·w_max_seg)`.
pub(crate) fn cubic_k_ms(w_max_bytes: usize, budget: usize) -> u64 {
    let w_max_seg = (w_max_bytes / budget.max(1)) as u64;
    icbrt(750_000_000 * w_max_seg)
}
