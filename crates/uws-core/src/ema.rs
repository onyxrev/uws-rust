//! Deterministic integer EMA state for nudged weights (RFC-0001 §7.1).
//!
//! Floating-point arithmetic is forbidden: the transition blends the
//! current value toward the nudged value by a fixed-point `alpha`
//! (parts per million), with integer arithmetic only. The readout
//! divides with truncation toward zero and saturates into `int32`.

/// Default EMA weight (§7.1): `alpha = 0.5`, i.e. 500,000 ppm.
pub const DEFAULT_EMA_ALPHA_PPM: u64 = 500_000;

/// Upper bound on a valid `alpha` in parts-per-million (§7.1):
/// `alpha ∈ [0, 1]` with at most six fractional digits. `0` (read-only)
/// is valid and handled separately.
pub const ALPHA_PPM_LIMIT: u64 = 1_000_000;

/// The fixed-point scale of `alpha`: parts per million (§7.1).
const PPM_SCALE: u64 = 1_000_000;

/// The round-half-away-from-zero bias: `PPM_SCALE / 2` (§7.1).
const PPM_HALF: u64 = 500_000;

/// Scale a signed gap `d` by `alpha_ppm / 1_000_000`, rounding half away
/// from zero (§7.1). Pure `i64`/`u64` arithmetic: `|d| ≤ 2^32 + 1` and
/// `alpha_ppm ≤ 1_000_000`, so the product is at most ~4.3 × 10^15 —
/// comfortably inside `i64`.
fn blend(alpha_ppm: u64, d: i64) -> i64 {
    if d >= 0 {
        ((alpha_ppm * (d as u64) + PPM_HALF) / PPM_SCALE) as i64
    } else {
        -(((alpha_ppm * d.unsigned_abs() + PPM_HALF) / PPM_SCALE) as i64)
    }
}

/// Per-weight EMA state.
///
/// Invariants (with `alpha_ppm == 0`, or `1 <= alpha_ppm <= LIMIT`):
/// * the stored value stays between the observed nudged values
///   (convexity), so `|numerator| <= 2^31 + 1` — no `i64` overflow can
///   occur (§7.1 structural bound);
/// * `denominator == 1` after any update (§7.1); a greater denominator
///   can only be loaded from state written by another rule and is
///   consumed by the readout on the next update.
///
/// `alpha_ppm = 0` declares the state frozen (read-only, §7.1):
/// `nudge` is a no-op and `head` never changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmaState {
    pub numerator: i64,
    pub denominator: u64,
    pub alpha_ppm: u64,
}

impl EmaState {
    /// Genesis state for the first nudge of a weight (value `v`), at the
    /// default weight.
    pub fn genesis(value: i32) -> Self {
        Self::with_alpha(value, DEFAULT_EMA_ALPHA_PPM)
    }

    /// Genesis state with an explicit EMA weight (parts per million).
    pub fn with_alpha(value: i32, alpha_ppm: u64) -> Self {
        debug_assert!(alpha_ppm == 0 || alpha_ppm <= ALPHA_PPM_LIMIT);
        Self {
            numerator: i64::from(value),
            denominator: 1,
            alpha_ppm,
        }
    }

    /// Apply one nudge (value `v`), per the §7.1 transition:
    ///
    /// ```c
    /// int64_t x = head;                          // current value
    /// int64_t d = (int64_t)v - x;                // signed gap
    /// int64_t delta = round_half_away(alpha_ppm * d / 1_000_000);
    /// numerator   = x + delta;
    /// denominator = 1;
    /// ```
    ///
    /// `alpha = 1` (1,000,000 ppm) makes `delta = d` exactly — every
    /// update is total replacement. With `alpha_ppm = 0` the state is
    /// frozen (read-only): this is a no-op.
    pub fn nudge(&mut self, value: i32) {
        if self.alpha_ppm == 0 {
            return;
        }
        let x = self.value();
        let delta = blend(self.alpha_ppm, i64::from(value) - x);
        self.numerator = x + delta;
        self.denominator = 1;
    }

    /// The current value: truncation toward zero (a denominator greater
    /// than `1` — state written by another rule — is consumed here).
    fn value(&self) -> i64 {
        debug_assert!(self.denominator > 0);
        self.numerator / self.denominator as i64
    }

    /// Current HEAD value: integer division truncating toward zero,
    /// saturating into `int32` (§7.1).
    pub fn head(&self) -> i32 {
        debug_assert!(self.denominator > 0);
        (self.numerator / self.denominator as i64).clamp(i64::from(i32::MIN), i64::from(i32::MAX))
            as i32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_state() {
        let st = EmaState::genesis(5);
        assert_eq!(
            st,
            EmaState {
                numerator: 5,
                denominator: 1,
                alpha_ppm: DEFAULT_EMA_ALPHA_PPM
            }
        );
        assert_eq!(st.head(), 5);
        assert_eq!(DEFAULT_EMA_ALPHA_PPM, 500_000);
        assert_eq!(ALPHA_PPM_LIMIT, 1_000_000);
    }

    #[test]
    fn readout_truncates_toward_zero_negative() {
        // Legacy-shaped state: -7 over 2 -> -3.5 -> -3.
        let st = EmaState {
            numerator: -7,
            denominator: 2,
            alpha_ppm: DEFAULT_EMA_ALPHA_PPM,
        };
        assert_eq!(st.head(), -3);
    }

    #[test]
    fn readout_truncates_toward_zero_positive() {
        // Legacy-shaped state: 7 over 2 -> 3.
        let st = EmaState {
            numerator: 7,
            denominator: 2,
            alpha_ppm: DEFAULT_EMA_ALPHA_PPM,
        };
        assert_eq!(st.head(), 3);
    }

    #[test]
    fn alpha_one_is_exact_total_replacement() {
        // §7.1: alpha = 1 -> delta = v - x exactly, every update.
        let mut st = EmaState::with_alpha(10, ALPHA_PPM_LIMIT);
        assert_eq!((st.numerator, st.denominator), (10, 1));
        for v in [7, -3, 0, i32::MAX, i32::MIN, 42] {
            st.nudge(v);
            assert_eq!(st.numerator, i64::from(v), "total replacement of {v}");
            assert_eq!(st.denominator, 1);
            assert_eq!(st.head(), v);
        }
        // Even from a legacy-shaped starting state.
        let mut st = EmaState {
            numerator: 1600,
            denominator: 16, // value 100
            alpha_ppm: ALPHA_PPM_LIMIT,
        };
        st.nudge(7);
        assert_eq!((st.numerator, st.denominator), (7, 1));
    }

    #[test]
    fn blend_rounds_half_away_from_zero() {
        // delta(0.5 * 1) = 0.5 -> away from zero -> 1 (the anti-stall
        // bias); delta(0.5 * 3) = 1.5 -> 2; delta(0.5 * 2) = 1 exact.
        assert_eq!(blend(500_000, 1), 1);
        assert_eq!(blend(500_000, 3), 2);
        assert_eq!(blend(500_000, 2), 1);
        // Sign symmetry: delta(+d) == -delta(-d), exactly.
        for d in [1i64, 3, 5, 100, 2_147_483_647, 2_147_483_648] {
            assert_eq!(blend(900_000, d), -blend(900_000, -d), "d = {d}");
        }
    }

    #[test]
    fn blend_never_overshoots_the_gap() {
        // Convexity (§7.1): |delta| <= |d| for every alpha.
        for alpha in [1u64, 1_000, 500_000, 999_999, 1_000_000] {
            for d in [-2_147_483_648i64, -7, -1, 0, 1, 7, 2_147_483_648] {
                let delta = blend(alpha, d);
                assert!(
                    delta.unsigned_abs() <= d.unsigned_abs(),
                    "alpha {alpha} d {d}"
                );
            }
        }
    }

    #[test]
    fn half_alpha_blends_and_never_stalls() {
        // The anti-stall bias: a single unit of movement happens even
        // when the scaled gap is exactly half (0 -> 1 in one nudge),
        // and a moving target converges in finitely many steps.
        let mut st = EmaState::with_alpha(0, 500_000);
        st.nudge(1);
        assert_eq!(st.head(), 1, "no fixed-point stall at half");
        st.nudge(1);
        assert_eq!(st.head(), 1, "exactly stable at the target");

        // Rising from 0 toward 10, alpha = 0.5, away-rounded deltas:
        // 0 -> 5 -> 8 -> 9 -> 10 -> 10 (exact fixed point).
        let mut st = EmaState::with_alpha(0, 500_000);
        for expected in [5, 8, 9, 10, 10] {
            st.nudge(10);
            assert_eq!(st.head(), expected);
        }

        // Falling back toward 0: 10 -> 5 -> 2 -> 1 -> 0 (sign-symmetric
        // mirror of the rise, meeting 0 exactly — no sticky residue).
        for expected in [5, 2, 1, 0] {
            st.nudge(0);
            assert_eq!(st.head(), expected);
        }
        st.nudge(0);
        assert_eq!(st.head(), 0);
    }

    #[test]
    fn converges_to_constant_exactly() {
        // alpha >= 0.5: repeated constant input reaches the constant
        // exactly (the scaled gap rounds away from zero at every step)
        // and then stays (delta becomes 0 at the fixed point).
        for alpha in [500_000, 900_000, 1_000_000] {
            let mut st = EmaState::with_alpha(0, alpha);
            for _ in 0..64 {
                st.nudge(100);
            }
            assert_eq!(st.head(), 100, "alpha {alpha}");
            st.nudge(100);
            assert_eq!(st.head(), 100);
        }
        // Small alpha converges to within a rounding quantum of the
        // target (|v - x| < 0.5/alpha scales below the half bias) and
        // then holds stable — classic fixed-point EMA behavior, no
        // oscillation.
        let mut st = EmaState::with_alpha(0, 100_000);
        for _ in 0..128 {
            st.nudge(100);
        }
        let settled = st.head();
        assert!((95..=100).contains(&settled), "settled at {settled}");
        for _ in 0..16 {
            st.nudge(100);
            assert_eq!(st.head(), settled, "stable, no oscillation");
        }
    }

    #[test]
    fn decay_after_regime_change() {
        // Warm to 100, then zero-nudges decay geometrically toward 0
        // and reach it exactly in finitely many steps (no stall).
        let mut st = EmaState::with_alpha(100, 500_000);
        for _ in 0..32 {
            st.nudge(100);
        }
        assert_eq!(st.head(), 100);
        let mut steps_to_zero = 0;
        while st.head() != 0 && steps_to_zero < 64 {
            st.nudge(0);
            steps_to_zero += 1;
        }
        assert_eq!(st.head(), 0, "reached zero in {steps_to_zero} steps");
        assert!(steps_to_zero <= 16, "geometric decay, ~log2(100) + bias");
    }

    #[test]
    fn extreme_constants_are_stable_without_overflow() {
        for &v in &[i32::MAX, i32::MIN] {
            for alpha in [500_000, 1_000_000] {
                let mut st = EmaState::with_alpha(v, alpha);
                assert_eq!(st.head(), v);
                for _ in 0..60 {
                    st.nudge(v);
                    assert_eq!(st.head(), v);
                }
                // Convexity bound (§7.1): |numerator| <= 2^31 + 1.
                assert!(st.numerator.unsigned_abs() <= (1u64 << 31) + 1);
            }
        }
    }

    #[test]
    fn legacy_denominator_is_consumed_by_the_readout() {
        // State written by another rule (denominator > 1) blends from
        // its readout value and collapses the denominator to 1.
        let mut st = EmaState {
            numerator: 1600,
            denominator: 16, // value 100
            alpha_ppm: 500_000,
        };
        st.nudge(0); // 100 + round_away(0.5 * -100) = 100 - 50 = 50
        assert_eq!((st.numerator, st.denominator), (50, 1));
        assert_eq!(st.head(), 50);
    }

    #[test]
    fn alpha_zero_freezes_the_state() {
        // alpha_ppm = 0 declares a read-only weight: nudges are no-ops.
        let mut st = EmaState::with_alpha(5, 0);
        assert_eq!(st.head(), 5);
        for _ in 0..10 {
            st.nudge(-9);
            assert_eq!(
                st,
                EmaState {
                    numerator: 5,
                    denominator: 1,
                    alpha_ppm: 0
                }
            );
        }
        assert_eq!(st.head(), 5);
    }

    #[test]
    fn readout_saturates_at_i32_bounds() {
        let high = EmaState {
            numerator: i64::from(i32::MAX) + 5,
            denominator: 1,
            alpha_ppm: DEFAULT_EMA_ALPHA_PPM,
        };
        assert_eq!(high.head(), i32::MAX);

        let low = EmaState {
            numerator: i64::from(i32::MIN) - 5,
            denominator: 1,
            alpha_ppm: DEFAULT_EMA_ALPHA_PPM,
        };
        assert_eq!(low.head(), i32::MIN);
    }

    #[test]
    fn blend_overflow_is_impossible() {
        // The structural bound exercised at its extremes: the widest
        // possible gap scaled by the full alpha stays far inside i64.
        let widest = blend(1_000_000, 2_147_483_648);
        assert_eq!(widest, 2_147_483_648);
        // The largest intermediate product: alpha * |d| + bias.
        assert_eq!(
            1_000_000u64 * 2_147_483_649 + 500_000,
            2_147_483_649_500_000u64
        );
    }
}
