//! Deterministic integer EMA state for nudged weights (RFC-0001 §7.1).
//!
//! Floating-point arithmetic is forbidden: the state is an `int64`
//! numerator over a `uint64` denominator, updated by integer adds and a
//! halving that divides with truncation toward zero. The readout divides
//! the same way and saturates into `int32`.

/// Default halving threshold for the denominator (§7.1).
pub const DEFAULT_MAX_DEN: u64 = 32;

/// Upper bound on a valid `max_den` (RFC-0001 §7.1): immediately before
/// a halving the numerator can legitimately reach `max_den * 2^31`, so
/// this bound keeps it inside `int64` with headroom. `0` (read-only) is
/// valid and handled separately.
pub const MAX_DEN_LIMIT: u64 = 1 << 31;

/// Per-weight EMA state.
///
/// Invariants (with `max_den == 0`, or `1 <= max_den <= MAX_DEN_LIMIT`):
/// * `1 <= denominator <= max_den` after every `nudge`,
/// * `|numerator| <= max_den * 2^31`, so no `int64` overflow can occur.
///
/// `max_den = 0` declares the state frozen (read-only, RFC-0001 §7.1):
/// `nudge` is a no-op and `head` never changes.
///
/// `denominator` MUST be greater than zero; `head` divides by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmaState {
    pub numerator: i64,
    pub denominator: u64,
    pub max_den: u64,
}

impl EmaState {
    /// Genesis state for the first nudge of a weight (value `v`).
    pub fn genesis(value: i32) -> Self {
        Self::with_max_den(value, DEFAULT_MAX_DEN)
    }

    /// Genesis state with an explicit halving threshold.
    pub fn with_max_den(value: i32, max_den: u64) -> Self {
        debug_assert!(max_den == 0 || max_den <= MAX_DEN_LIMIT);
        Self {
            numerator: i64::from(value),
            denominator: 1,
            max_den,
        }
    }

    /// Apply one nudge (value `v`), per the default rule of §7.1:
    ///
    /// ```c
    /// numerator   += v;
    /// denominator += 1;
    /// if (denominator >= max_den) {
    ///     numerator = numerator / 2;             // truncation toward zero
    ///     denominator = max(denominator >> 1, 1);
    /// }
    /// ```
    ///
    /// The halving divides (truncating toward zero) rather than shifting:
    /// an arithmetic right shift would floor `-1 >> 1` to `-1` forever,
    /// pinning near-zero negative weights at `-1` while `+1` decayed to
    /// `0` — a sticky sign bias (§7.1).
    ///
    /// With `max_den = 0` the state is frozen (read-only): this is a no-op.
    pub fn nudge(&mut self, value: i32) {
        if self.max_den == 0 {
            return;
        }
        self.numerator += i64::from(value);
        self.denominator += 1;
        if self.denominator >= self.max_den {
            self.numerator /= 2; // truncates toward zero, like `head`
            self.denominator = (self.denominator >> 1).max(1);
        }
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
                max_den: DEFAULT_MAX_DEN
            }
        );
        assert_eq!(st.head(), 5);
        assert_eq!(DEFAULT_MAX_DEN, 32);
    }

    #[test]
    fn readout_truncates_toward_zero_negative() {
        // -3 then -4 -> numerator -7 over denominator 2 -> -3.5 -> -3.
        let mut st = EmaState::genesis(-3);
        st.nudge(-4);
        assert_eq!((st.numerator, st.denominator), (-7, 2));
        assert_eq!(st.head(), -3);
    }

    #[test]
    fn readout_truncates_toward_zero_positive() {
        // 3 then 4 -> 7 / 2 -> 3.
        let mut st = EmaState::genesis(3);
        st.nudge(4);
        assert_eq!((st.numerator, st.denominator), (7, 2));
        assert_eq!(st.head(), 3);
    }

    #[test]
    fn halving_truncates_toward_zero() {
        // The decay halving truncates toward zero, exactly like the
        // readout (§7.1): -5 -> -2 and +5 -> +2, symmetric in sign. An
        // arithmetic right shift would floor -5 to -3 and, worse, leave
        // a sticky -1 behind (since -1 >> 1 == -1).
        let mut st = EmaState {
            numerator: -5,
            denominator: 31,
            max_den: 32,
        };
        st.nudge(0);
        assert_eq!((st.numerator, st.denominator), (-2, 16)); // trunc(-2.5) = -2

        let mut st = EmaState {
            numerator: 5,
            denominator: 31,
            max_den: 32,
        };
        st.nudge(0);
        assert_eq!((st.numerator, st.denominator), (2, 16)); // trunc(2.5) = 2
    }

    #[test]
    fn halving_is_sign_symmetric_near_zero() {
        // -1 and +1 both decay to 0 under repeated halving (§7.1). The
        // floor shift would pin the negative side at -1 forever
        // (-1 >> 1 == -1) while +1 decayed to 0 (+1 >> 1 == 0).
        let mut neg = EmaState {
            numerator: -1,
            denominator: 32,
            max_den: 32,
        };
        let mut pos = EmaState {
            numerator: 1,
            denominator: 32,
            max_den: 32,
        };
        for _ in 0..8 {
            neg.nudge(0);
            pos.nudge(0);
            assert_eq!(neg.numerator, -pos.numerator);
            assert_eq!(neg.head(), -pos.head());
        }
        assert_eq!((neg.numerator, neg.head()), (0, 0));
        assert_eq!((pos.numerator, pos.head()), (0, 0));
    }

    #[test]
    fn constant_input_is_exactly_stable() {
        let mut st = EmaState::genesis(10);
        assert_eq!(st.head(), 10);
        for _ in 0..50 {
            st.nudge(10);
            assert_eq!(st.head(), 10);
        }
        // After warm-up the denominator oscillates in [16, 32].
        assert!((16..=32).contains(&st.denominator));
    }

    #[test]
    fn extreme_constants_are_stable_without_overflow() {
        for &v in &[i32::MAX, i32::MIN] {
            let mut st = EmaState::genesis(v);
            assert_eq!(st.head(), v);
            for _ in 0..60 {
                st.nudge(v);
                assert_eq!(st.head(), v);
            }
            // |numerator| <= max_den * 2^31 with max_den = 32.
            assert!(st.numerator.unsigned_abs() <= 32 * (1u64 << 31));
        }
    }

    #[test]
    fn decay_after_regime_change() {
        // Warm up to a just-halved state: 31 nudges after genesis brings the
        // denominator to 32 and halves back to 16 with numerator 1600.
        let mut st = EmaState::genesis(100);
        for _ in 0..31 {
            st.nudge(100);
        }
        assert_eq!((st.numerator, st.denominator), (1600, 16));
        assert_eq!(st.head(), 100);

        // Each cycle of 16 zero-nudges halves the numerator: HEAD decays
        // geometrically, truncating toward zero, never below zero.
        for expected in [50, 25, 12, 6, 3, 1, 0] {
            for _ in 0..16 {
                st.nudge(0);
            }
            assert_eq!(st.head(), expected);
        }
    }

    #[test]
    fn denominator_stays_bounded_under_random_input() {
        let mut seed = 0x853C_49E6_748F_EA9Du64;
        let mut st = EmaState::genesis(0);
        for _ in 0..10_000 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            st.nudge(seed as u32 as i32);
            assert!((1..=32).contains(&st.denominator));
            assert!(st.numerator.unsigned_abs() <= 32 * (1u64 << 31));
        }
    }

    #[test]
    fn max_den_one_gives_half_life_ema() {
        // max_den = 1: every nudge halves, an EMA with alpha = 1/2.
        let mut st = EmaState::with_max_den(10, 1);
        st.nudge(6); // (10 + 6) / 2 = 8
        assert_eq!((st.numerator, st.denominator), (8, 1));
        st.nudge(7); // (8 + 7) / 2 = 7 (truncation toward zero)
        assert_eq!(st.head(), 7);
        st.nudge(-20); // (7 - 20) / 2 = -6.5 -> truncates to -6
        assert_eq!(st.head(), -6);
    }

    #[test]
    fn max_den_zero_freezes_the_state() {
        // max_den = 0 declares a read-only weight: nudges are no-ops.
        let mut st = EmaState::with_max_den(5, 0);
        assert_eq!(st.head(), 5);
        for _ in 0..10 {
            st.nudge(-9);
            assert_eq!(
                st,
                EmaState {
                    numerator: 5,
                    denominator: 1,
                    max_den: 0
                }
            );
        }
        assert_eq!(st.head(), 5);
    }

    #[test]
    fn max_den_two_cycles_denominator() {
        let mut st = EmaState::with_max_den(10, 2);
        st.nudge(10); // (20, 2) -> halve -> (10, 1)
        assert_eq!((st.numerator, st.denominator), (10, 1));
        st.nudge(0); // (10, 2) -> halve -> (5, 1)
        assert_eq!((st.numerator, st.denominator), (5, 1));
    }

    #[test]
    fn max_den_at_the_limit_is_safe() {
        // RFC-0001 §7.1 upper bound: at max_den = 2^31 the peak
        // numerator (max_den * 2^31 = 2^62) stays inside int64.
        let mut st = EmaState::with_max_den(i32::MAX, MAX_DEN_LIMIT);
        assert_eq!(MAX_DEN_LIMIT, 1u64 << 31);
        for _ in 0..100 {
            st.nudge(i32::MAX);
        }
        // 101 constant nudges: far from any halving (the denominator
        // would need 2^31 nudges), and comfortably inside int64.
        assert!(st.numerator <= (MAX_DEN_LIMIT as i64) * (1 << 31));
        assert_eq!(st.head(), i32::MAX);
    }

    #[test]
    fn readout_saturates_at_i32_bounds() {
        let high = EmaState {
            numerator: i64::from(i32::MAX) + 5,
            denominator: 1,
            max_den: DEFAULT_MAX_DEN,
        };
        assert_eq!(high.head(), i32::MAX);

        let low = EmaState {
            numerator: i64::from(i32::MIN) - 5,
            denominator: 1,
            max_den: DEFAULT_MAX_DEN,
        };
        assert_eq!(low.head(), i32::MIN);
    }
}
