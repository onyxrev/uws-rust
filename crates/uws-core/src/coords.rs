//! Coordinate math for the 2D `int64 × int64` weight space (RFC-0001 §3).

/// Edge length of a Block, in weights: `2^19 = 524,288`.
pub const BLOCK_DIM: i64 = 1 << 19;

/// Bit mask selecting the local offset within a Block: `2^19 - 1`.
pub const LOCAL_MASK: i64 = 0x7_FFFF;

/// Number of `int32` weights in a Block: `2^38`.
pub const BLOCK_WEIGHTS: u64 = 1 << 38;

/// Raw size of a Block: `2^40` bytes = 1 TiB.
pub const BLOCK_BYTES: u64 = 1 << 40;

/// Exclusive bound on Block coordinates: the valid range is `[-2^44, 2^44 - 1]`.
pub const BLOCK_BOUND: i64 = 1 << 44;

/// Identity of a single 1 TiB Block in the global inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlockId {
    pub x: i64,
    pub y: i64,
}

/// Offset of a weight within its Block: each component in `0 .. 524,288`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LocalCoord {
    pub x: u32,
    pub y: u32,
}

/// Full location of a single weight: owning Block plus local offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WeightCoord {
    pub block: BlockId,
    pub local: LocalCoord,
}

/// Decompose a global coordinate into its owning Block ID and local offset.
///
/// Uses arithmetic right shift (sign-extending, matching RFC-0001 §3.2)
/// and bit masking. Rust's `i64 >>` is an arithmetic shift.
pub fn decompose(x: i64, y: i64) -> WeightCoord {
    WeightCoord {
        block: BlockId {
            x: x >> 19,
            y: y >> 19,
        },
        local: LocalCoord {
            x: (x & LOCAL_MASK) as u32,
            y: (y & LOCAL_MASK) as u32,
        },
    }
}

/// Check the 45-bit signed bounds on a Block ID (RFC-0001 §4.2 rule 2).
pub fn is_valid_block_id(block: BlockId) -> bool {
    (-BLOCK_BOUND..BLOCK_BOUND).contains(&block.x) && (-BLOCK_BOUND..BLOCK_BOUND).contains(&block.y)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decomposed(x: i64, y: i64) -> (BlockId, LocalCoord) {
        let w = decompose(x, y);
        (w.block, w.local)
    }

    #[test]
    fn constants_match_rfc() {
        assert_eq!(BLOCK_DIM, 524_288);
        assert_eq!(LOCAL_MASK, 0x7_FFFF);
        assert_eq!(BLOCK_WEIGHTS, 274_877_906_944);
        assert_eq!(BLOCK_BYTES, 1_099_511_627_776); // 1 TiB
        assert_eq!(BLOCK_BOUND, 1 << 44);
    }

    #[test]
    fn decompose_origin() {
        let (block, local) = decomposed(0, 0);
        assert_eq!(block, BlockId { x: 0, y: 0 });
        assert_eq!(local, LocalCoord { x: 0, y: 0 });
    }

    #[test]
    fn decompose_positive_boundaries() {
        // Last coordinate of block (0, 0) ...
        let (block, local) = decomposed(524_287, 524_287);
        assert_eq!(block, BlockId { x: 0, y: 0 });
        assert_eq!(
            local,
            LocalCoord {
                x: 524_287,
                y: 524_287
            }
        );
        // ... and first coordinate of block (1, 1).
        let (block, local) = decomposed(524_288, 524_288);
        assert_eq!(block, BlockId { x: 1, y: 1 });
        assert_eq!(local, LocalCoord { x: 0, y: 0 });
    }

    #[test]
    fn decompose_negative_coordinates() {
        // -1 is the last cell of block (-1, -1).
        let (block, local) = decomposed(-1, -1);
        assert_eq!(block, BlockId { x: -1, y: -1 });
        assert_eq!(
            local,
            LocalCoord {
                x: 524_287,
                y: 524_287
            }
        );

        // -2^19 is the first cell of block (-1, -1).
        let (block, local) = decomposed(-524_288, -524_288);
        assert_eq!(block, BlockId { x: -1, y: -1 });
        assert_eq!(local, LocalCoord { x: 0, y: 0 });

        // -2^19 - 1 is the last cell of block (-2, -2).
        let (block, local) = decomposed(-524_289, -524_289);
        assert_eq!(block, BlockId { x: -2, y: -2 });
        assert_eq!(
            local,
            LocalCoord {
                x: 524_287,
                y: 524_287
            }
        );
    }

    #[test]
    fn decompose_extremes() {
        // i64::MIN = -(2^63) = -(2^44) * 2^19 exactly.
        let (block, local) = decomposed(i64::MIN, i64::MIN);
        assert_eq!(
            block,
            BlockId {
                x: -(1 << 44),
                y: -(1 << 44)
            }
        );
        assert_eq!(local, LocalCoord { x: 0, y: 0 });

        // i64::MAX = 2^63 - 1 -> block 2^44 - 1, local 2^19 - 1.
        let (block, local) = decomposed(i64::MAX, i64::MAX);
        assert_eq!(
            block,
            BlockId {
                x: (1 << 44) - 1,
                y: (1 << 44) - 1
            }
        );
        assert_eq!(
            local,
            LocalCoord {
                x: 524_287,
                y: 524_287
            }
        );

        // Mixed signs.
        let (block, local) = decomposed(i64::MIN, i64::MAX);
        assert_eq!(
            block,
            BlockId {
                x: -(1 << 44),
                y: (1 << 44) - 1
            }
        );
        assert_eq!(local, LocalCoord { x: 0, y: 524_287 });
    }

    #[test]
    fn decompose_is_exact_inverse_of_recombination() {
        // block * 2^19 + local == original coordinate, checked in i128 so
        // the extremes cannot overflow.
        fn check(x: i64, y: i64) {
            let w = decompose(x, y);
            assert!(w.local.x < 524_288 && w.local.y < 524_288);
            let rx = (w.block.x as i128) * (1i128 << 19) + w.local.x as i128;
            let ry = (w.block.y as i128) * (1i128 << 19) + w.local.y as i128;
            assert_eq!(rx, x as i128, "x = {x}");
            assert_eq!(ry, y as i128, "y = {y}");
        }

        for &(x, y) in &[
            (0i64, 0i64),
            (1, -1),
            (-1, 1),
            (524_287, -524_289),
            (i64::MIN, i64::MAX),
            (i64::MAX, i64::MIN),
        ] {
            check(x, y);
        }

        // Pseudo-random sweep over the full i64 range.
        let mut seed = 0x853C_49E6_748F_EA9Du64;
        for _ in 0..100_000 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let x = seed as i64;
            let y = seed.rotate_left(17) as i64;
            check(x, y);
        }
    }

    #[test]
    fn block_bounds_validation() {
        assert!(is_valid_block_id(BlockId { x: 0, y: 0 }));
        // Inclusive lower bound: -(2^44) is the block owning i64::MIN.
        assert!(is_valid_block_id(BlockId {
            x: -(1 << 44),
            y: 0
        }));
        assert!(is_valid_block_id(BlockId {
            x: 0,
            y: -(1 << 44)
        }));
        assert!(is_valid_block_id(BlockId {
            x: (1 << 44) - 1,
            y: -(1 << 44)
        }));
        assert!(is_valid_block_id(BlockId {
            x: -(1 << 44),
            y: (1 << 44) - 1
        }));
        // One past the upper bound, or below the lower bound, is invalid.
        assert!(!is_valid_block_id(BlockId { x: 1 << 44, y: 0 }));
        assert!(!is_valid_block_id(BlockId { x: 0, y: 1 << 44 }));
        assert!(!is_valid_block_id(BlockId {
            x: -(1 << 44) - 1,
            y: 0
        }));
        assert!(!is_valid_block_id(BlockId {
            x: 0,
            y: -(1 << 44) - 1
        }));
        assert!(!is_valid_block_id(BlockId {
            x: i64::MIN,
            y: i64::MAX
        }));
    }
}
