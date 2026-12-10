//! LSB steganography statistics for image_scanner: chi-square PoV and RS analysis.
//! Each function takes one colour channel as raw row-major bytes.

use pyo3::prelude::*;

const MIN_POPULATED_PAIRS: usize = 5;
const MIN_RS_GROUPS: u64 = 100;
const RS_GROUP_SIZE: usize = 4;

/// Sum of absolute differences between adjacent pixels in a group.
fn smoothness(group: &[u8]) -> u32 {
    group.windows(2).map(|w| u32::from(w[0].abs_diff(w[1]))).sum()
}

/// F_{-1} flip: swap across PoV boundaries (1<->2, 3<->4, ...), clamped to 0..=255.
fn flip_negative(value: u8) -> u8 {
    if value % 2 == 0 {
        value.saturating_sub(1)
    } else {
        value.saturating_add(1)
    }
}

#[pymodule]
mod _lsb {
    use super::*;
    use pyo3::exceptions::PyValueError;
    use statrs::distribution::{ChiSquared, ContinuousCDF};

    /// Chi-square test on Pairs of Values for LSB replacement detection.
    ///
    /// LSB embedding equalises the frequencies of pixel-value pairs (2k, 2k+1).
    /// A high p-value means the pairs are suspiciously equal: likely embedded.
    #[pyfunction]
    fn chi_square_pov(channel: &[u8]) -> PyResult<f64> {
        let mut histogram = [0u64; 256];
        for &value in channel {
            histogram[usize::from(value)] += 1;
        }

        let mut chi_sq = 0.0;
        let mut degrees_of_freedom = 0usize;
        for pair in histogram.chunks_exact(2) {
            let (even, odd) = (pair[0] as f64, pair[1] as f64);
            let total = even + odd;
            if total < 2.0 {
                continue;
            }
            let expected = total / 2.0;
            chi_sq += ((even - expected).powi(2) + (odd - expected).powi(2)) / expected;
            degrees_of_freedom += 1;
        }
        if degrees_of_freedom < MIN_POPULATED_PAIRS {
            return Ok(0.0);
        }

        let distribution = ChiSquared::new(degrees_of_freedom as f64)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(distribution.sf(chi_sq))
    }

    /// Estimate LSB embedding via RS analysis.
    ///
    /// Compares Regular/Singular group counts under F1 vs F_{-1} flipping.
    /// In clean images R_m ~ R_{-m} and S_m ~ S_{-m}; embedding causes divergence.
    #[pyfunction]
    fn rs_embedding_rate(channel: &[u8]) -> f64 {
        let (mut groups, mut r_m, mut s_m, mut r_neg, mut s_neg) = (0u64, 0u64, 0u64, 0u64, 0u64);

        for g in channel.chunks_exact(RS_GROUP_SIZE) {
            let original = smoothness(g);
            // Skip flat groups (all pixels identical): uninformative, cause false positives
            if original == 0 {
                continue;
            }
            groups += 1;

            // Both flips apply to the odd-indexed pixels of the group.
            let f1 = smoothness(&[g[0], g[1] ^ 1, g[2], g[3] ^ 1]);
            let f_neg = smoothness(&[g[0], flip_negative(g[1]), g[2], flip_negative(g[3])]);

            r_m += u64::from(f1 > original);
            s_m += u64::from(f1 < original);
            r_neg += u64::from(f_neg > original);
            s_neg += u64::from(f_neg < original);
        }

        if groups < MIN_RS_GROUPS {
            return 0.0;
        }
        (r_m.abs_diff(r_neg) + s_m.abs_diff(s_neg)) as f64 / (2.0 * groups as f64)
    }
}
