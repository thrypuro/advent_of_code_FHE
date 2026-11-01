//! Day 2: Gift Shop
//!
//! The client encrypts each `lo-hi` ID range. The server never learns the
//! bounds; it returns the encrypted sum of invalid IDs for part 1 and part 2.
//!
//! Iterating over every ID homomorphically would be hopeless, so we use a
//! closed form. A `d`-digit number whose digits repeat with period `p` (p | d)
//! is exactly `x * R(d, p)` where `R = (10^d - 1) / (10^p - 1)` and `x` is a
//! `p`-digit number. Inside `[lo, hi]` the valid `x` form a contiguous interval
//!
//!   a = max(ceil(lo / R), 10^(p-1)),   b = min(floor(hi / R), 10^p - 1)
//!
//! so their sum is the arithmetic series `R * (a + b) * (b - a + 1) / 2`.
//! Division is by a *public* constant, which TFHE handles far faster than
//! encrypted-by-encrypted division.
//!
//! Part 1: IDs that are some sequence repeated exactly twice -> period d/2.
//! Part 2: IDs repeated at least twice -> union over all proper periods.
//!   By Möbius inversion the union sum is  -Σ_{r | d, r < d} μ(d/r) · T(r).

use crate::types::EncryptedRanges64;
use tfhe::prelude::*;
use tfhe::{FheUint64, ServerKey, set_server_key};
use rayon::prelude::*;

/// Largest ID length (in digits) the server accounts for. Public parameter.
pub const MAX_DIGITS: u32 = 10;

fn mobius(mut n: u32) -> i64 {
    let mut result = 1;
    let mut p = 2;
    while p * p <= n {
        if n % p == 0 {
            n /= p;
            if n % p == 0 {
                return 0;
            }
            result = -result;
        }
        p += 1;
    }
    if n > 1 {
        result = -result;
    }
    result
}

/// Public plan: for each (d, r) the signed coefficient of T(r) in part 1 / part 2.
fn plan() -> Vec<(u32, u32, i64, i64)> {
    let mut terms = Vec::new();
    for d in 2..=MAX_DIGITS {
        for r in 1..d {
            if d % r != 0 {
                continue;
            }
            let part1 = if 2 * r == d { 1 } else { 0 };
            let part2 = -mobius(d / r);
            if part1 != 0 || part2 != 0 {
                terms.push((d, r, part1, part2));
            }
        }
    }
    terms
}

/// Encrypted sum of all d-digit numbers in [lo, hi] with period r.
fn periodic_sum(lo: &FheUint64, hi: &FheUint64, d: u32, r: u32) -> FheUint64 {
    let rep = (10u64.pow(d) - 1) / (10u64.pow(r) - 1);
    let x_min = 10u64.pow(r - 1);
    let x_max = 10u64.pow(r) - 1;

    let a = ((lo + (rep - 1)) / rep).max(x_min);
    let b = (hi / rep).min(x_max);

    let non_empty = a.le(&b);
    let count = &b - &a + 1u64;
    let series = (&a + &b) * count / 2u64 * rep;

    let zero = FheUint64::try_encrypt_trivial(0u64).unwrap();
    non_empty.if_then_else(&series, &zero)
}

/// Server side: returns (part1, part2) as encrypted sums.
pub fn sum_invalid_ids(ranges: &EncryptedRanges64, server_key: &ServerKey) -> (FheUint64, FheUint64) {
    let terms = plan();

    // Ranges are independent; the server key is thread-local, so set it per worker.
    let per_range: Vec<(FheUint64, FheUint64)> = ranges
        .data
        .par_iter()
        .map(|(lo, hi)| {
            set_server_key(server_key.clone());
            let mut p1 = FheUint64::try_encrypt_trivial(0u64).unwrap();
            let mut p2 = FheUint64::try_encrypt_trivial(0u64).unwrap();
            for &(d, r, c1, c2) in &terms {
                let t = periodic_sum(lo, hi, d, r);
                for (acc, c) in [(&mut p1, c1), (&mut p2, c2)] {
                    // Coefficients are in {-1, 0, 1}; u64 wraps, and the final total is non-negative.
                    match c {
                        1 => *acc += &t,
                        -1 => *acc -= &t,
                        _ => {}
                    }
                }
            }
            (p1, p2)
        })
        .collect();

    let mut part1 = FheUint64::try_encrypt_trivial(0u64).unwrap();
    let mut part2 = FheUint64::try_encrypt_trivial(0u64).unwrap();
    for (p1, p2) in &per_range {
        part1 += p1;
        part2 += p2;
    }
    (part1, part2)
}

pub fn parse(input: &str) -> Vec<(u64, u64)> {
    input
        .trim()
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            let (lo, hi) = s.trim().split_once('-').expect("range must be lo-hi");
            (lo.parse().unwrap(), hi.parse().unwrap())
        })
        .collect()
}

/// Plaintext brute force, used to check the FHE result.
pub fn clear_reference(ranges: &[(u64, u64)]) -> (u64, u64) {
    let is_periodic = |s: &[u8], p: usize| s.len() % p == 0 && s.chunks(p).all(|c| c == &s[..p]);
    let (mut p1, mut p2) = (0, 0);
    for &(lo, hi) in ranges {
        for n in lo..=hi {
            let s = n.to_string();
            let s = s.as_bytes();
            let len = s.len();
            if len % 2 == 0 && is_periodic(s, len / 2) {
                p1 += n;
            }
            if (1..len).any(|p| is_periodic(s, p)) {
                p2 += n;
            }
        }
    }
    (p1, p2)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = "11-22,95-115,998-1012,1188511880-1188511890,222220-222224,\
1698522-1698528,446443-446449,38593856-38593862,565653-565659,\
824824821-824824827,2121212118-2121212124";

    /// Clear-text version of the closed form, to test the math without FHE.
    fn closed_form(ranges: &[(u64, u64)]) -> (u64, u64) {
        let (mut p1, mut p2) = (0i64, 0i64);
        for &(lo, hi) in ranges {
            for (d, r, c1, c2) in plan() {
                let rep = (10u64.pow(d) - 1) / (10u64.pow(r) - 1);
                let a = lo.div_ceil(rep).max(10u64.pow(r - 1));
                let b = (hi / rep).min(10u64.pow(r) - 1);
                let t = if a <= b { (rep * (a + b) * (b - a + 1) / 2) as i64 } else { 0 };
                p1 += c1 * t;
                p2 += c2 * t;
            }
        }
        (p1 as u64, p2 as u64)
    }

    #[test]
    fn example_reference() {
        assert_eq!(clear_reference(&parse(EXAMPLE)), (1227775554, 4174379265));
    }

    #[test]
    fn closed_form_matches_brute_force() {
        assert_eq!(closed_form(&parse(EXAMPLE)), (1227775554, 4174379265));
        let extra = parse("1-100000,999990-1000010,123123-124124,5000000-5100000");
        assert_eq!(closed_form(&extra), clear_reference(&extra));
    }
}
