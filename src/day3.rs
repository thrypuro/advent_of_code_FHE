//! Day 3: Lobby
//!
//! Each bank is a row of digits. Pick `k` digits (keeping their order) to form
//! the largest possible number; sum that over all banks. Part 1: k = 2,
//! part 2: k = 12.
//!
//! The usual greedy solution jumps to data-dependent positions, which FHE
//! can't do cheaply. Instead we run an oblivious DP from right to left:
//!
//!   dp[j] = best j-digit number choosable from the suffix seen so far
//!   dp[j] = max(dp[j], d_i * 10^(j-1) + dp[j-1])
//!
//! The access pattern depends only on the (public) bank length, and one pass
//! with k = 12 yields both answers: dp[2] and dp[12].

use crate::types::EncryptedBanks;
use rayon::prelude::*;
use tfhe::prelude::*;
use tfhe::{FheUint64, ServerKey, set_server_key};

pub const PART1_K: usize = 2;
pub const PART2_K: usize = 12;

fn zero() -> FheUint64 {
    FheUint64::try_encrypt_trivial(0u64).unwrap()
}

/// Returns encrypted [dp[0], dp[1], ..., dp[k]] for one bank.
fn best_numbers(bank: &[tfhe::FheUint8], k: usize) -> Vec<FheUint64> {
    let mut dp: Vec<FheUint64> = (0..=k).map(|_| zero()).collect();
    for (seen, digit) in bank.iter().rev().enumerate() {
        let digit = FheUint64::cast_from(digit.clone());
        // Only j digits can be chosen once at least j digits have been seen (public info).
        let max_j = (seen + 1).min(k);
        // Every dp[j] update reads the *old* dp[j-1], so they run in parallel.
        let updated: Vec<FheUint64> = (1..=max_j)
            .into_par_iter()
            .map(|j| {
                let candidate = &digit * 10u64.pow(j as u32 - 1) + &dp[j - 1];
                candidate.max(&dp[j])
            })
            .collect();
        for (j, value) in (1..=max_j).zip(updated) {
            dp[j] = value;
        }
    }
    dp
}

/// Server side: returns (part1, part2) as encrypted sums over all banks.
pub fn total_joltage(banks: &EncryptedBanks, server_key: &ServerKey) -> (FheUint64, FheUint64) {
    // The high-level server key is thread-local; install it on every rayon worker once.
    rayon::broadcast(|_| set_server_key(server_key.clone()));

    let per_bank: Vec<Vec<FheUint64>> = banks.data.par_iter().map(|bank| best_numbers(bank, PART2_K)).collect();

    let (mut part1, mut part2) = (zero(), zero());
    for dp in &per_bank {
        part1 += &dp[PART1_K];
        part2 += &dp[PART2_K];
    }
    (part1, part2)
}

pub fn parse(input: &str) -> Vec<Vec<u8>> {
    input
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.trim().bytes().map(|b| b - b'0').collect())
        .collect()
}

/// Plaintext greedy solution, used to check the FHE result.
pub fn clear_reference(banks: &[Vec<u8>]) -> (u64, u64) {
    let best = |bank: &[u8], k: usize| -> u64 {
        let mut value = 0u64;
        let mut start = 0;
        for remaining in (0..k).rev() {
            // Leftmost maximum among positions that still leave `remaining` digits after it.
            let window = &bank[start..bank.len() - remaining];
            let (offset, &digit) = window.iter().enumerate().rev().max_by_key(|&(_, d)| d).unwrap();
            value = value * 10 + digit as u64;
            start += offset + 1;
        }
        value
    };
    banks.iter().fold((0, 0), |(p1, p2), b| (p1 + best(b, PART1_K), p2 + best(b, PART2_K)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_reference() {
        let input = "987654321111111\n811111111111119\n234234234234278\n818181911112111\n";
        assert_eq!(clear_reference(&parse(input)), (357, 3121910778619));
    }

    /// The same DP the server runs, on clear integers.
    fn clear_dp(bank: &[u8], k: usize) -> u64 {
        let mut dp = vec![0u64; k + 1];
        for (seen, &d) in bank.iter().rev().enumerate() {
            for j in (1..=(seen + 1).min(k)).rev() {
                dp[j] = dp[j].max(d as u64 * 10u64.pow(j as u32 - 1) + dp[j - 1]);
            }
        }
        dp[k]
    }

    #[test]
    fn dp_matches_greedy() {
        let mut seed = 12345u64;
        for _ in 0..200 {
            let bank: Vec<u8> = (0..30)
                .map(|_| {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    (seed >> 60) as u8 % 9 + 1
                })
                .collect();
            let banks = vec![bank.clone()];
            let (g2, g12) = clear_reference(&banks);
            assert_eq!((clear_dp(&bank, 2), clear_dp(&bank, 12)), (g2, g12));
        }
    }
}
