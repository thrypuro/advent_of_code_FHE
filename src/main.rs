use std::fs;
use std::time::Instant;
use tfhe::{ClientKey, FheUint16, ServerKey, prelude::*, set_server_key};
use tfhe::{CompressedServerKey, ConfigBuilder};

mod day1;
mod day2;
mod day3;
mod types;

use types::{EncryptedBanks, EncryptedRanges64, EncryptedVector16};

fn main() {
    // Usage: cargo run --release -- [day]   (defaults to day 1)
    let day: u32 = std::env::args().nth(1).map(|s| s.parse().expect("day must be a number")).unwrap_or(1);

    let config = ConfigBuilder::default().build();
    let client_key = ClientKey::generate(config);
    let compressed_server_key = CompressedServerKey::new(&client_key);

    let server_key = compressed_server_key.decompress();
    set_server_key(server_key.clone());

    match day {
        1 => run_day1(&client_key),
        2 => run_day2(&client_key, &server_key),
        3 => run_day3(&client_key, &server_key),
        _ => eprintln!("Day {day} not implemented yet"),
    }
}

fn run_day1(client_key: &ClientKey) {
    // Client wants this hidden from the server
    let clear_direction = fs::read_to_string("inputs/day1.txt")
        .expect("Failed to read inputs/day1.txt");
    let cleaned_direction: Vec<u16> = clear_direction
        .lines()
        .map(|line| {
            let (dir, num) = line.split_at(1);
            let value: u16 = num.parse().unwrap();
            match dir {
                "L" => 99 * value,
                "R" => value,
                _ => 0,
            }
        })
        .collect();

    // Client encrypts the cleaned data
    let encrypted_vector = EncryptedVector16::encrypt(&cleaned_direction, client_key);

    let encrypted_start_dial = FheUint16::encrypt(50u16, client_key);
    let encrypted_modulo = FheUint16::encrypt(100u16, client_key);

    let start = Instant::now();
    let encrypted_result = day1::compute_dials(&encrypted_vector, encrypted_start_dial, encrypted_modulo);
    println!("FHE computation took {:.1?}", start.elapsed());
    let decrypted_result = encrypted_result.decrypt(client_key);
    println!("Decrypted Result: {:?}", decrypted_result);

    // sum all the true values
    let true_count = decrypted_result.iter().filter(|&&x| x).count();
    println!("Number of times dialed to 0: {}", true_count);
}

fn run_day2(client_key: &ClientKey, server_key: &ServerKey) {
    let input = fs::read_to_string("inputs/day2.txt").expect("Failed to read inputs/day2.txt");
    let ranges = day2::parse(&input);
    if let Some(&(_, hi)) = ranges.iter().max_by_key(|r| r.1) {
        assert!(hi < 10u64.pow(day2::MAX_DIGITS), "IDs longer than MAX_DIGITS digits");
    }

    // Client encrypts the ranges; the server only ever sees ciphertexts.
    let encrypted_ranges = EncryptedRanges64::encrypt(&ranges, client_key);

    let start = Instant::now();
    let (enc_part1, enc_part2) = day2::sum_invalid_ids(&encrypted_ranges, server_key);
    println!("FHE computation took {:.1?}", start.elapsed());

    let part1: u64 = enc_part1.decrypt(client_key);
    let part2: u64 = enc_part2.decrypt(client_key);
    println!("Part 1 (decrypted): {part1}");
    println!("Part 2 (decrypted): {part2}");

    let (clear1, clear2) = day2::clear_reference(&ranges);
    println!("Plaintext check: part 1 {}, part 2 {}",
        if part1 == clear1 { "matches" } else { "MISMATCH" },
        if part2 == clear2 { "matches" } else { "MISMATCH" });
}

fn run_day3(client_key: &ClientKey, server_key: &ServerKey) {
    let input = fs::read_to_string("inputs/day3.txt").expect("Failed to read inputs/day3.txt");
    let banks = day3::parse(&input);

    // Client encrypts every battery digit.
    let encrypted_banks = EncryptedBanks::encrypt(&banks, client_key);

    let start = Instant::now();
    let (enc_part1, enc_part2) = day3::total_joltage(&encrypted_banks, server_key);
    println!("FHE computation took {:.1?}", start.elapsed());

    let part1: u64 = enc_part1.decrypt(client_key);
    let part2: u64 = enc_part2.decrypt(client_key);
    println!("Part 1 (decrypted): {part1}");
    println!("Part 2 (decrypted): {part2}");

    let (clear1, clear2) = day3::clear_reference(&banks);
    println!("Plaintext check: part 1 {}, part 2 {}",
        if part1 == clear1 { "matches" } else { "MISMATCH" },
        if part2 == clear2 { "matches" } else { "MISMATCH" });
}
