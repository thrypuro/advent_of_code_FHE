use std::fs;
use tfhe::{ClientKey, FheUint16, prelude::*, set_server_key};
use tfhe::{CompressedServerKey, ConfigBuilder};

mod types;
mod day1;

use types::EncryptedVector16;

fn main() {

    let config = ConfigBuilder::default().build();
    let client_key = ClientKey::generate(config);
    let compressed_server_key = CompressedServerKey::new(&client_key);

    let server_key = compressed_server_key.decompress();

    set_server_key(server_key);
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
    let encrypted_vector = EncryptedVector16::encrypt(
        &cleaned_direction.iter().map(|&x| x as u16).collect(),
        &client_key,
    );

    let encrypted_start_dial = FheUint16::encrypt(50u16, &client_key);
    let encrypted_modulo = FheUint16::encrypt(100u16, &client_key);

    let encrypted_result = day1::compute_dials(&encrypted_vector, encrypted_start_dial, encrypted_modulo);
    let decrypted_result = encrypted_result.decrypt(&client_key);
    println!("Decrypted Result: {:?}", decrypted_result);

    // sum all the true values
    let true_count = decrypted_result.iter().filter(|&&x| x).count();
    println!("Number of times dialed to 0: {}", true_count);
}
