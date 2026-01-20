use tfhe::FheUint16;
use tfhe::prelude::*;
use crate::types::{EncryptedResult, EncryptedVector16};

pub fn compute_dials(
    encrypted_vector: &EncryptedVector16,
    start_dial: FheUint16,
    encrypted_modulo: FheUint16,
) -> EncryptedResult {
    let mut encrypted_compute = Vec::new();
    let mut current_dial: FheUint16 = start_dial.clone();

    for encrypted_value in encrypted_vector.data.iter() {
        current_dial = (current_dial + encrypted_value) % encrypted_modulo.clone();
        let is_zero = current_dial.eq(0);
        encrypted_compute.push(is_zero);
    }

    EncryptedResult {
        data: encrypted_compute,
    }
}
