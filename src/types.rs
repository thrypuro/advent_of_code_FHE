use tfhe::{ClientKey, FheBool, FheUint8, FheUint16, FheUint64, prelude::*};

pub struct EncryptedVector16 {
    pub data: Vec<FheUint16>,
}

pub struct EncryptedResult {
    pub data: Vec<FheBool>,
}

impl EncryptedResult {
    pub fn encrypt(clear_data: &Vec<bool>, client_key: &ClientKey) -> EncryptedResult {
        let encrypted_data: Vec<FheBool> = clear_data
            .iter()
            .map(|&value| FheBool::encrypt(value, client_key))
            .collect();
        EncryptedResult {
            data: encrypted_data,
        }
    }

    pub fn decrypt(&self, client_key: &ClientKey) -> Vec<bool> {
        self.data
            .iter()
            .map(|encrypted_value| encrypted_value.decrypt(client_key))
            .collect()
    }
}

impl EncryptedVector16 {
    pub fn encrypt(clear_data: &Vec<u16>, client_key: &ClientKey) -> EncryptedVector16 {
        let encrypted_data: Vec<FheUint16> = clear_data
            .iter()
            .map(|&value| FheUint16::encrypt(value as u16, client_key))
            .collect();
        EncryptedVector16 {
            data: encrypted_data,
        }
    }

    pub fn decrypt(&self, client_key: &ClientKey) -> Vec<u16> {
        self.data
            .iter()
            .map(|encrypted_value| encrypted_value.decrypt(client_key))
            .collect()
    }
}

/// Encrypted inclusive ranges `(lo, hi)`.
pub struct EncryptedRanges64 {
    pub data: Vec<(FheUint64, FheUint64)>,
}

impl EncryptedRanges64 {
    pub fn encrypt(clear_data: &[(u64, u64)], client_key: &ClientKey) -> EncryptedRanges64 {
        EncryptedRanges64 {
            data: clear_data
                .iter()
                .map(|&(lo, hi)| (FheUint64::encrypt(lo, client_key), FheUint64::encrypt(hi, client_key)))
                .collect(),
        }
    }
}

/// Encrypted battery banks: one `FheUint8` per digit.
pub struct EncryptedBanks {
    pub data: Vec<Vec<FheUint8>>,
}

impl EncryptedBanks {
    pub fn encrypt(clear_data: &[Vec<u8>], client_key: &ClientKey) -> EncryptedBanks {
        EncryptedBanks {
            data: clear_data
                .iter()
                .map(|bank| bank.iter().map(|&d| FheUint8::encrypt(d, client_key)).collect())
                .collect(),
        }
    }
}
