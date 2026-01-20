use tfhe::{ClientKey, FheBool, FheUint16, prelude::*};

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
