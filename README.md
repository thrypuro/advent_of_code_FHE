# Solving Advent of Code 2025 in TFHE-rs 
I was curious curious how well aoc2025 solutions run on homomorphic Encryption space. 

Spoilers : It is wayyy tooo slow :((

Gonna try implement more of the days, and try to see if they match the answers.

## Running
I would highly recommend running the `--release` because it will take forever to run otherwise. It takes a few minutes to run because FHE is slow.

```bash
cargo run --release
# or for day 2-n
cargo run --release --2
```

## Benchmarks
Measured on an AMD Ryzen 9 9950X3D (16 cores / 32 threads) using `--release` and the puzzle's example inputs. The times cover only the server-side FHE computation. Key generation, encryption and decryption are not included.

| Day | Input | Encrypted values | FHE time | Answer correct |
|-----|-------|------------------|----------|----------------|
| 1 | 10 rotations | 10 × `FheUint16` | 7.6 s | ✅ (3) |
| 2 | 11 ranges | 22 × `FheUint64` | 440.9 s (~7.3 min) | ✅ (1227775554 / 4174379265) |
| 3 | 4 banks × 15 digits | 60 × `FheUint8` | 87.3 s | ✅ (357 / 3121910778619) |
