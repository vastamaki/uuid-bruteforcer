# uuid-cracker

Rust brute-forcer for [Theo's Impossible UUID Challenge](https://gist.github.com/t3dotgg/94916bea9a51834674a789e3f4fc4ab3): decrypt an OpenSSL-encrypted file by trying UUID v4 passwords.

Uses the correct OpenSSL key derivation (`EVP_BytesToKey` + MD5), not PBKDF2.

## Prerequisites

- [Rust](https://rustup.rs/) (1.70+)
- `openssl` CLI (optional, for manual verification)
- macOS only for GPU mode (`--features metal-gpu`)

## Build

```bash
# CPU only
cargo build --release

# With Metal GPU support (macOS)
cargo build --release --features metal-gpu
```

Binary: `target/release/uuid-cracker`

### Maximum performance (macOS)

```bash
RUSTFLAGS="-C target-cpu=native" cargo build --release --features metal-gpu
./target/release/uuid-cracker --gpu
```

Benchmark throughput:

```bash
./target/release/uuid-cracker --gpu --benchmark 10
```

On macOS, GPU mode is ~70× faster than CPU. Use `--gpu` whenever you have a `metal-gpu` build.

## Quick start

The repo includes `impossible-challenge.txt.enc`. To start brute forcing:

```bash
./target/release/uuid-cracker
```

Press **Ctrl-C** to stop. Stats print every 60 seconds.

## Usage

```bash
uuid-cracker [OPTIONS]
```

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `--enc FILE` | Path to encrypted file | `impossible-challenge.txt.enc` |
| `--kdf md5\|sha256` | Key derivation function | `md5` |
| `--threads N` | CPU threads (`0` = all cores) | all cores |
| `--verify UUID` | Test one UUID and print result | — |
| `--seed U64` | Fixed seed for reproducible runs; random OS seed if omitted | random each run |
| `--benchmark SECS` | Run for N seconds, then exit with stats | — |
| `--gpu` | Use Metal GPU (requires `metal-gpu` feature) | off |
| `--log-candidates` | Log near-misses to `candidates.log` | off |

### Test a single UUID

```bash
./target/release/uuid-cracker --verify 892ca870-c4bf-4d1b-9ebe-c98003454635
```

On success you'll see the decrypted plaintext. On failure you'll see whether decryption produced garbage or failed padding.

### Benchmark throughput

```bash
# CPU — 10 second run
./target/release/uuid-cracker --benchmark 10

# GPU — fastest (requires metal-gpu build)
./target/release/uuid-cracker --gpu --benchmark 10
```

### Run with custom encrypted file

```bash
./target/release/uuid-cracker --enc /path/to/file.enc
```

### Limit CPU threads

```bash
./target/release/uuid-cracker --threads 8
```

## Output files

| File | When created |
|------|--------------|
| `successful_uuid.txt` | Correct UUID found |
| `candidates.log` | Near-misses (starts with `Th` but fails full validation) |

## How it works

1. Generate random RFC 4122 v4 UUIDs
2. Derive AES-256 key + IV via OpenSSL-compatible `EVP_BytesToKey` (MD5, 1 iteration)
3. Decrypt block 0 only — reject unless plaintext starts with `Th`
4. Full decrypt + PKCS7 padding + UTF-8 + English heuristic check
5. Log or save any match

The challenge password is the **36-character UUID string with hyphens**, e.g. `892ca870-c4bf-4d1b-9ebe-c98003454635`.

## Verify KDF against OpenSSL

Integration tests confirm our KDF matches `openssl enc`:

```bash
cargo test
```

Manual check:

```bash
openssl enc -aes-256-cbc -md md5 \
  -pass pass:892ca870-c4bf-4d1b-9ebe-c98003454635 \
  -S 734025a8fd017073 -P
```

## Expected performance (Apple Silicon, optimized build)

From the project root:

```bash
RUSTFLAGS="-C target-cpu=native" cargo build --release --features metal-gpu
./target/release/uuid-cracker --gpu --benchmark 10
```

| Mode | ~UUIDs/sec |
|------|------------|
| CPU (12 threads) | ~7.5M |
| Metal GPU | ~566M |

GPU path uses pipelined batches, fixed-size MD5 KDF, and T-table AES in the Metal shader.

## Reality check

UUID v4 has **2^122** possible values. At 4M attempts/sec, searching the full space would take ~10^23 years. This tool is correct but won't find the answer without astronomical luck — that's the point of the challenge.

Success criteria from Theo:
- Decrypted text is **English**
- First two characters are **`Th`**
- "You'll know when you have the right one"

## Manual decrypt (once you have a candidate UUID)

```bash
openssl enc -d -aes-256-cbc -md md5 -salt \
  -in impossible-challenge.txt.enc \
  -out decrypted.txt \
  -pass pass:YOUR-UUID-HERE
```
