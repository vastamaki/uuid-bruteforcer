use uuid_cracker::decrypt::{
    crack_block0, decrypt_full, validate_hit, try_password, EncryptedFile,
};
use uuid_cracker::kdf::KdfAlgorithm;
use uuid_cracker::uuid_gen::format_uuid_into;

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use rayon::prelude::*;

const BATCH_SIZE: usize = 10_000;
const STATS_INTERVAL_SECS: u64 = 60;

struct ThreadState {
    key: [u8; 32],
    iv: [u8; 16],
    uuid_str: [u8; 36],
    decrypt_buf: [u8; 64],
}

impl ThreadState {
    fn new() -> Self {
        Self {
            key: [0u8; 32],
            iv: [0u8; 16],
            uuid_str: [0u8; 36],
            decrypt_buf: [0u8; 64],
        }
    }
}

#[derive(Debug, Clone, ValueEnum)]
enum KdfArg {
    Md5,
    Sha256,
}

impl From<KdfArg> for KdfAlgorithm {
    fn from(value: KdfArg) -> Self {
        match value {
            KdfArg::Md5 => KdfAlgorithm::Md5,
            KdfArg::Sha256 => KdfAlgorithm::Sha256,
        }
    }
}

#[derive(Parser)]
#[command(name = "uuid-cracker", about = "Brute-force OpenSSL-encrypted files with UUID v4 passwords")]
struct Cli {
    /// Path to the encrypted file
    #[arg(long, default_value = "impossible-challenge.txt.enc")]
    enc: String,

    /// Key derivation function (OpenSSL default for enc is MD5 on LibreSSL/macOS)
    #[arg(long, value_enum, default_value = "md5")]
    kdf: KdfArg,

    /// Number of rayon threads (0 = all cores)
    #[arg(long, default_value_t = 0)]
    threads: usize,

    /// Test a single UUID and print decrypted output
    #[arg(long)]
    verify: Option<String>,

    /// Optional RNG seed for reproducible brute-force runs
    #[arg(long)]
    seed: Option<u64>,

    /// Run for N seconds then exit (prints throughput stats)
    #[arg(long)]
    benchmark: Option<u64>,

    /// Use Metal GPU acceleration (macOS, requires --features metal-gpu)
    #[arg(long)]
    gpu: bool,

    /// Log near-miss candidates to candidates.log
    #[arg(long)]
    log_candidates: bool,
}

struct CrackerConfig {
    log_candidates: bool,
}

/// OS-random seed when none provided; pass `--seed` to replay a run.
fn resolve_run_seed(seed: Option<u64>) -> u64 {
    seed.unwrap_or_else(|| StdRng::from_entropy().next_u64())
}

fn print_run_seed(provided: Option<u64>, run_seed: u64) {
    match provided {
        Some(_) => println!("Using seeded RNG (seed={run_seed})"),
        None => println!(
            "Random start seed: {run_seed} (replay with --seed {run_seed})"
        ),
    }
}

fn main() {
    let cli = Cli::parse();
    let algo: KdfAlgorithm = cli.kdf.into();
    let config = CrackerConfig {
        log_candidates: cli.log_candidates,
    };

    let enc_data = fs::read(&cli.enc).unwrap_or_else(|e| {
        eprintln!("Failed to read {}: {e}", cli.enc);
        std::process::exit(1);
    });

    let enc = EncryptedFile::from_bytes(&enc_data).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });

    println!(
        "Loaded {} ({} bytes ciphertext)",
        cli.enc,
        enc.ciphertext.len()
    );
    println!("Salt: {}", hex_encode(&enc.salt));

    if let Some(uuid) = cli.verify {
        verify_single(&uuid, &enc, algo);
        return;
    }

    if cli.gpu {
        let run_seed = resolve_run_seed(cli.seed);
        print_run_seed(cli.seed, run_seed);
        run_gpu_mode(enc, algo, cli.benchmark, run_seed, config);
        return;
    }

    let threads = if cli.threads == 0 {
        num_cpus::get()
    } else {
        cli.threads
    };

    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build_global()
        .expect("failed to build thread pool");

    let run_seed = resolve_run_seed(cli.seed);
    print_run_seed(cli.seed, run_seed);

    println!(
        "Starting brute force: {threads} threads, KDF={algo:?}, batch={BATCH_SIZE}"
    );
    println!("Press Ctrl-C to stop.\n");

    if let Some(secs) = cli.benchmark {
        run_cracker(Arc::new(enc), algo, run_seed, Some(secs), config);
        return;
    }

    run_cracker(Arc::new(enc), algo, run_seed, None, config);
}

#[cfg(all(target_os = "macos", feature = "metal-gpu"))]
fn run_gpu_mode(
    enc: EncryptedFile,
    algo: KdfAlgorithm,
    benchmark_secs: Option<u64>,
    run_seed: u64,
    config: CrackerConfig,
) {
    if !uuid_cracker::gpu::is_available() {
        eprintln!("Metal GPU not available");
        std::process::exit(1);
    }

    println!("Using Metal GPU acceleration");

    let running = Arc::new(AtomicBool::new(true));
    let attempts = Arc::new(AtomicU64::new(0));
    let th_hits = Arc::new(AtomicU64::new(0));
    let enc = Arc::new(enc);

    {
        let running = Arc::clone(&running);
        ctrlc::set_handler(move || {
            println!("\nStopping...");
            running.store(false, Ordering::Relaxed);
        })
        .expect("failed to set Ctrl-C handler");
    }

    if let Some(secs) = benchmark_secs {
        let running_timer = Arc::clone(&running);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(secs));
            running_timer.store(false, Ordering::Relaxed);
        });
    }

    let start = Instant::now();
    let attempts_for_gpu = Arc::clone(&attempts);
    match uuid_cracker::gpu::run_gpu_cracker(
        enc,
        algo,
        running,
        attempts_for_gpu,
        th_hits,
        run_seed,
        config.log_candidates,
    ) {
        Ok(()) => {}
        Err(e) => eprintln!("GPU cracker error: {e}"),
    }
    let total = attempts.load(Ordering::Relaxed);
    let elapsed = start.elapsed().as_secs_f64();
    println!(
        "[GPU] {total} attempts in {elapsed:.2}s = {:.0} UUIDs/sec",
        total as f64 / elapsed
    );
}

#[cfg(not(all(target_os = "macos", feature = "metal-gpu")))]
fn run_gpu_mode(
    _: EncryptedFile,
    _: KdfAlgorithm,
    _: Option<u64>,
    _: u64,
    _: CrackerConfig,
) {
    eprintln!("GPU mode requires macOS build with --features metal-gpu");
    std::process::exit(1);
}

fn verify_single(uuid: &str, enc: &EncryptedFile, algo: KdfAlgorithm) {
    println!("Testing UUID: {uuid}");
    match try_password(uuid, enc, algo) {
        Some(plaintext) => {
            println!("SUCCESS — valid plaintext:");
            println!("{}", String::from_utf8_lossy(&plaintext));
        }
        None => match decrypt_full(uuid, &enc.salt, &enc.ciphertext, algo) {
            Some(raw) => {
                println!("Decrypted (failed validation):");
                println!("  hex: {}", hex_encode(&raw));
                println!("  lossy: {}", String::from_utf8_lossy(&raw));
                if raw.len() >= 2 {
                    println!(
                        "  first bytes: '{}' '{}'",
                        raw[0] as char, raw[1] as char
                    );
                }
            }
            None => println!("Decryption failed (bad padding or wrong key)"),
        },
    }
}

fn run_cracker(
    enc: Arc<EncryptedFile>,
    algo: KdfAlgorithm,
    run_seed: u64,
    benchmark_secs: Option<u64>,
    config: CrackerConfig,
) {
    let running = Arc::new(AtomicBool::new(true));
    let attempts = Arc::new(AtomicU64::new(0));
    let th_hits = Arc::new(AtomicU64::new(0));
    let found = Arc::new(Mutex::new(false));

    if let Some(secs) = benchmark_secs {
        let running_timer = Arc::clone(&running);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(secs));
            running_timer.store(false, Ordering::Relaxed);
        });
    }

    {
        let running = Arc::clone(&running);
        ctrlc::set_handler(move || {
            println!("\nStopping...");
            running.store(false, Ordering::Relaxed);
        })
        .expect("failed to set Ctrl-C handler");
    }

    let start = Instant::now();
    let attempts_stats = Arc::clone(&attempts);
    let running_stats = Arc::clone(&running);
    let stats_interval = if benchmark_secs.is_some() {
        5
    } else {
        STATS_INTERVAL_SECS
    };

    std::thread::spawn(move || {
        let mut last = 0u64;
        while running_stats.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(stats_interval));
            if !running_stats.load(Ordering::Relaxed) {
                break;
            }
            let total = attempts_stats.load(Ordering::Relaxed);
            let interval = total - last;
            let rate = interval / stats_interval;
            let elapsed = start.elapsed().as_secs_f64();
            let avg = if elapsed > 0.0 {
                total as f64 / elapsed
            } else {
                0.0
            };
            println!(
                "[STATS] total={total} | {rate} UUIDs/sec | avg={avg:.0} UUIDs/sec"
            );
            last = total;
        }
    });

    let block0: [u8; 16] = {
        let mut b = [0u8; 16];
        b.copy_from_slice(&enc.ciphertext[..16]);
        b
    };

    (0..rayon::current_num_threads()).into_par_iter().for_each(|thread_idx| {
        let mut rng: StdRng =
            StdRng::seed_from_u64(run_seed.wrapping_add(thread_idx as u64));

        let mut state = ThreadState::new();
        let mut uuid_bytes_batch = [[0u8; 16]; BATCH_SIZE];

        while running.load(Ordering::Relaxed) {
            for bytes in uuid_bytes_batch.iter_mut() {
                rng.fill_bytes(bytes);
                bytes[6] = (bytes[6] & 0x0f) | 0x40;
                bytes[8] = (bytes[8] & 0x3f) | 0x80;
            }

            let mut batch_count = 0u64;

            for bytes in &uuid_bytes_batch {
                if !running.load(Ordering::Relaxed) {
                    break;
                }

                batch_count += 1;
                format_uuid_into(&mut state.uuid_str, bytes);

                let plain0 = crack_block0(
                    &state.uuid_str,
                    &enc.salt,
                    &block0,
                    algo,
                    &mut state.key,
                    &mut state.iv,
                );
                if plain0[0] != b'T' || plain0[1] != b'h' {
                    continue;
                }

                th_hits.fetch_add(1, Ordering::Relaxed);

                if let Some(plaintext) =
                    validate_hit(&state.key, &state.iv, &enc, &mut state.decrypt_buf)
                {
                    let password = std::str::from_utf8(&state.uuid_str).unwrap();
                    let mut done = found.lock().unwrap();
                    if !*done {
                        let text = String::from_utf8_lossy(&plaintext).into_owned();
                        println!("\n\n✅ UUID FOUND: {password}");
                        println!("Content:\n{text}");
                        let _ = save_success(password, &text);
                        *done = true;
                        running.store(false, Ordering::Relaxed);
                    }
                    return;
                } else if config.log_candidates {
                    let password = std::str::from_utf8(&state.uuid_str).unwrap();
                    if let Some(raw) = uuid_cracker::decrypt::decrypt_full_with_key_iv(
                        &state.key,
                        &state.iv,
                        &enc.ciphertext,
                        &mut state.decrypt_buf,
                    ) {
                        let _ = log_candidate(password, raw);
                    }
                }
            }

            attempts.fetch_add(batch_count, Ordering::Relaxed);
        }
    });

    let total = attempts.load(Ordering::Relaxed);
    let hits = th_hits.load(Ordering::Relaxed);
    let elapsed = start.elapsed().as_secs_f64();
    let avg = if elapsed > 0.0 {
        total as f64 / elapsed
    } else {
        0.0
    };

    if benchmark_secs.is_some() {
        println!("\n[BENCHMARK] {total} attempts in {elapsed:.2}s = {avg:.0} UUIDs/sec avg");
    }

    if !*found.lock().unwrap() {
        println!("No UUID found. Attempts: {total}, 'Th' prefix hits: {hits}");
    }
}

fn save_success(uuid: &str, content: &str) -> std::io::Result<()> {
    let mut f = File::create("successful_uuid.txt")?;
    writeln!(f, "{uuid}")?;
    writeln!(f, "\n{content}")?;
    Ok(())
}

fn log_candidate(uuid: &str, data: &[u8]) -> std::io::Result<()> {
    let mut log = OpenOptions::new()
        .create(true)
        .append(true)
        .open("candidates.log")?;
    writeln!(log, "==== UUID: {uuid} ====")?;
    writeln!(log, "{}", String::from_utf8_lossy(data))?;
    writeln!(log)?;
    Ok(())
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}
