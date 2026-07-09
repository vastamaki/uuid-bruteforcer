//! Metal GPU acceleration for batch UUID testing (macOS only).

use std::collections::VecDeque;
use std::sync::Arc;

use crate::decrypt::{decrypt_full, try_password, EncryptedFile};
use crate::kdf::KdfAlgorithm;

const MSL_SOURCE: &str = include_str!("cracker.metal");
const GPU_BATCH: usize = 262_144;
const UUIDS_PER_THREAD: u32 = 4;
const PIPELINE_DEPTH: usize = 3;
const MAX_HITS: usize = 4096;

struct HitBuffers {
    hit_count: metal::Buffer,
    hit_gids: metal::Buffer,
    hit_passwords: metal::Buffer,
    hit_count_cpu: u32,
    hit_passwords_cpu: Vec<u8>,
}

impl HitBuffers {
    fn new(device: &metal::Device) -> Self {
        use metal::MTLResourceOptions;
        Self {
            hit_count: device.new_buffer(
                std::mem::size_of::<u32>() as u64,
                MTLResourceOptions::StorageModeShared,
            ),
            hit_gids: device.new_buffer(
                (MAX_HITS * std::mem::size_of::<u32>()) as u64,
                MTLResourceOptions::StorageModeShared,
            ),
            hit_passwords: device.new_buffer(
                (MAX_HITS * 36) as u64,
                MTLResourceOptions::StorageModeShared,
            ),
            hit_count_cpu: 0,
            hit_passwords_cpu: vec![0u8; MAX_HITS * 36],
        }
    }

    fn reset(&self) {
        unsafe {
            *(self.hit_count.contents() as *mut u32) = 0;
        }
    }

    fn read_back(&mut self) {
        unsafe {
            self.hit_count_cpu = *(self.hit_count.contents() as *const u32);
            if self.hit_count_cpu as usize > MAX_HITS {
                self.hit_count_cpu = MAX_HITS as u32;
            }
            let n = self.hit_count_cpu as usize;
            if n > 0 {
                std::ptr::copy_nonoverlapping(
                    self.hit_passwords.contents() as *const u8,
                    self.hit_passwords_cpu.as_mut_ptr(),
                    n * 36,
                );
            }
        }
    }
}

pub fn is_available() -> bool {
    !metal::Device::all().is_empty()
}

fn process_hits(
    hits: &mut HitBuffers,
    enc: &EncryptedFile,
    algo: KdfAlgorithm,
    th_hits: &Arc<std::sync::atomic::AtomicU64>,
    running: &Arc<std::sync::atomic::AtomicBool>,
    log_candidates: bool,
) -> Result<bool, String> {
    hits.read_back();
    let hit_count = hits.hit_count_cpu as usize;
    for i in 0..hit_count {
        th_hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let start = i * 36;
        let password = std::str::from_utf8(&hits.hit_passwords_cpu[start..start + 36])
            .map_err(|e| e.to_string())?;

        if let Some(plaintext) = try_password(password, enc, algo) {
            let text = String::from_utf8_lossy(&plaintext);
            println!("\n\n✅ UUID FOUND: {password}");
            println!("Content:\n{text}");
            running.store(false, std::sync::atomic::Ordering::Relaxed);
            return Ok(true);
        } else if log_candidates {
            if let Some(raw) = decrypt_full(password, &enc.salt, &enc.ciphertext, algo) {
                let _ = log_candidate(password, &raw);
            }
        }
    }
    Ok(false)
}

fn dispatch_batch<'q>(
    queue: &'q metal::CommandQueue,
    pipeline: &metal::ComputePipelineState,
    salt_buf: &metal::Buffer,
    block0_buf: &metal::Buffer,
    hits: &HitBuffers,
    batch_seed: u32,
    threadgroup_size: u64,
    groups: u64,
) -> &'q metal::CommandBufferRef {
    use metal::*;

    hits.reset();

    let batch_size = GPU_BATCH as u32;
    let command_buffer = queue.new_command_buffer();
    let encoder = command_buffer.new_compute_command_encoder();
    encoder.set_compute_pipeline_state(pipeline);
    encoder.set_buffer(0, Some(salt_buf), 0);
    encoder.set_buffer(1, Some(block0_buf), 0);
    encoder.set_buffer(2, Some(&hits.hit_count), 0);
    encoder.set_buffer(3, Some(&hits.hit_gids), 0);
    encoder.set_buffer(4, Some(&hits.hit_passwords), 0);
    encoder.set_bytes(
        5,
        std::mem::size_of::<u32>() as u64,
        &batch_size as *const _ as *const _,
    );
    encoder.set_bytes(
        6,
        std::mem::size_of::<u32>() as u64,
        &batch_seed as *const _ as *const _,
    );
    encoder.set_bytes(
        7,
        std::mem::size_of::<u32>() as u64,
        &UUIDS_PER_THREAD as *const _ as *const _,
    );
    encoder.dispatch_thread_groups(
        MTLSize {
            width: groups,
            height: 1,
            depth: 1,
        },
        MTLSize {
            width: threadgroup_size,
            height: 1,
            depth: 1,
        },
    );
    encoder.end_encoding();
    command_buffer.commit();
    command_buffer
}

pub fn run_gpu_cracker(
    enc: Arc<EncryptedFile>,
    algo: KdfAlgorithm,
    running: Arc<std::sync::atomic::AtomicBool>,
    attempts: Arc<std::sync::atomic::AtomicU64>,
    th_hits: Arc<std::sync::atomic::AtomicU64>,
    seed: u64,
    log_candidates: bool,
) -> Result<(), String> {
    use metal::*;

    if matches!(algo, KdfAlgorithm::Sha256) {
        return Err("GPU path currently supports MD5 KDF only".into());
    }

    let device = Device::system_default().ok_or("No Metal device found")?;
    let queue = device.new_command_queue();

    let options = CompileOptions::new();
    let library = device
        .new_library_with_source(MSL_SOURCE, &options)
        .map_err(|e| format!("Metal shader compile failed: {e}"))?;

    let kernel = library
        .get_function("test_uuids", None)
        .map_err(|e| format!("Kernel not found: {e}"))?;

    let pipeline = device
        .new_compute_pipeline_state_with_function(&kernel)
        .map_err(|e| format!("Pipeline creation failed: {e}"))?;

    let block0: [u8; 16] = {
        let mut b = [0u8; 16];
        b.copy_from_slice(&enc.ciphertext[..16]);
        b
    };

    let salt_buf = device.new_buffer_with_data(
        enc.salt.as_ptr() as *const _,
        std::mem::size_of_val(&enc.salt) as u64,
        MTLResourceOptions::StorageModeShared,
    );
    let block0_buf = device.new_buffer_with_data(
        block0.as_ptr() as *const _,
        std::mem::size_of_val(&block0) as u64,
        MTLResourceOptions::StorageModeShared,
    );

    let mut slots: [HitBuffers; PIPELINE_DEPTH] =
        std::array::from_fn(|_| HitBuffers::new(&device));
    let mut batch_seed = (seed as u32) ^ (seed >> 32) as u32;
    let mut next_slot = 0usize;
    let mut in_flight: VecDeque<(usize, &metal::CommandBufferRef)> = VecDeque::new();

    let threadgroup_size = pipeline.max_total_threads_per_threadgroup().min(1024);
    let thread_count = (GPU_BATCH as u64 + UUIDS_PER_THREAD as u64 - 1) / UUIDS_PER_THREAD as u64;
    let groups = (thread_count + threadgroup_size - 1) / threadgroup_size;

    while running.load(std::sync::atomic::Ordering::Relaxed) {
        batch_seed = batch_seed.wrapping_add(1);
        let slot = next_slot % PIPELINE_DEPTH;
        next_slot += 1;

        let command_buffer = dispatch_batch(
            &queue,
            &pipeline,
            &salt_buf,
            &block0_buf,
            &slots[slot],
            batch_seed,
            threadgroup_size,
            groups,
        );
        in_flight.push_back((slot, command_buffer));

        if in_flight.len() >= PIPELINE_DEPTH {
            let (completed_slot, completed_buffer) = in_flight.pop_front().unwrap();
            completed_buffer.wait_until_completed();

            if process_hits(
                &mut slots[completed_slot],
                &enc,
                algo,
                &th_hits,
                &running,
                log_candidates,
            )? {
                return Ok(());
            }

            attempts.fetch_add(GPU_BATCH as u64, std::sync::atomic::Ordering::Relaxed);
        }
    }

    while let Some((completed_slot, completed_buffer)) = in_flight.pop_front() {
        completed_buffer.wait_until_completed();

        if process_hits(
            &mut slots[completed_slot],
            &enc,
            algo,
            &th_hits,
            &running,
            log_candidates,
        )? {
            return Ok(());
        }

        attempts.fetch_add(GPU_BATCH as u64, std::sync::atomic::Ordering::Relaxed);
    }

    Ok(())
}

fn log_candidate(uuid: &str, data: &[u8]) -> std::io::Result<()> {
    use std::fs::OpenOptions;
    use std::io::Write;
    let mut log = OpenOptions::new()
        .create(true)
        .append(true)
        .open("candidates.log")?;
    writeln!(log, "==== UUID: {uuid} ====")?;
    writeln!(log, "{}", String::from_utf8_lossy(data))?;
    writeln!(log)?;
    Ok(())
}
