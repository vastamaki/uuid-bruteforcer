#[cfg(all(target_os = "macos", feature = "metal-gpu"))]
pub mod metal_cracker;

#[cfg(all(target_os = "macos", feature = "metal-gpu"))]
pub use metal_cracker::{is_available, run_gpu_cracker};
