use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::ptr;
use std::thread;

/// Known 64-byte high-entropy pattern for detection.
/// This pattern is designed to be extremely unlikely to occur naturally.
/// It's a combination of specific magic bytes that form a recognizable signature.
pub const PATTERN: [u8; 64] = [
    0x4D, 0x45, 0x4D, 0x4C, 0x45, 0x41, 0x4B, 0x21, // "MEMLEAK!"
    0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, // Classic magic
    0x8B, 0xAD, 0xF0, 0x0D, 0xFE, 0xED, 0xFA, 0xCE, // More magic
    0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, // Sequential
    0xA5, 0x5A, 0xC3, 0x3C, 0x96, 0x69, 0xF0, 0x0F, // Alternating
    0x1F, 0x2E, 0x3D, 0x4C, 0x5B, 0x6A, 0x79, 0x88, // Gradient
    0xFF, 0x00, 0xFF, 0x00, 0xAA, 0x55, 0xAA, 0x55, // Stripes
    0x42, 0x4C, 0x4F, 0x43, 0x4B, 0x45, 0x4E, 0x44, // "BLOCKEND"
];

/// How much memory to allocate per chunk (4 GB)
const CHUNK_SIZE: usize = 4 * 1024 * 1024 * 1024;

/// Size of the expanded pattern block for faster filling (64 KB)
const BLOCK_SIZE: usize = 64 * 1024;

/// Build an expanded pattern block for faster memcpy
fn build_pattern_block() -> Vec<u8> {
    let mut block = Vec::with_capacity(BLOCK_SIZE);
    while block.len() < BLOCK_SIZE {
        block.extend_from_slice(&PATTERN);
    }
    block
}

fn get_available_memory() -> Option<usize> {
    let file = File::open("/proc/meminfo").ok()?;
    let reader = BufReader::new(file);

    for line in reader.lines().map_while(Result::ok) {
        if line.starts_with("MemAvailable:") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                if let Ok(kb) = parts[1].parse::<usize>() {
                    return Some(kb * 1024);
                }
            }
        }
    }
    None
}

fn get_num_cpus() -> usize {
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if n > 0 { n as usize } else { 1 }
}

fn fill_memory_with_pattern_parallel(ptr: *mut u8, size: usize, pattern_block: &[u8]) {
    let num_threads = get_num_cpus().min(32);
    let chunk_per_thread = size / num_threads;
    let base_addr = ptr as usize;

    thread::scope(|s| {
        for i in 0..num_threads {
            let start = i * chunk_per_thread;
            let end = if i == num_threads - 1 { size } else { start + chunk_per_thread };
            let thread_size = end - start;
            let thread_addr = base_addr + start;

            s.spawn(move || {
                let thread_ptr = thread_addr as *mut u8;
                let mut offset = 0;

                // Fill using large block copies
                while offset + BLOCK_SIZE <= thread_size {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            pattern_block.as_ptr(),
                            thread_ptr.add(offset),
                            BLOCK_SIZE,
                        );
                    }
                    offset += BLOCK_SIZE;
                }

                // Fill remainder with smaller pattern
                while offset < thread_size {
                    let remaining = thread_size - offset;
                    let copy_len = remaining.min(PATTERN.len());
                    unsafe {
                        ptr::copy_nonoverlapping(
                            PATTERN.as_ptr(),
                            thread_ptr.add(offset),
                            copy_len,
                        );
                    }
                    offset += copy_len;
                }
            });
        }
    });
}

fn allocate_and_fill_chunk(size: usize, pattern_block: &[u8]) -> Option<*mut u8> {
    unsafe {
        let ptr = libc::mmap(
            ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE,
            -1,
            0,
        );

        if ptr == libc::MAP_FAILED {
            return None;
        }

        let ptr = ptr as *mut u8;

        // Fill with pattern using parallel threads
        fill_memory_with_pattern_parallel(ptr, size, pattern_block);

        Some(ptr)
    }
}

fn trigger_sysrq_halt() {
    eprintln!("[mem-writer] Triggering SysRq halt...");

    // First, sync filesystems
    if let Ok(mut f) = OpenOptions::new().write(true).open("/proc/sysrq-trigger") {
        let _ = f.write_all(b"s"); // sync
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    // Then halt
    if let Ok(mut f) = OpenOptions::new().write(true).open("/proc/sysrq-trigger") {
        let _ = f.write_all(b"o"); // poweroff
    }

    // If that didn't work, try reboot
    std::thread::sleep(std::time::Duration::from_secs(2));
    if let Ok(mut f) = OpenOptions::new().write(true).open("/proc/sysrq-trigger") {
        let _ = f.write_all(b"b"); // reboot
    }

    // Fallback: just loop
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let no_halt = args.iter().any(|a| a == "--no-halt");

    if unsafe { libc::geteuid() } != 0 {
        eprintln!("[mem-writer] Error: must run as root");
        std::process::exit(1);
    }

    eprintln!("[mem-writer] Starting memory pattern writer");
    eprintln!("[mem-writer] Pattern (first 16 bytes): {:02X?}", &PATTERN[..16]);
    eprintln!("[mem-writer] Using {} threads for parallel fill", get_num_cpus().min(32));

    // Build expanded pattern block for faster filling
    let pattern_block = build_pattern_block();

    let available = get_available_memory().unwrap_or(0);
    eprintln!("[mem-writer] Available memory: {} GB", available / (1024 * 1024 * 1024));

    // Reserve some memory for the system (1 GB)
    let reserve = 1024 * 1024 * 1024;
    let target = if available > reserve {
        available - reserve
    } else {
        available / 2
    };

    eprintln!("[mem-writer] Target allocation: {} GB", target / (1024 * 1024 * 1024));

    let mut allocated_chunks: Vec<(*mut u8, usize)> = Vec::new();
    let mut total_allocated = 0usize;

    let target_gb = target / (1024 * 1024 * 1024);
    while total_allocated < target {
        let chunk_size = std::cmp::min(CHUNK_SIZE, target - total_allocated);

        match allocate_and_fill_chunk(chunk_size, &pattern_block) {
            Some(ptr) => {
                allocated_chunks.push((ptr, chunk_size));
                total_allocated += chunk_size;
                let done_gb = total_allocated / (1024 * 1024 * 1024);
                let pct = (done_gb * 100) / target_gb.max(1);
                eprintln!(
                    "[mem-writer] Progress: {} / {} GB ({}%)",
                    done_gb, target_gb, pct
                );
            }
            None => {
                eprintln!("[mem-writer] Failed to allocate chunk, stopping");
                break;
            }
        }
    }

    eprintln!(
        "[mem-writer] Total memory filled: {} GB across {} chunks",
        total_allocated / (1024 * 1024 * 1024),
        allocated_chunks.len()
    );

    // Do NOT free the memory - we want it to remain for the reader test
    std::mem::forget(allocated_chunks);

    if no_halt {
        eprintln!("[mem-writer] Pattern written. Memory held (--no-halt mode). Press Ctrl+C to exit.");
        loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    } else {
        eprintln!("[mem-writer] Pattern written successfully. Halting system...");
        trigger_sysrq_halt();
    }
}
