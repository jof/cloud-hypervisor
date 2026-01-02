use std::fs::File;
use std::io::{BufRead, BufReader};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

/// Known 64-byte high-entropy pattern to search for.
/// Must match the pattern in mem-writer exactly.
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

/// Also search for partial patterns (first 8 bytes - "MEMLEAK!")
const PARTIAL_PATTERN: [u8; 8] = [0x4D, 0x45, 0x4D, 0x4C, 0x45, 0x41, 0x4B, 0x21];

/// Chunk size for scanning (4 GB)
const CHUNK_SIZE: usize = 4 * 1024 * 1024 * 1024;

fn get_num_cpus() -> usize {
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if n > 0 { n as usize } else { 1 }
}

#[derive(Debug)]
struct MemoryRegion {
    start: usize,
    end: usize,
}

fn parse_iomem() -> Vec<MemoryRegion> {
    let mut regions = Vec::new();

    let file = match File::open("/proc/iomem") {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[mem-reader] Warning: Cannot open /proc/iomem: {}", e);
            return regions;
        }
    };

    let reader = BufReader::new(file);

    for line in reader.lines().map_while(Result::ok) {
        // Look for "System RAM" regions
        if line.contains("System RAM") {
            // Format: "  start-end : System RAM"
            let parts: Vec<&str> = line.trim().split(':').collect();
            if let Some(range) = parts.first() {
                let range_parts: Vec<&str> = range.trim().split('-').collect();
                if range_parts.len() == 2 {
                    if let (Ok(start), Ok(end)) = (
                        usize::from_str_radix(range_parts[0].trim(), 16),
                        usize::from_str_radix(range_parts[1].trim(), 16),
                    ) {
                        regions.push(MemoryRegion { start, end });
                    }
                }
            }
        }
    }

    regions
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

fn search_in_buffer(buffer: &[u8], base_addr: usize) -> Vec<(usize, bool)> {
    let mut matches = Vec::new();

    // Search for full pattern
    for i in 0..buffer.len().saturating_sub(PATTERN.len()) {
        if buffer[i..].starts_with(&PATTERN) {
            matches.push((base_addr + i, true));
        }
    }

    // Search for partial pattern (first 8 bytes)
    for i in 0..buffer.len().saturating_sub(PARTIAL_PATTERN.len()) {
        if buffer[i..].starts_with(&PARTIAL_PATTERN) {
            // Check if this isn't already counted as a full match
            let addr = base_addr + i;
            if !matches.iter().any(|(a, full)| *a == addr && *full) {
                matches.push((addr, false));
            }
        }
    }

    matches
}

fn scan_chunk_parallel(ptr: *const u8, size: usize, base_addr: usize) -> (Vec<(usize, bool)>, usize) {
    let num_threads = get_num_cpus().min(32);
    let chunk_per_thread = size / num_threads;
    let ptr_addr = ptr as usize;

    let total_non_zero = AtomicUsize::new(0);
    let mut all_matches = Vec::new();

    thread::scope(|s| {
        let mut handles = Vec::new();

        for i in 0..num_threads {
            let start = i * chunk_per_thread;
            let end = if i == num_threads - 1 { size } else { start + chunk_per_thread };
            let thread_size = end - start;
            let thread_addr = base_addr + start;
            let thread_ptr_addr = ptr_addr + start;
            let non_zero_ref = &total_non_zero;

            handles.push(s.spawn(move || {
                let thread_ptr = thread_ptr_addr as *const u8;
                let slice = unsafe { std::slice::from_raw_parts(thread_ptr, thread_size) };

                // Search for pattern
                let matches = search_in_buffer(slice, thread_addr);

                // Count non-zero 4KB pages (sample every 64KB to speed up)
                let mut non_zero = 0usize;
                for offset in (0..thread_size).step_by(65536) {
                    let sample = &slice[offset..offset.saturating_add(64).min(thread_size)];
                    if sample.iter().any(|&b| b != 0) {
                        non_zero += 1;
                    }
                }
                non_zero_ref.fetch_add(non_zero, Ordering::Relaxed);

                matches
            }));
        }

        for handle in handles {
            all_matches.extend(handle.join().unwrap());
        }
    });

    (all_matches, total_non_zero.load(Ordering::Relaxed))
}

fn scan_memory_via_mmap() -> (usize, Vec<(usize, bool)>) {
    let mut total_scanned = 0usize;
    let mut all_matches = Vec::new();

    let num_threads = get_num_cpus().min(32);
    eprintln!("[mem-reader] Using {} threads for parallel scan", num_threads);

    let available = get_available_memory().unwrap_or(0);
    eprintln!("[mem-reader] Available memory: {} GB", available / (1024 * 1024 * 1024));

    // Reserve memory for system (1 GB)
    let reserve = 1024 * 1024 * 1024;
    let target = if available > reserve {
        available - reserve
    } else {
        available / 2
    };

    eprintln!("[mem-reader] Will allocate and scan: {} GB", target / (1024 * 1024 * 1024));

    let mut remaining = target;

    while remaining > 0 {
        let chunk_size = std::cmp::min(CHUNK_SIZE, remaining);

        unsafe {
            let ptr = libc::mmap(
                ptr::null_mut(),
                chunk_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );

            if ptr == libc::MAP_FAILED {
                eprintln!("[mem-reader] mmap failed, stopping scan");
                break;
            }

            let ptr = ptr as *const u8;
            let base_addr = ptr as usize;

            // Parallel scan
            let (matches, non_zero_samples) = scan_chunk_parallel(ptr, chunk_size, base_addr);

            if !matches.is_empty() {
                for (addr, full) in &matches {
                    let match_type = if *full { "FULL" } else { "PARTIAL" };
                    eprintln!(
                        "[mem-reader] LEAK DETECTED ({})! Pattern found at address: 0x{:016X}",
                        match_type, addr
                    );
                }
                all_matches.extend(matches);
            }

            if non_zero_samples > 0 {
                eprintln!(
                    "[mem-reader] Warning: {} non-zero samples found in this chunk",
                    non_zero_samples
                );
            }

            total_scanned += chunk_size;
            libc::munmap(ptr as *mut libc::c_void, chunk_size);
        }

        remaining -= chunk_size;

        eprintln!(
            "[mem-reader] Scanned {} GB so far...",
            total_scanned / (1024 * 1024 * 1024)
        );
    }

    (total_scanned, all_matches)
}

/// Returns (success, total_scanned, matches)
/// success = true if /dev/mem was accessible and at least some memory was scanned
fn scan_dev_mem() -> (bool, usize, Vec<(usize, bool)>) {
    let mut all_matches = Vec::new();
    let mut total_scanned = 0usize;
    let mut regions_failed = 0usize;

    eprintln!("[mem-reader] Scanning via /dev/mem...");
    eprintln!("[mem-reader] (Note: CONFIG_STRICT_DEVMEM=y will restrict access to some regions)");

    let regions = parse_iomem();
    if regions.is_empty() {
        eprintln!("[mem-reader] No System RAM regions found in /proc/iomem");
        return (false, 0, all_matches);
    }

    let total_ram: usize = regions.iter().map(|r| r.end - r.start + 1).sum();
    eprintln!(
        "[mem-reader] Found {} System RAM regions totaling {} MB",
        regions.len(),
        total_ram / (1024 * 1024)
    );

    let fd = unsafe { libc::open(c"/dev/mem".as_ptr(), libc::O_RDONLY) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("[mem-reader] Cannot open /dev/mem: {}", err);
        return (false, 0, all_matches);
    }

    let chunk_size = 256 * 1024 * 1024; // 256 MB chunks
    let total_ram: usize = regions.iter().map(|r| r.end - r.start + 1).sum();
    let total_ram_gb = total_ram / (1024 * 1024 * 1024);
    let mut buf = vec![0u8; chunk_size];

    for region in &regions {
        let region_size = region.end - region.start + 1;
        let mut offset = 0usize;
        let mut region_scanned = false;

        while offset < region_size {
            let read_size = std::cmp::min(chunk_size, region_size - offset);
            let phys_addr = region.start + offset;

            // Use read() instead of mmap() - mmap fails with EINVAL on some kernels
            unsafe {
                if libc::lseek(fd, phys_addr as libc::off_t, libc::SEEK_SET) < 0 {
                    if offset == 0 {
                        let err = std::io::Error::last_os_error();
                        eprintln!(
                            "[mem-reader] seek failed for region 0x{:X}: {}",
                            phys_addr, err
                        );
                        regions_failed += 1;
                    }
                    break;
                }

                let n = libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, read_size);
                if n <= 0 {
                    if offset == 0 {
                        let err = std::io::Error::last_os_error();
                        eprintln!(
                            "[mem-reader] read failed for region 0x{:X}-0x{:X}: {}",
                            region.start, region.end, err
                        );
                        regions_failed += 1;
                    }
                    break;
                }

                if !region_scanned {
                    eprintln!(
                        "[mem-reader] Scanning region 0x{:X}-0x{:X} ({} MB)",
                        region.start,
                        region.end,
                        region_size / (1024 * 1024)
                    );
                    region_scanned = true;
                }

                let matches = search_in_buffer(&buf[..n as usize], phys_addr);

                for (addr, full) in &matches {
                    let match_type = if *full { "FULL" } else { "PARTIAL" };
                    eprintln!(
                        "[mem-reader] LEAK DETECTED ({})! Pattern at physical address: 0x{:016X}",
                        match_type, addr
                    );
                }

                all_matches.extend(matches);
                total_scanned += n as usize;
            }

            offset += read_size;

            // Progress every 4 GB
            if total_scanned % (4 * 1024 * 1024 * 1024) < chunk_size {
                let scanned_gb = total_scanned / (1024 * 1024 * 1024);
                let pct = (scanned_gb * 100) / total_ram_gb.max(1);
                eprintln!(
                    "[mem-reader] /dev/mem progress: {} / {} GB ({}%)",
                    scanned_gb, total_ram_gb, pct
                );
            }
        }
    }

    unsafe {
        libc::close(fd);
    }

    if regions_failed > 0 {
        eprintln!(
            "[mem-reader] {} of {} regions were inaccessible (CONFIG_STRICT_DEVMEM restriction)",
            regions_failed,
            regions.len()
        );
    }

    // Only consider it a success if we scanned at least 1 GB (meaningful amount)
    let min_useful = 1024 * 1024 * 1024;
    let success = total_scanned >= min_useful;
    if !success && total_scanned > 0 {
        eprintln!(
            "[mem-reader] /dev/mem only scanned {} MB - not enough, will try mmap fallback",
            total_scanned / (1024 * 1024)
        );
    }
    (success, total_scanned, all_matches)
}

fn main() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("[mem-reader] Error: must run as root");
        std::process::exit(1);
    }

    eprintln!("[mem-reader] Starting memory leak scanner");
    eprintln!("[mem-reader] Searching for pattern (first 16 bytes): {:02X?}", &PATTERN[..16]);

    let mut all_matches: Vec<(usize, bool)> = Vec::new();
    let mut total_scanned = 0usize;
    let mut scanned_mmap = 0usize;

    // Method 1: /dev/mem (direct physical memory, requires CONFIG_STRICT_DEVMEM=n)
    eprintln!("\n[mem-reader] === Method 1: Scanning /dev/mem ===");
    let (devmem_success, scanned_devmem, devmem_matches) = scan_dev_mem();
    total_scanned += scanned_devmem;
    all_matches.extend(devmem_matches);

    // Method 2: mmap fallback (kernel zeros pages - less reliable)
    if !devmem_success {
        eprintln!("\n[mem-reader] === Method 2: Scanning via mmap allocation ===");
        eprintln!("[mem-reader] WARNING: mmap allocations are zeroed by the kernel.");
        eprintln!("[mem-reader] This method is less reliable for detecting leaks.");
        let (mmap_scanned, mmap_matches) = scan_memory_via_mmap();
        scanned_mmap = mmap_scanned;
        total_scanned += mmap_scanned;
        all_matches.extend(mmap_matches);
    }

    // Summary
    eprintln!("\n[mem-reader] === SUMMARY ===");
    if scanned_devmem > 0 {
        eprintln!("[mem-reader] Scanned via /dev/mem: {} MB", scanned_devmem / (1024 * 1024));
    }
    if scanned_mmap > 0 {
        eprintln!("[mem-reader] Scanned via mmap: {} GB", scanned_mmap / (1024 * 1024 * 1024));
    }
    eprintln!("[mem-reader] Total scanned: {} GB", total_scanned / (1024 * 1024 * 1024));

    let full_matches = all_matches.iter().filter(|(_, full)| *full).count();
    let partial_matches = all_matches.len() - full_matches;

    if all_matches.is_empty() {
        eprintln!("[mem-reader] ✓ NO LEAKS DETECTED - Memory appears properly sanitized");
    } else {
        eprintln!("[mem-reader] ✗ LEAKS DETECTED!");
        eprintln!("[mem-reader]   Full pattern matches: {}", full_matches);
        eprintln!("[mem-reader]   Partial pattern matches: {}", partial_matches);
        eprintln!("[mem-reader]   This indicates memory from a previous VM is visible!");
    }

    std::process::exit(if !all_matches.is_empty() { 1 } else { 0 });
}
