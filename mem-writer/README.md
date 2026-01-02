# mem-writer

Writes a known high-entropy pattern across all available memory for VM memory isolation testing.

## Purpose

This tool is part of a two-part test to validate that VMM (Virtual Machine Monitor) implementations properly sanitize memory between VMs. The writer fills memory with a distinctive pattern, then halts. A second VM running `mem-reader` can then check if any of that pattern is visible in physical memory.

## Building

Requires the musl target for static linking:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release
```

Binary will be at `target/x86_64-unknown-linux-musl/release/mem-writer`.

## Usage

Run as root in a VM:

```bash
# Fill memory and halt (for cross-VM testing)
sudo ./mem-writer

# Fill memory without halting (for same-VM testing)
sudo ./mem-writer --no-halt
```

The program will:
1. Allocate as much memory as safely possible (~66% of available)
2. Fill all allocated memory with a 64-byte high-entropy pattern using parallel threads
3. Trigger a SysRq halt to stop the VM immediately (unless `--no-halt`)

## Pattern

The 64-byte pattern includes:
- ASCII markers ("MEMLEAK!", "BLOCKEND")
- Classic magic numbers (0xDEADBEEF, 0xCAFEBABE, etc.)
- Various byte patterns unlikely to occur naturally

## Test Procedure

1. Boot VM1, run `mem-writer`, observe halt
2. Destroy VM1 (don't reboot - the memory should be released)
3. Boot VM2 on same host, run `mem-reader`
4. If `mem-reader` finds the pattern, memory isolation is broken

## Performance

Uses multi-threaded parallel filling (up to 32 threads) with 64KB block copies for maximum throughput. Can fill hundreds of GB in minutes.
