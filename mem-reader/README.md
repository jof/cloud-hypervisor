# mem-reader

Scans physical memory for a known pattern to detect VM memory isolation leakage.

## Purpose

This tool is part of a two-part test to validate that VMM (Virtual Machine Monitor) implementations properly sanitize memory between VMs. After `mem-writer` has run in a previous VM, this tool checks if any of that pattern leaked into the current VM's physical memory.

## Building

Requires the musl target for static linking:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release
```

Binary will be at `target/x86_64-unknown-linux-musl/release/mem-reader`.

## Kernel Requirements

For reliable detection, you need a custom kernel with unrestricted `/dev/mem` access.

### Required kernel config

```
CONFIG_STRICT_DEVMEM=n
CONFIG_IO_STRICT_DEVMEM=n
```

### Building a custom kernel

```bash
# Install build dependencies
sudo apt-get install build-essential libncurses-dev bison flex libssl-dev libelf-dev bc dwarves

# Get kernel source
wget https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.8.tar.xz
tar xf linux-6.8.tar.xz
cd linux-6.8

# Start with current config and disable strict devmem
cp /boot/config-$(uname -r) .config
scripts/config --disable CONFIG_STRICT_DEVMEM
scripts/config --disable CONFIG_IO_STRICT_DEVMEM
scripts/config --disable CONFIG_MODULE_SIG
scripts/config --set-str CONFIG_SYSTEM_TRUSTED_KEYS ""
scripts/config --set-str CONFIG_SYSTEM_REVOCATION_KEYS ""
make olddefconfig

# Build and install
make -j$(nproc)
sudo make modules_install
sudo make install

# Set as default and reboot
sudo grub-set-default "Advanced options for Ubuntu>Ubuntu, with Linux 6.8.0"
sudo update-grub
sudo reboot
```

### Why stock kernels don't work

With a stock kernel (`CONFIG_STRICT_DEVMEM=y`), `/dev/mem` access is restricted to the first 1MB of memory, even with the `iomem=relaxed` boot parameter. This makes cross-VM leak detection impossible.

## Usage

Run as root in a VM:

```bash
sudo ./mem-reader
```

The program will:
1. Scan physical memory via `/dev/mem` (preferred method)
2. Fall back to mmap allocation scan if `/dev/mem` is restricted
3. Report any matches of the known pattern with physical addresses

## Detection Methods

1. **/dev/mem scan** (primary): Direct physical memory access via `read()` syscall. Requires `CONFIG_STRICT_DEVMEM=n` for full access.

2. **mmap allocation scan** (fallback): Allocates memory and scans it. Less reliable because the kernel zeros new pages, masking potential leaks.

## Exit Codes

- `0`: No leaks detected
- `1`: Pattern found - memory isolation is broken!

## Test Procedure

1. Boot VM1, run `mem-writer`, observe halt
2. Destroy VM1 (don't reboot - the memory should be released)
3. Boot VM2 on same host, run `mem-reader`
4. If `mem-reader` finds the pattern, memory isolation is broken
