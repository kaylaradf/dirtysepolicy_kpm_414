# dirtysepolicy_duck_kpm (`0.1.16-414`)

A **Linux 4.14 – 5.10 non-GKI ARM64** Kernel Patch Module (KPM) for **KPatch-Next** and **KernelPatch** that closes modern SELinux policy/context detection vectors while remaining crash-free and timing-symmetric — both when **coexisting** with in-kernel `selinux_hide` (`sh_*`, e.g. SukiSU Nova / xxksu) and when running **standalone** without `sh_*`.

Adapted from [geekbyter/dirtysepolicy_kpm](https://github.com/geekbyter/dirtysepolicy_kpm) (GPLv3, forked from `Admirepowered/selinux_hook`) and rewritten from the ground up for Linux 4.14 stability, zero dmesg spam, and full compatibility with modern detectors (including `NETLINK_SELINUX` socket `setxattr`, `/proc/self/attr/current`, `DirtySepolicy`, and `ksu_types` paired timing probes).

---

## Key Features & Architecture

- **Zero hardcoded kernel struct offsets:** Does not touch internal layouts of `selinux_state`, `policydb`, `task_struct`, or `cred`, making the same binary portable across Linux 4.14–5.10 ROMs and custom kernels.
- **No spinlocks, no atomic-context allocations, no buffer mutation:** Eliminates softirq deadlocks, `rc=-22` policy snapshot spam, and post-scan memory corruption.
- **Safe for Clang Shadow Call Stack & `KPatch-Next` `kp_rox_mem`:** Built with `-ffixed-x18`, `-mgeneral-regs-only`, and plain `READ_ONCE`/`WRITE_ONCE` counters (zero `ldxr`/`stxr` exclusive-monitor loops and zero FP/SIMD instructions).
- **Dynamic symbol resolution with LTO fallback:** Resolves hook targets via `kallsyms_lookup_name` plus `kallsyms_on_each_symbol` suffix matching for Clang ThinLTO/FullLTO static symbols (`.llvm.*` / `.isra.*`).
- **Automatic Coexist vs. Standalone detection:** Detects `sh_security_compute_av_user`, `sh_security_context_to_sid_core`, or `sh_selinux_kernel_status_page` at `init()` and adapts its hook set automatically.

### Hook Matrix

| Bit | Mask | Kernel Symbol (4.14–5.10) | Coexist Mode (`sh_coexist=1`, default `0xf`) | Standalone Mode (`sh_coexist=0`, default `0x1f`) | Purpose |
|---|---|---|---|---|---|
| 0 | `0x01` | `security_inode_setxattr` (5 args) | `before`-only (pointer redirect) | `before`-only (pointer redirect) | Closes `NETLINK_SELINUX` socket `setxattr("security.selinux")` probe (`u:r:adbroot:s0` → `-EINVAL` instead of `-EACCES`) |
| 1 | `0x02` | `selinux_setprocattr` (3 args) | `before`-only (pointer redirect) | `before`-only (pointer redirect) | Filters `/proc/self/attr/current` for `adbroot` and root/ROM types with constant-work timing symmetry |
| 2 | `0x04` | `sel_write_context` (3 args) | **`after`-only** (4-instruction fast-path) | `before`-only (pointer redirect) | Hides `u:r:adbroot:s0` & root/ROM types on `/sys/fs/selinux/context` without skewing `ksu_types` timing |
| 3 | `0x08` | `sel_write_access` (3 args) | `before` + `after` (preserves `sh_*` `seqno`) | `before` + `after` (+ patches `seqno=1`) | Masks `adbd -> adbroot` binder and DirtySepolicy / DuckDetector / TEESimulator access queries |
| 4 | `0x10` | `selinux_status_update_policyload` (2 args) | *Not installed* (handled by `sh_*`) | `before`-only (`skip_origin=1`) | Prevents status-page `policyload` counter drift on standalone kernels |

### Why `sel_write_context` Uses an `after`-Only 4-Instruction Fast-Path in Coexist Mode

In Linux 4.14 `selinux_transaction_write()`:
```c
data = simple_transaction_get(file, buf, size); // wrapped by sh_simple_transaction_get
if (IS_ERR(data))
    return PTR_ERR(data);                       // A ("u:r:ksu:s0") exits here
rv = write_op[ino](file, data, size);           // sel_write_context only runs for B ("u:r:inv:s0")
```
When `sh_simple_transaction_get` rejects `A = u:r:ksu:s0` early before `write_op[SEL_CONTEXT]`, any `before` hook on `sel_write_context` runs **only** for the invalid control `B = u:r:inv:s0`, adding ~1.2–1.3 µs exclusively to `B` and triggering a `ksu_types` timing anomaly (`A < B`).

In coexist mode (`g_sh_coexist == 1`), `sel_write_context` installs only `after_sel_write_context` (`before = NULL`), whose fast-path compiles to 4 ARM64 instructions with no stack frame:
```asm
ldr  x1, [x0, #80]                 // ret = a->ret
cmp  x1, #0
b.le .Lret                         // B ("u:r:inv:s0") ret == -EINVAL -> return immediately
b    after_sel_write_context_slow  // tail-call ONLY for valid contexts (ret > 0, e.g. adbroot)
```
- Invalid queries (`ret <= 0`, including `u:r:inv:s0`) bypass stack allocation, `current_uid()`, `probe_kernel_read()`, and table matching completely (~0–1 timer tick on a 19.2 MHz `cntvct_el0`), keeping `A` vs `B` balanced ~50/50.
- Valid hidden contexts (`ret > 0`, e.g. `u:r:adbroot:s0`, `lineage_*`, `livedisplay*`, `zygisk_file`, etc.) enter the `noinline` slow path and have their return value overridden to `-EINVAL` without mutating the transaction buffer.

---

## Filtered SELinux Types & Rules

- **Exact type matches (case-insensitive):** `magisk`, `magisk_file`, `kitsune`, `apatch`, `ksu`, `kernelsu`, `ksu_file`, `lsposed`, `lsposed_file`, `xposed`, `xposed_data`, `xposed_file`, `riru`, `adbroot`, `su`, `supersu`, `supolicy`, `zygisk`, `zygisk_file`, `yukizygisk_file`, `droidspacesd`, `msd_daemon`, `msd_app`, `kp`, `custom_version_prop`.
- **Substring type matches:** `adbroot`, `lineage`, `livedisplay`, `magisk`, `kernelsu`, `lsposed`, `zygisk`.
- **Access masking (`sel_write_access`):** clears `process:execmem` (bit 25) on `system_server -> system_server`, and zeroes allowed masks for stock DirtySepolicy / DuckDetector / TEESimulator pairs (`rootfs->tmpfs`, `kernel->tmpfs`, `kernel->adb_data_file`, `system_server->apk_data_file`, `dex2oat->dex2oat_exec`, `zygote->adb_data_file`, `fsck->fsck`, `fsck_untrusted->fsck_untrusted`, `keystore->adb_data_file`, `keystore->shell_data_file`).
- **Scope:** Applied strictly to app UIDs (`current_uid() >= 10000`); system and root processes (`uid < 10000`) pass through untouched.

---

## Building from Source

### Prerequisites (Linux x86_64 / arm64)
1. Install the ARM64 cross-compiler:
   ```sh
   sudo apt-get update && sudo apt-get install -y gcc-aarch64-linux-gnu make
   ```
2. Clone `KPatch-Next` (or `KernelPatch`) kernel headers:
   ```sh
   git clone --depth 1 https://github.com/KernelSU-Next/KPatch-Next.git ../kpm_work/KPatch-Next
   ```
   *(Or pass `KP_DIR=/path/to/KPatch-Next` to `make`.)*

### Build & Safety Audit
```sh
# Normal build (silent, zero dmesg spam — recommended for daily use)
make normal

# Debug build (rate-limited to 64 dmesg entries)
make debug

# Verify ARM64 safety invariants (x18=0, atomics=0, FP/SIMD=0, UND exports, SHA-256)
make audit

# Remove build artifacts
make clean
```

### Mandatory Compiler Flags (configured in `Makefile`)
- `-ffixed-x18` — required on Android kernels compiled with Clang + `CONFIG_SHADOW_CALL_STACK=y` (and completely safe on GCC kernels without SCS).
- `-mgeneral-regs-only` — prevents FP/SIMD register (`v0`/`q0`) usage in kernel context.
- `-ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns` — prevents GCC from emitting external `memcpy`/`memset` calls.
- `-mno-outline-atomics -fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-PIC -fno-PIE -fno-common`.

---

## Usage

### 1. Manual Load Test (Recommended First)
Copy `dirtyduck_414_0.1.16-414.kpm` to `/data/local/tmp/` and load it as root:

```sh
sync
kpm load /data/local/tmp/dirtyduck_414_0.1.16-414.kpm
dmesg | grep dirtyduck_414 | tail -n 5
```

Expected `dmesg` output:
```text
[dirtyduck_414] loaded v=0.1.16-414 kver=4.14.357 sh_coexist=1 hooks=4 mask=0xf ctu=0 dbg=0 event=-
```

### 2. Optional Load Arguments
- Default: `mask=0xf` when `sh_coexist=1`, or `mask=0x1f` when standalone (`sh_coexist=0`).
- Minimal mode (`security_inode_setxattr` + `selinux_setprocattr` only):
  ```sh
  kpm load /data/local/tmp/dirtyduck_414_0.1.16-414.kpm "minimal"
  ```
- Custom hook bitmask (for debugging / bisecting):
  ```sh
  kpm load /data/local/tmp/dirtyduck_414_0.1.16-414.kpm "mask=0xb"
  ```

### 3. Runtime Control (`kpm ctl`)
```sh
# Print status and hit counters (logged to dmesg, and copied to user when safe)
kpm ctl dirtysepolicy_duck_kpm "status"
dmesg | grep dirtyduck_414 | tail -n 5

# Enable rate-limited debug logging (max 64 lines)
kpm ctl dirtysepolicy_duck_kpm "debug 1"

# Disable debug logging
kpm ctl dirtysepolicy_duck_kpm "debug 0"

# Reset hit counters
kpm ctl dirtysepolicy_duck_kpm "reset"
```

### 4. Unload & Persistent Install
```sh
# Safe unload (uses hook_unwrap_remove(..., 0) + synchronize_rcu / msleep)
sync
kpm unload dirtysepolicy_duck_kpm
sync

# Persistent install (example for KPatch-Next)
cp /data/local/tmp/dirtyduck_414_0.1.16-414.kpm /data/adb/kp-next/installed-kpm/
sync
```

---

## Compatibility & Limitations

- **Supported kernels:** **Linux 4.14 – 5.10 ARM64** with `CONFIG_KALLSYMS=y` and a KPM loader (`KPatch-Next` / `KernelPatch`). Live-verified on Xiaomi M2101K6G (`sweet`), kernel `4.14.357-Kujang-X` (Neutron Clang 19, `CONFIG_SHADOW_CALL_STACK=y`), SukiSU Nova v3.0.1 (`sh_*`), and KPatch-Next v0.0.10.
- **Not for GKI ≥ 5.13:** Starting in Linux 5.13, `selinux_setprocattr` changed from 3 arguments to 4 arguments (`struct task_struct *p, const char *name, void *value, size_t size`).
- **Kernels using `write_op` table patching without `sh_*`:** Safe (no crash), but if a kernel replaces `write_op[SEL_CONTEXT]` directly with a custom handler (`my_write_context`) instead of calling `sel_write_context`, hook bit 2 will not be invoked.

---

## License

GPLv3 — see upstream lineage (`geekbyter/dirtysepolicy_kpm` / `Admirepowered/selinux_hook`).
