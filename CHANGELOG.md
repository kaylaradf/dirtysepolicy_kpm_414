# Changelog — dirtysepolicy_duck_kpm (4.14 Coexist Series)

## `0.1.16-414` (2026-12-28) — SELinux Clear (0 DANGER)
- **Fixed `ksu_types` selinuxfs timing anomaly:** In coexist mode (`sh_coexist=1`), switched `sel_write_context` to `after`-only (`before = NULL`) with a 4-instruction fast-path (`if (ret <= 0) return;`) and a `noinline` slow path.
  - Root cause: `sh_simple_transaction_get` rejects `A = u:r:ksu:s0` before `sel_write_context` is invoked, so a `before` hook on `sel_write_context` ran exclusively for `B = u:r:inv:s0` (+1.2–1.3 µs).
  - With `after`-only, overhead on `B` drops from ~1,250 ns to ~30–50 ns (~0–1 timer tick), while valid hidden contexts such as `u:r:adbroot:s0` (`ret > 0`) are still overridden to `-EINVAL`.
- Kept `before_sel_write_context` (constant-work, zero early-return) for standalone kernels (`sh_coexist=0`).
- Removed dead `ACCESS_MODE_RESTORE_BUF` code in `after_sel_write_access` and unused `is_sh_handled_ksu_type()`.
- Live-verified on `4.14.357-Kujang-X`: **SELinux CLEAR (0 DANGER)**, stable, zero crashes.

## `0.1.15-414` (2026-12-28)
- Re-enabled `sel_write_context` (`mask=0xf`) as a zero-mutation `before`-only hook (`after = NULL`).
- Stable (47+ min uptime, zero crashes) with all context/rule probes green; isolated remaining `ksu_types timing (selinuxfs)` `A < B` (−1.2 to −1.3 µs) fixed in `0.1.16-414`.

## `0.1.14-414` (2026-12-28)
- Extended zero-mutation pointer redirection to `selinux_setprocattr` and `sel_write_access` (`mask=0xb`, without `sel_write_context`).
- Verified stability and symmetric timing on `selinux_setprocattr` + `sel_write_access`.

## `0.1.13-414` (2026-12-28)
- Replaced in-place buffer mutation on `security_inode_setxattr` with zero-mutation pointer redirection to static read-only `g_invalid_selinux_ctx` (`"u:r:___:s0"`, `after = NULL`).
- Added `mask=<hex|dec>` load argument for per-hook bisection.

## `0.1.12-414` (2026-12-28)
- **Fixed fatal Shadow Call Stack corruption / watchdog reboot:** Added `-ffixed-x18` to `Makefile`. Without it, `aarch64-linux-gnu-gcc` emitted `mov w18, #1` inside `is_blocked_type_ct()`, corrupting the kernel's `x18` Shadow Call Stack pointer on Clang kernels with `CONFIG_SHADOW_CALL_STACK=y`.

## `0.1.11-414` (2026-12-28)
- Removed all `__atomic_*` (`ldaxr`/`stlxr`) operations that could spin indefinitely on `KPatch-Next`'s `kp_rox_mem` (lacking `PTE_DBM` on Kryo/SM7150); replaced with plain `READ_ONCE`/`WRITE_ONCE`.

## `0.1.10-414` (2026-12-28)
- **Fixed instant crash on `kpm ctl`:** Removed `kf_sprintf` (replaced with a freestanding `strbuf` formatter), added `-mgeneral-regs-only` (0 FP/SIMD), and guarded `compat_copy_to_user` behind `seq_buf_to_user` detection (avoiding `KPatch-Next`'s broken 4.14 `trace_seq_copy_to_user` fallback).

## `0.1.9-414` (2026-12-28)
- Initial Linux 4.14 coexist rewrite of upstream `dirtyduck` `0.1.8`: eliminated `selinux_state` dependency, broken `security_read_policy` snapshots (`rc=-22`), softirq spinlock deadlocks, and non-atomic `hotpatch_nosync` writes; added `security_inode_setxattr` hook for `NETLINK_SELINUX` socket probes and `adbroot` hiding.
