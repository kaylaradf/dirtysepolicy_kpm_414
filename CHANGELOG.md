# Changelog — dirtysepolicy_duck_kpm (4.14 Coexist Series)

## `0.1.16-414` (2026-12-28) — SELinux Clear (0 DANGER)
- **Fix `ksu_types timing (selinuxfs)`:** Di mode `sh_coexist=1`, hook `sel_write_context` diubah menjadi `after`-only (`before = NULL`) dengan fast-path 4 instruksi (`if (ret <= 0) return;`) dan slow-path `__attribute__((noinline))`.
  - Root cause: `sh_simple_transaction_get` menolak `A = u:r:ksu:s0` sebelum `sel_write_context` dipanggil, sehingga `before_sel_write_context` di `0.1.12`/`0.1.15` hanya membebani `B = u:r:inv:s0` (+1,2–1,3 µs).
  - Dengan `after`-only, overhead `B` turun dari ~1.250 ns menjadi ~30–50 ns, sementara context valid seperti `u:r:adbroot:s0` (`ret > 0`) tetap diubah ke `-EINVAL`.
- Di mode standalone (`sh_coexist=0`), `sel_write_context` tetap menggunakan `before_sel_write_context` constant-work tanpa early-return.
- Menghapus dead-branch `ACCESS_MODE_RESTORE_BUF` di `after_sel_write_access` dan `is_sh_handled_ksu_type()`.
- Terverifikasi live di `4.14.357-Kujang-X`: **SELinux CLEAR (0 DANGER)**, stabil, 0 crash.

## `0.1.15-414` (2026-12-28)
- Mengaktifkan kembali `sel_write_context` (`mask=0xf`) secara zero-mutation (`after = NULL`).
- Stabil (uptime 47+ menit, 0 crash); semua probe context/rule hijau, menyisakan `ksu_types timing (selinuxfs)` `A < B` (−1,2..−1,3 µs) yang kemudian dituntaskan di `0.1.16-414`.

## `0.1.14-414` (2026-12-28)
- Memperluas zero-mutation pointer redirect ke `selinux_setprocattr` dan `sel_write_access` (`mask=0xb`, tanpa `sel_write_context`).
- Terverifikasi stabil dan membuktikan `selinux_setprocattr` + `sel_write_access` tidak menyebabkan crash maupun timing anomaly.

## `0.1.13-414` (2026-12-28)
- Mengganti mutasi buffer in-place pada `security_inode_setxattr` dengan zero-mutation pointer redirect ke sentinel read-only `g_invalid_selinux_ctx` (`"u:r:___:s0"`, `after = NULL`).
- Menambahkan parsing argumen `mask=<hex|dec>` untuk bisect hook satu per satu.

## `0.1.12-414` (2026-12-28)
- **Fix fatal crash CPU watchdog / SCS corruption:** Menambahkan `-ffixed-x18` ke `Makefile`. Tanpa flag ini, `aarch64-linux-gnu-gcc` menghasilkan `mov w18, #1` di `is_blocked_type_ct()`, merusak register Shadow Call Stack `x18` milik kernel Neutron Clang 19 (`CONFIG_SHADOW_CALL_STACK=y`).

## `0.1.11-414` (2026-12-28)
- Menghapus seluruh `__atomic_*` (`ldaxr`/`stlxr`) yang dapat spin-lock pada region `kp_rox_mem` `KPatch-Next` (tanpa `PTE_DBM` pada SoC Kryo/SM7150); menggantinya dengan `READ_ONCE`/`WRITE_ONCE`.

## `0.1.10-414` (2026-12-28)
- **Fix instant crash saat `kpm ctl`:** Menghapus `kf_sprintf` (diganti freestanding `strbuf`), menambahkan `-mgeneral-regs-only` (0 FP/SIMD), dan menjaga `compat_copy_to_user` di balik cek `seq_buf_to_user` (mencegah fallback `trace_seq_copy_to_user` 4.14 yang korup).

## `0.1.9-414` (2026-12-28)
- Penulisan ulang awal dari upstream `dirtyduck` `0.1.8` khusus Linux 4.14 coexist: menghilangkan ketergantungan `selinux_state`, snapshot `security_read_policy` (`rc=-22`), spinlock di softirq, dan `hotpatch_nosync` non-atomik; menambahkan hook `security_inode_setxattr` untuk celah socket `NETLINK_SELINUX` dan tipe `adbroot`.
