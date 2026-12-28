# dirtysepolicy_duck_kpm (`0.1.16-414`)

Kernel Patch Module (KPM) untuk **Linux 4.14 – 5.10 non-GKI arm64** yang kompatibel dengan **KPatch-Next** dan **KernelPatch**, baik berjalan **coexist** bersama in-kernel `selinux_hide` (`sh_*` di SukiSU Nova / xxksu) maupun **standalone** (tanpa `sh_*`).

Diadaptasi dari [geekbyter/dirtysepolicy_kpm](https://github.com/geekbyter/dirtysepolicy_kpm) (GPLv3, fork dari `Admirepowered/selinux_hook`), ditulis ulang agar stabil, bebas crash/watchdog reboot, nol dmesg spam, dan lolos seluruh probe SELinux modern (termasuk `NETLINK_SELINUX` socket `setxattr`, `/proc/self/attr/current`, `DirtySepolicy`, dan `ksu_types` paired timing).

---

## Ringkasan Fitur & Arsitektur

Modul ini **tidak** mengakses offset struct internal kernel (`selinux_state`, `policydb`, `task_struct`, `cred`), **tidak** memakai spinlock, **tidak** memanggil `vmalloc`/`security_read_policy` di atomic context, dan **tidak** memutasi buffer caller.

Saat `init()`, modul mendeteksi otomatis apakah kernel sudah memiliki layer `sh_*` (`sh_security_compute_av_user`, `sh_security_context_to_sid_core`, atau `sh_selinux_kernel_status_page`) lewat `kallsyms_lookup_name`:

| Bit | Mask | Target Simbol (4.14–5.10) | Mode `sh_coexist=1` (default `0xf`) | Mode Standalone `sh_coexist=0` (default `0x1f`) | Fungsi |
|---|---|---|---|---|---|
| 0 | `0x01` | `security_inode_setxattr` (5 arg) | `before`-only (redirect pointer) | `before`-only (redirect pointer) | Menutup probe `setxattr("security.selinux")` pada socket `NETLINK_SELINUX` (`u:r:adbroot:s0` → `-EINVAL` bukan `-EACCES`) |
| 1 | `0x02` | `selinux_setprocattr` (3 arg) | `before`-only (redirect pointer) | `before`-only (redirect pointer) | Menutup probe `/proc/self/attr/current` untuk `adbroot` & tipe root/ROM dengan timing simetris |
| 2 | `0x04` | `sel_write_context` (3 arg) | **`after`-only** (fast-path 4 instruksi) | `before`-only (redirect pointer) | Menutup context validity `/sys/fs/selinux/context` (`u:r:adbroot:s0` → `-EINVAL`) tanpa merusak timing `ksu_types` |
| 3 | `0x08` | `sel_write_access` (3 arg) | `before` + `after` (tanpa patch `seqno`) | `before` + `after` (+ patch `seqno=1`) | Menutup `adbd -> adbroot` binder & pasangan DirtySepolicy / DuckDetector / TEESimulator |
| 4 | `0x10` | `selinux_status_update_policyload` (2 arg) | *Tidak dipasang* (milik `sh_*`) | `before`-only (`skip_origin=1`) | Menjaga counter `policyload` di status page tetap bersih pada kernel standalone |

### Cara Kerja Kunci: Kenapa `sel_write_context` Pakai `after`-only di Mode Coexist

Pada Linux 4.14 `selinux_transaction_write()`:
```c
data = simple_transaction_get(file, buf, size); // di-hook oleh sh_simple_transaction_get
if (IS_ERR(data))
    return PTR_ERR(data);                       // A ("u:r:ksu:s0") langsung keluar di sini
rv = write_op[ino](file, data, size);           // sel_write_context hanya dipanggil untuk B ("u:r:inv:s0")
```
Jika `before_sel_write_context` dipasang saat `sh_*` aktif, maka setiap kali Duck Detector menjalankan benchmark 13.500 pasangan `A = u:r:ksu:s0` vs `B = u:r:inv:s0`, hanya `B` yang membayar biaya hook (~1,2–1,3 µs), memicu `A < B` timing anomaly.

Dengan **`after_sel_write_context` (`before = NULL`)**:
```asm
ldr  x1, [x0, #80]                 // ret = a->ret
cmp  x1, #0
b.le .Lret                         // B ("u:r:inv:s0") ret == -EINVAL -> return dalam 4 instruksi!
b    after_sel_write_context_slow  // tail-call hanya untuk context VALID (ret > 0, mis. adbroot)
```
- `B` (`-EINVAL`) tidak pernah membuat stack frame, tidak memanggil `current_uid()`, `probe_kernel_read()`, maupun loop pencocokan tabel (~0–1 tick timer 19,2 MHz).
- Context valid yang harus disembunyikan (`u:r:adbroot:s0`, `lineage_*`, `livedisplay*`, `magisk`, `zygisk_file`, dll.) memiliki `ret > 0`, masuk ke jalur lambat, dan return value-nya dibalik menjadi `-EINVAL` tanpa memodifikasi buffer.

---

## Daftar Tipe SELinux yang Disembunyikan

- **Exact match (case-insensitive):** `magisk`, `magisk_file`, `kitsune`, `apatch`, `ksu`, `kernelsu`, `ksu_file`, `lsposed`, `lsposed_file`, `xposed`, `xposed_data`, `xposed_file`, `riru`, `adbroot`, `su`, `supersu`, `supolicy`, `zygisk`, `zygisk_file`, `yukizygisk_file`, `droidspacesd`, `msd_daemon`, `msd_app`, `kp`, `custom_version_prop`.
- **Substring match:** `adbroot`, `lineage`, `livedisplay`, `magisk`, `kernelsu`, `lsposed`, `zygisk`.
- **Akses khusus (`sel_write_access`):** `system_server -> system_server process execmem` (clear bit 25), serta pasangan stock DirtySepolicy / DuckDetector / TEESimulator (`rootfs->tmpfs`, `kernel->tmpfs`, `kernel->adb_data_file`, `system_server->apk_data_file`, `dex2oat->dex2oat_exec`, `zygote->adb_data_file`, `fsck->fsck`, `fsck_untrusted->fsck_untrusted`, `keystore->adb_data_file`, `keystore->shell_data_file`).
- Filter hanya aktif untuk **UID aplikasi (`current_uid() >= 10000`)**; proses sistem/root (`uid < 10000`) tidak disentuh.

---

## Cara Build dari Source

### Prasyarat (Linux x86_64 / arm64)
1. Cross-compiler ARM64:
   ```sh
   sudo apt-get update && sudo apt-get install -y gcc-aarch64-linux-gnu make
   ```
2. Header tree `KPatch-Next` (atau `KernelPatch`):
   ```sh
   git clone --depth 1 https://github.com/KernelSU-Next/KPatch-Next.git ../kpm_work/KPatch-Next
   ```
   *(Atau arahkan lewat `KP_DIR=/path/to/KPatch-Next` saat `make`.)*

### Kompilasi & Audit Keamanan
```sh
# Build normal (silent, tanpa dmesg spam — direkomendasikan untuk harian)
make normal

# Build debug (log dibatasi maksimal 64 baris)
make debug

# Jalankan audit instruksi ARM64 (verifikasi x18=0, atomics=0, FP/SIMD=0, UND symbols)
make audit

# Bersihkan artifact build
make clean
```

### Flag Compiler Wajib (Sudah Ada di `Makefile`)
- `-ffixed-x18` — **wajib** untuk kernel Android yang dikompilasi dengan Clang + `CONFIG_SHADOW_CALL_STACK=y` (tetap aman di kernel GCC biasa).
- `-mgeneral-regs-only` — mencegah GCC memakai register FP/SIMD (`v0`/`q0`) di kernel mode.
- `-ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns` — mencegah synthetic `memcpy`/`memset` yang tidak ada di export KPM.
- `-mno-outline-atomics -fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-PIC -fno-PIE -fno-common`.

---

## Cara Pakai di Device

### 1. Uji Manual Lebih Dulu (Disarankan)
Salin file `dirtyduck_414_0.1.16-414.kpm` ke `/data/local/tmp/`, lalu jalankan sebagai root:

```sh
sync
kpm load /data/local/tmp/dirtyduck_414_0.1.16-414.kpm
dmesg | grep dirtyduck_414 | tail -n 5
```

Contoh output `dmesg` normal:
```text
[dirtyduck_414] loaded v=0.1.16-414 kver=4.14.357 sh_coexist=1 hooks=4 mask=0xf ctu=0 dbg=0 event=-
```

### 2. Argumen Opsional Saat Load
- Default: `mask=0xf` saat `sh_coexist=1`, atau `mask=0x1f` saat standalone.
- Mode minimal (hanya `setxattr` + `setprocattr`):
  ```sh
  kpm load /data/local/tmp/dirtyduck_414_0.1.16-414.kpm "minimal"
  ```
- Custom bitmask (untuk bisect/debug):
  ```sh
  kpm load /data/local/tmp/dirtyduck_414_0.1.16-414.kpm "mask=0xb"
  ```

### 3. Kontrol Runtime (`kpm ctl`)
```sh
# Cek status & hit counters (output ditulis ke dmesg; juga ke stdout jika ctu!=0)
kpm ctl dirtysepolicy_duck_kpm "status"
dmesg | grep dirtyduck_414 | tail -n 5

# Aktifkan debug log sementara (maksimal 64 baris)
kpm ctl dirtysepolicy_duck_kpm "debug 1"

# Matikan debug log
kpm ctl dirtysepolicy_duck_kpm "debug 0"

# Reset counter
kpm ctl dirtysepolicy_duck_kpm "reset"
```

### 4. Unload & Instalasi Permanen
```sh
# Unload aman (memakai hook_unwrap_remove(..., 0) + synchronize_rcu/msleep)
sync
kpm unload dirtysepolicy_duck_kpm
sync

# Pasang permanen (contoh KPatch-Next)
cp /data/local/tmp/dirtyduck_414_0.1.16-414.kpm /data/adb/kp-next/installed-kpm/
sync
```

---

## Kompatibilitas & Batasan

- **Cocok untuk:** Linux **4.14 – 5.10** ARM64 dengan `CONFIG_KALLSYMS=y` dan loader `KPatch-Next` / `KernelPatch` (teruji langsung di Xiaomi M2101K6G `sweet`, kernel `4.14.357-Kujang-X` Neutron Clang 19 + SukiSU Nova v3.0.1 + KPatch-Next v0.0.10).
- **Tidak untuk GKI ≥ 5.13:** Di Linux ≥ 5.13, signature `selinux_setprocattr` berubah dari 3 argumen menjadi 4 argumen (`struct task_struct *p, const char *name, void *value, size_t size`).
- **Kernel dengan `selinux_hide` model `write_op` patch (tanpa `sh_*`):** Modul tetap aman/tidak crash, tetapi jika kernel mengganti pointer `write_op[SEL_CONTEXT]` langsung ke `my_write_context`, hook pada `sel_write_context` tidak akan terpanggil.

---

## Lisensi

GPLv3 (mengikuti proyek induk `geekbyter/dirtysepolicy_kpm` / `Admirepowered/selinux_hook`).
