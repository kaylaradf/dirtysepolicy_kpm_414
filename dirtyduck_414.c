/*
 * dirtysepolicy_duck_kpm — Kernel 4.14 Coexist Patch (v0.1.16-414)
 *
 * Adapted from geekbyter/dirtysepolicy_kpm (GPLv3, forked from
 * Admirepowered/selinux_hook) specifically for Linux 4.14–5.10 non-GKI arm64
 * kernels running KPatch-Next / KernelPatch alongside SukiSU Nova / xxksu
 * in-kernel selinux_hide (sh_*), or standalone without sh_*.
 *
 * Key fixes vs upstream v0.1.8 on kernel 4.14:
 *  1. Auto-detects SukiSU Nova / xxksu sh_* via kallsyms (g_sh_coexist):
 *     never double-hooks status page, simple_read_from_buffer,
 *     context_struct_compute_av, string_to_context_struct,
 *     security_read_policy, or write_op table.
 *  2. Zero dependencies on symbols absent/hidden on 4.14 (selinux_state,
 *     selinux_complete_init, selinux_policy_commit, selinux_policy_cancel,
 *     sidtab_cancel_convert, selinux_status_update_seqlock, seq_buf_to_user).
 *  3. Eliminates kernel crash / watchdog reboot causes:
 *     - Built with -ffixed-x18 (preserves CONFIG_SHADOW_CALL_STACK on Clang
 *       kernels) and -mgeneral-regs-only (zero FP/SIMD traps).
 *     - Zero spinlocks and zero ARM64 ldxr/stxr exclusive-monitor loops on
 *       KPatch-Next's kp_rox_mem (plain READ_ONCE/WRITE_ONCE counters).
 *     - Zero vmalloc / security_read_policy calls in atomic context.
 *     - Guards compat_copy_to_user behind seq_buf_to_user availability.
 *     - Zero-mutation hooks (read-only pointer redirection to static sentinel
 *       context or after-only return override) — never writes into caller
 *       xattr/procattr/context buffers.
 *     - Safe unload via hook_unwrap_remove(..., 0) + synchronize_rcu/msleep.
 *  4. Closes NETLINK_SELINUX socket setxattr("security.selinux") gap via
 *     security_inode_setxattr (5 args on 4.14–5.10) — hides u:r:adbroot:s0
 *     and root/ROM contexts as -EINVAL instead of -EACCES.
 *  5. Eliminates ksu_types A/B timing anomaly on both /sys/fs/selinux/context
 *     and /proc/self/attr/current:
 *     - Coexist mode (g_sh_coexist=1): sel_write_context uses after-only with
 *       a 4-instruction fast-path (`if (ret <= 0) return;`) so invalid control
 *       queries ("u:r:inv:s0") skip stack setup, current_uid(),
 *       probe_kernel_read(), and table matching (~0 extra timer ticks vs
 *       sh_simple_transaction_get's rejection of "u:r:ksu:s0").
 *     - Standalone mode (g_sh_coexist=0): sel_write_context uses before-only
 *       constant-work matching + zero-mutation pointer redirect.
 *  6. Masks DirtySepolicy / DuckDetector / TEESimulator access probes on
 *     sel_write_access without corrupting sh_*'s clean seqno.
 *  7. Silent by default (0 dmesg spam); rate-limited debug logging can be
 *     toggled at runtime via `kpm ctl dirtysepolicy_duck_kpm "debug 1"`.
 */

#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/err.h>
#include <asm-generic/rwonce.h>
#include <uapi/asm-generic/errno.h>
#include <common.h>
#include <ksyms.h>
#include <hook.h>
#include <kpmodule.h>
#include <kputils.h>

#ifndef DIRTYDUCK_VERSION
#define KPM_STR2(x) #x
#define KPM_STR(x) KPM_STR2(x)
#ifdef DIRTYDUCK_VERSION_VALUE
#define DIRTYDUCK_VERSION KPM_STR(DIRTYDUCK_VERSION_VALUE)
#else
#define DIRTYDUCK_VERSION "0.1.16-414"
#endif
#endif

#ifndef DIRTYDUCK_VERBOSE
#define DIRTYDUCK_VERBOSE 0
#endif

/* KPatch-Next KPM_VERSION_LEN is 12 bytes (11 chars + NUL). */
KPM_NAME("dirtysepolicy_duck_kpm");
KPM_VERSION(DIRTYDUCK_VERSION);
KPM_LICENSE("GPLv3");
KPM_AUTHOR("geekbyte+414fix");
KPM_DESCRIPTION("4.14 coexist SELinux filter: netlink setxattr + timing-symmetric hide");

#define CTX_MAX_LEN          256
#define MAX_HOOKS            8
#define DEBUG_LOG_LIMIT      64
#define PROCESS_EXECMEM_BIT  (1U << 25)

/* Encoding for a->local.data0 in sel_write_access */
#define ACCESS_MODE_NONE         0ULL
#define ACCESS_MODE_MASK_ZERO    2ULL
#define ACCESS_MODE_MASK_EXECMEM 3ULL

struct hook_entry {
    void *func;
    void *before;
    void *after;
    const char *name;
};

static struct hook_entry g_hooks[MAX_HOOKS];
static int g_hook_count;
static u32 g_hook_mask;
static int g_sh_coexist;
static int g_has_seq_buf_ctu;

static volatile int g_exiting;
static volatile int g_debug = DIRTYDUCK_VERBOSE;
static volatile u32 g_debug_logs;

/* Diagnostic hit counters (lock-free atomic increments) */
static volatile u32 g_hit_setxattr;
static volatile u32 g_hit_procattr;
static volatile u32 g_hit_context;
static volatile u32 g_hit_access_block;
static volatile u32 g_hit_access_mask;

/* Optional kernel helpers resolved at init */
static long (*g_probe_read_fn)(void *dst, const void *src, size_t size);
static void (*g_synchronize_rcu_fn)(void);
static void (*g_msleep_fn)(unsigned int msecs);
static unsigned long (*g_copy_to_user_fn)(void __user *to, const void *from, unsigned long n);

/* -------------------------------------------------------------------------
 * Small freestanding helpers (no libc, no spinlocks, no ldxr/stxr atomics!)
 *
 * IMPORTANT: KPatch-Next allocates KPM .bss inside kp_rox_mem (start.c does
 * not set PTE_DBM on _kp_rox_start). Using ARM64 exclusive-monitor loops
 * (ldxr/stxr / ldaxr/stlxr via __atomic_*) on kp_rox_mem can spin forever on
 * Qualcomm Kryo/SM7150 (causing RCU stall & msm_watchdog bark on the calling
 * CPU). Always use plain READ_ONCE/WRITE_ONCE for counters & flags, matching
 * upstream dirtyduck v0.1.8.
 * ------------------------------------------------------------------------- */

static inline u32 stat_inc(volatile u32 *p)
{
    u32 v = READ_ONCE(*p) + 1;
    WRITE_ONCE(*p, v);
    return v;
}

static inline bool debug_log_allowed(void)
{
    if (!READ_ONCE(g_debug))
        return false;
    return stat_inc(&g_debug_logs) <= DEBUG_LOG_LIMIT;
}

static inline char ascii_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static bool str_eq_lit(const char *s, const char *lit)
{
    size_t i;

    if (!s || !lit)
        return false;

    for (i = 0; lit[i]; i++) {
        if (s[i] != lit[i])
            return false;
    }
    return s[i] == '\0';
}

static size_t bounded_strlen(const char *s, size_t max)
{
    size_t i = 0;

    if (!s)
        return 0;
    while (i < max && s[i])
        i++;
    return i;
}

static bool contains_case_lit(const char *s, size_t len,
                              const char *lit, size_t lit_len)
{
    size_t i, j;

    if (!s || !lit || !lit_len || len < lit_len)
        return false;

    for (i = 0; i + lit_len <= len; i++) {
        for (j = 0; j < lit_len; j++) {
            if (ascii_lower(s[i + j]) != ascii_lower(lit[j]))
                break;
        }
        if (j == lit_len)
            return true;
    }
    return false;
}

#define contains_lit(s, len, lit) contains_case_lit((s), (len), (lit), sizeof(lit) - 1)

static bool safe_read_kernel(void *dst, const void *src, size_t len)
{
    size_t i;
    char *d = (char *)dst;
    const char *s = (const char *)src;

    if (!d || !s || !len)
        return false;

    if (g_probe_read_fn)
        return g_probe_read_fn(dst, src, len) == 0;

    for (i = 0; i < len; i++)
        d[i] = s[i];
    return true;
}

static bool safe_read_cstr(char *dst, size_t dst_size, const char *src)
{
    size_t i;

    if (!dst || !dst_size || !src)
        return false;

    if (g_probe_read_fn) {
        /* Read byte-by-byte up to dst_size - 1 without crossing unmapped page */
        for (i = 0; i < dst_size - 1; i++) {
            char c = 0;
            if (g_probe_read_fn(&c, src + i, 1) != 0)
                return false;
            dst[i] = c;
            if (!c)
                return true;
        }
        dst[dst_size - 1] = '\0';
        return true;
    }

    for (i = 0; i < dst_size - 1; i++) {
        char c = src[i];
        dst[i] = c;
        if (!c)
            return true;
    }
    dst[dst_size - 1] = '\0';
    return true;
}

/* -------------------------------------------------------------------------
 * Constant-work SELinux type matching (for timing symmetry)
 * ------------------------------------------------------------------------- */

struct lit_entry {
    const char *s;
    u8 len;
};

#define LIT(str) { str, (u8)(sizeof(str) - 1) }

/* Exact type-segment matches (case-insensitive) */
static const struct lit_entry g_blocked_exact_types[] = {
    LIT("magisk"),
    LIT("magisk_file"),
    LIT("kitsune"),
    LIT("apatch"),
    LIT("ksu"),
    LIT("kernelsu"),
    LIT("ksu_file"),
    LIT("lsposed"),
    LIT("lsposed_file"),
    LIT("xposed"),
    LIT("xposed_data"),
    LIT("xposed_file"),
    LIT("riru"),
    LIT("adbroot"),
    LIT("su"),
    LIT("supersu"),
    LIT("supolicy"),
    LIT("zygisk"),
    LIT("zygisk_file"),
    LIT("yukizygisk_file"),
    LIT("droidspacesd"),
    LIT("msd_daemon"),
    LIT("msd_app"),
    LIT("kp"),
    LIT("custom_version_prop"),
};

/* Substring markers inside the type segment (catches adbroot_*, lineage_*, etc.) */
static const struct lit_entry g_blocked_sub_types[] = {
    LIT("adbroot"),
    LIT("lineage"),
    LIT("livedisplay"),
    LIT("magisk"),
    LIT("kernelsu"),
    LIT("lsposed"),
    LIT("zygisk"),
};

/*
 * Always traverses both tables without early return so that blocked types
 * (e.g. "ksu", "adbroot") and nonexistent control types (e.g. "inv") incur
 * identical hook-side work before entering the kernel's SELinux parser.
 */
static bool is_blocked_type_ct(const char *type, size_t type_len)
{
    unsigned int matched = 0;
    size_t i, j;

    if (!type || !type_len)
        return false;

    for (i = 0; i < sizeof(g_blocked_exact_types) / sizeof(g_blocked_exact_types[0]); i++) {
        const char *lit = g_blocked_exact_types[i].s;
        size_t l = g_blocked_exact_types[i].len;
        unsigned int eq = (type_len == l) ? 1U : 0U;

        if (eq) {
            for (j = 0; j < l; j++) {
                if (ascii_lower(type[j]) != lit[j])
                    eq = 0U;
            }
        }
        matched |= eq;
    }

    for (i = 0; i < sizeof(g_blocked_sub_types) / sizeof(g_blocked_sub_types[0]); i++) {
        const char *lit = g_blocked_sub_types[i].s;
        size_t l = g_blocked_sub_types[i].len;

        if (contains_case_lit(type, type_len, lit, l))
            matched |= 1U;
    }

    return matched != 0U;
}

/*
 * Parse a single SELinux context token ("user:role:type[:mls]") starting at
 * buf[start..end) and extract the type slice [type_off, type_off + type_len).
 */
static bool extract_ctx_type_range(const char *buf, size_t start, size_t end,
                                   size_t *out_off, size_t *out_len)
{
    size_t i;
    size_t first = (size_t)-1;
    size_t second = (size_t)-1;
    size_t third = (size_t)-1;

    if (!buf || start >= end)
        return false;

    for (i = start; i < end; i++) {
        char c = buf[i];
        if (c == '\0' || c == ' ' || c == '\t' || c == '\n' || c == '\r')
            break;
        if (c != ':')
            continue;
        if (first == (size_t)-1)
            first = i;
        else if (second == (size_t)-1)
            second = i;
        else {
            third = i;
            break;
        }
    }

    if (first == (size_t)-1 || second == (size_t)-1)
        return false;
    if (first == start || second <= first + 1)
        return false;

    if (third == (size_t)-1) {
        /* Context without MLS suffix ("u:r:type") */
        third = i;
    }

    if (third <= second + 1)
        return false;

    *out_off = second + 1;
    *out_len = third - (second + 1);
    return true;
}

static size_t trim_ctx_buf_end(const char *buf, size_t len)
{
    size_t end = len;

    while (end > 0) {
        char c = buf[end - 1];
        if (c == '\0' || c == '\n' || c == '\r' || c == ' ' || c == '\t')
            end--;
        else
            break;
    }
    return end;
}

static size_t skip_ws(const char *buf, size_t pos, size_t end)
{
    while (pos < end) {
        char c = buf[pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
            pos++;
        else
            break;
    }
    return pos;
}

static size_t skip_non_ws(const char *buf, size_t pos, size_t end)
{
    while (pos < end) {
        char c = buf[pos];
        if (c == '\0' || c == ' ' || c == '\t' || c == '\n' || c == '\r')
            break;
        pos++;
    }
    return pos;
}

/* -------------------------------------------------------------------------
 * Access response patching helpers (for stock-context DirtySepolicy/Duck pairs)
 * ------------------------------------------------------------------------- */

static bool query_has_pair(const char *query, size_t len,
                           const char *scon, const char *tcon)
{
    return contains_case_lit(query, len, scon, bounded_strlen(scon, 64)) &&
           contains_case_lit(query, len, tcon, bounded_strlen(tcon, 64));
}

static bool is_system_server_self_process_query(const char *query, size_t len)
{
    static const char pat[] = "u:r:system_server:s0 u:r:system_server:s0 2";
    size_t pat_len = sizeof(pat) - 1;
    size_t i;

    if (len < pat_len)
        return false;
    for (i = 0; i < pat_len; i++) {
        if (query[i] != pat[i])
            return false;
    }
    return len == pat_len || query[pat_len] == '\0' || query[pat_len] == ' ' ||
           query[pat_len] == '\n' || query[pat_len] == '\r';
}

static bool should_mask_stock_access_zero(const char *query, size_t len)
{
    /* DirtySepolicy stock-context probes */
    if (query_has_pair(query, len, "u:object_r:rootfs:s0", "u:object_r:tmpfs:s0"))
        return true;
    if (query_has_pair(query, len, "u:r:kernel:s0", "u:object_r:tmpfs:s0"))
        return true;
    if (query_has_pair(query, len, "u:r:kernel:s0", "u:object_r:adb_data_file:s0"))
        return true;
    if (query_has_pair(query, len, "u:r:system_server:s0", "u:object_r:apk_data_file:s0"))
        return true;
    if (query_has_pair(query, len, "u:r:dex2oat:s0", "u:object_r:dex2oat_exec:s0"))
        return true;
    if (query_has_pair(query, len, "u:r:zygote:s0", "u:object_r:adb_data_file:s0"))
        return true;

    /* DuckDetector additions */
    if (query_has_pair(query, len, "u:r:fsck:s0", "u:r:fsck:s0"))
        return true;
    if (query_has_pair(query, len, "u:r:fsck_untrusted:s0", "u:r:fsck_untrusted:s0"))
        return true;

    /* TEESimulator-RS / TrustAttestor keystore file access probes */
    if (query_has_pair(query, len, "u:r:keystore:s0", "u:object_r:adb_data_file:s0"))
        return true;
    if (query_has_pair(query, len, "u:r:keystore:s0", "u:object_r:shell_data_file:s0"))
        return true;

    return false;
}

static ssize_t patch_response_allowed_zero(char *buf, ssize_t ret)
{
    char *p = buf;
    char *end = buf + ret;
    char *tok_end;
    size_t move;
    size_t j;

    if (ret <= 0 || !buf)
        return ret;

    while (p < end && *p == ' ')
        p++;
    tok_end = p;
    while (tok_end < end && *tok_end != ' ' &&
           *tok_end != '\0' && *tok_end != '\n')
        tok_end++;

    if (p >= tok_end)
        return ret;

    p[0] = '0';
    move = (size_t)(end - tok_end);
    if (tok_end != p + 1) {
        for (j = 0; j < move; j++)
            p[1 + j] = tok_end[j];
        ret -= (ssize_t)(tok_end - (p + 1));
    }
    return ret;
}

static ssize_t patch_response_clear_bits(char *buf, ssize_t ret, u32 clear_mask)
{
    char *tok_start = buf;
    char *tok_end;
    char *p2;
    char *end = buf + ret;
    char hex[8];
    int n = 0;
    int i;
    size_t j, move;
    u32 v = 0;

    if (ret <= 0 || !buf)
        return ret;

    while (tok_start < end && *tok_start == ' ')
        tok_start++;
    tok_end = tok_start;
    while (tok_end < end && *tok_end != ' ' &&
           *tok_end != '\0' && *tok_end != '\n')
        tok_end++;

    if (tok_start >= tok_end || tok_end - tok_start > 8)
        return ret;

    for (p2 = tok_start; p2 < tok_end; p2++) {
        char c = *p2;
        v <<= 4;
        if (c >= '0' && c <= '9')
            v |= (u32)(c - '0');
        else if (c >= 'a' && c <= 'f')
            v |= (u32)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            v |= (u32)(c - 'A' + 10);
        else
            return ret;
    }

    v &= ~clear_mask;

    if (!v) {
        hex[n++] = '0';
    } else {
        while (v) {
            hex[n++] = "0123456789abcdef"[v & 0xf];
            v >>= 4;
        }
    }
    for (i = 0; i < n / 2; i++) {
        char t = hex[i];
        hex[i] = hex[n - 1 - i];
        hex[n - 1 - i] = t;
    }

    move = (size_t)(end - tok_end);
    for (j = 0; j < (size_t)n; j++)
        tok_start[j] = hex[j];
    for (j = 0; j < move; j++)
        tok_start[n + j] = tok_end[j];

    ret -= (ssize_t)((tok_end - tok_start) - n);
    return ret;
}

static ssize_t patch_response_seqno(char *buf, ssize_t ret, u32 new_seqno)
{
    char *p = buf;
    char *end = buf + ret;
    char *tok_start;
    char new_str[12];
    int ns_len;
    int tok;
    ssize_t diff;

    if (ret <= 0 || !buf)
        return ret;

    for (tok = 0; tok < 4; tok++) {
        while (p < end && *p == ' ') p++;
        while (p < end && *p != ' ') p++;
    }
    while (p < end && *p == ' ') p++;
    tok_start = p;
    while (p < end && *p != ' ' && *p != '\0' && *p != '\n') p++;

    if (tok_start >= p)
        return ret;

    {
        u32 v = new_seqno;
        int i = 0;
        char tmp[12];
        if (v == 0) {
            new_str[0] = '0';
            ns_len = 1;
        } else {
            while (v > 0) {
                tmp[i++] = (char)('0' + (v % 10));
                v /= 10;
            }
            for (ns_len = 0; ns_len < i; ns_len++)
                new_str[ns_len] = tmp[i - 1 - ns_len];
        }
    }

    diff = (ssize_t)ns_len - (ssize_t)(p - tok_start);
    if (diff != 0) {
        char *dst = tok_start + ns_len;
        char *src = p;
        size_t move = (size_t)(end - src);
        int j;
        if (diff < 0) {
            for (j = 0; j < (int)move; j++)
                dst[j] = src[j];
        } else {
            for (j = (int)move - 1; j >= 0; j--)
                dst[j] = src[j];
        }
        ret += diff;
    }

    {
        int k;
        for (k = 0; k < ns_len; k++)
            tok_start[k] = new_str[k];
    }
    return ret;
}

/* -------------------------------------------------------------------------
 * Hook 1: security_inode_setxattr(dentry, name, value, size, flags) [argc=5]
 * Closes DuckDetector NETLINK_SELINUX socket security.selinux setxattr probe.
 *
 * Uses zero-mutation pointer redirection (replaces arg2/arg3 with a static
 * guaranteed-nonexistent context string) so we NEVER write into the caller's
 * xattr buffer and need NO after-hook at all.
 * ------------------------------------------------------------------------- */

/* Guaranteed-nonexistent static contexts (no trailing '\n', kmalloc-16 slab).
 * Redirecting arg pointers to these read-only strings avoids mutating any
 * caller buffer and removes the need for after-hooks on setxattr/procattr. */
static const char g_invalid_selinux_ctx[] = "u:r:___:s0";
static const char g_invalid_access_query[] = "u:r:___:s0 u:r:___:s0 0";

static void before_security_inode_setxattr(hook_fargs5_t *a, void *u)
{
    const char *name;
    const char *value;
    size_t size;
    char kname[32];
    char sample[CTX_MAX_LEN];
    size_t start, end;
    size_t type_off = 0, type_len = 0;

    (void)u;

    if (READ_ONCE(g_exiting) || current_uid() < 10000)
        return;

    name = (const char *)a->arg1;
    value = (const char *)a->arg2;
    size = (size_t)a->arg3;

    if (!name || !value || !size || size > CTX_MAX_LEN)
        return;
    if (!safe_read_cstr(kname, sizeof(kname), name) ||
        !str_eq_lit(kname, "security.selinux"))
        return;
    if (!safe_read_kernel(sample, value, size))
        return;

    end = trim_ctx_buf_end(sample, size);
    start = skip_ws(sample, 0, end);
    if (!extract_ctx_type_range(sample, start, end, &type_off, &type_len))
        return;

    if (!is_blocked_type_ct(sample + type_off, type_len)) {
        if (debug_log_allowed()) {
            size_t slen = end < sizeof(sample) - 1 ? end : sizeof(sample) - 1;
            sample[slen] = '\0';
            pr_info("[dirtyduck_414] setxattr pass uid=%u ctx=\"%s\"\n",
                    current_uid(), sample);
        }
        return;
    }

    stat_inc(&g_hit_setxattr);
    if (debug_log_allowed()) {
        size_t slen = end < sizeof(sample) - 1 ? end : sizeof(sample) - 1;
        sample[slen] = '\0';
        pr_info("[dirtyduck_414] setxattr hide uid=%u ctx=\"%s\"\n",
                current_uid(), sample);
    }

    /* Redirect to a guaranteed-nonexistent static context -> selinux_inode_setxattr
     * runs full avc_has_perm(RELABELFROM) + security_context_to_sid -> -EINVAL. */
    a->arg2 = (uint64_t)g_invalid_selinux_ctx;
    a->arg3 = (uint64_t)(sizeof(g_invalid_selinux_ctx) - 1);
}

/* -------------------------------------------------------------------------
 * Hook 2: selinux_setprocattr(name, value, size) [argc=3]
 * Zero-mutation before-only /proc/self/attr/current filter (adbroot + root
 * types). Redirects blocked types to g_invalid_selinux_ctx (same kmalloc-16
 * slab, no trailing '\n' so selinux_setprocattr never writes to it).
 * ------------------------------------------------------------------------- */

static void before_selinux_setprocattr(hook_fargs3_t *a, void *u)
{
    const char *name;
    const char *value;
    size_t size;
    char kname[16];
    char sample[CTX_MAX_LEN];
    size_t start, end;
    size_t type_off = 0, type_len = 0;

    (void)u;

    if (READ_ONCE(g_exiting) || current_uid() < 10000)
        return;

    name = (const char *)a->arg0;
    value = (const char *)a->arg1;
    size = (size_t)a->arg2;

    if (!name || !value || !size || size > CTX_MAX_LEN)
        return;
    if (!safe_read_cstr(kname, sizeof(kname), name) ||
        !str_eq_lit(kname, "current"))
        return;
    if (!safe_read_kernel(sample, value, size))
        return;

    end = trim_ctx_buf_end(sample, size);
    start = skip_ws(sample, 0, end);
    if (!extract_ctx_type_range(sample, start, end, &type_off, &type_len))
        return;

    if (!is_blocked_type_ct(sample + type_off, type_len)) {
        if (debug_log_allowed()) {
            size_t slen = end < sizeof(sample) - 1 ? end : sizeof(sample) - 1;
            sample[slen] = '\0';
            pr_info("[dirtyduck_414] procattr pass uid=%u ctx=\"%s\"\n",
                    current_uid(), sample);
        }
        return;
    }

    stat_inc(&g_hit_procattr);
    if (debug_log_allowed()) {
        size_t slen = end < sizeof(sample) - 1 ? end : sizeof(sample) - 1;
        sample[slen] = '\0';
        pr_info("[dirtyduck_414] procattr hide uid=%u ctx=\"%s\"\n",
                current_uid(), sample);
    }

    a->arg1 = (uint64_t)g_invalid_selinux_ctx;
    a->arg2 = (uint64_t)(sizeof(g_invalid_selinux_ctx) - 1);
}

/* -------------------------------------------------------------------------
 * Hook 3: sel_write_context(file, buf, size) [argc=3]
 * Zero-mutation /sys/fs/selinux/context filter.
 *
 * Two modes selected automatically at init:
 *  - g_sh_coexist == 1 (SukiSU Nova / xxksu sh_* active):
 *      Installs ONLY after_sel_write_context (before = NULL).
 *      Why: sh_simple_transaction_get() can reject "u:r:ksu:s0" (A) with
 *      ERR_PTR(-EINVAL) BEFORE sel_write_context() is ever invoked, while
 *      "u:r:inv:s0" (B) enters sel_write_context() and returns -EINVAL.
 *      A heavy before-hook adds ~1.2 us ONLY to B (causing A<B timing DANGER).
 *      With after-only + a 4-instruction fast-path (`if (ret <= 0) return;`),
 *      B skips stack setup, current_uid(), probe_kernel_read(), and table
 *      matching completely (~0 extra ticks), while valid ROM/root contexts
 *      such as "u:r:adbroot:s0" (ret > 0) are caught in the slow path and
 *      rewritten to -EINVAL without mutating buf.
 *  - g_sh_coexist == 0 (standalone 4.14 without sh_*):
 *      Installs ONLY before_sel_write_context (after = NULL) with constant-work
 *      matching and zero-mutation redirect to g_invalid_selinux_ctx so A and B
 *      both take the identical kernel security_context_to_sid() miss path.
 * ------------------------------------------------------------------------- */

static __attribute__((noinline)) void
after_sel_write_context_slow(hook_fargs3_t *a, ssize_t ret)
{
    const char *buf;
    char sample[CTX_MAX_LEN];
    size_t read_len, start, end;
    size_t type_off = 0, type_len = 0;

    if (READ_ONCE(g_exiting) || current_uid() < 10000)
        return;

    buf = (const char *)a->arg1;
    if (!buf)
        return;

    read_len = (size_t)ret;
    if (read_len > CTX_MAX_LEN)
        read_len = CTX_MAX_LEN;
    if (!safe_read_kernel(sample, buf, read_len))
        return;

    end = trim_ctx_buf_end(sample, read_len);
    start = skip_ws(sample, 0, end);
    if (!extract_ctx_type_range(sample, start, end, &type_off, &type_len))
        return;

    if (!is_blocked_type_ct(sample + type_off, type_len)) {
        if (debug_log_allowed()) {
            size_t slen = end < sizeof(sample) - 1 ? end : sizeof(sample) - 1;
            sample[slen] = '\0';
            pr_info("[dirtyduck_414] context pass uid=%u ctx=\"%s\"\n",
                    current_uid(), sample);
        }
        return;
    }

    stat_inc(&g_hit_context);
    if (debug_log_allowed()) {
        size_t slen = end < sizeof(sample) - 1 ? end : sizeof(sample) - 1;
        sample[slen] = '\0';
        pr_info("[dirtyduck_414] context hide uid=%u ctx=\"%s\"\n",
                current_uid(), sample);
    }

    a->ret = (uint64_t)(-(long)EINVAL);
}

static void after_sel_write_context(hook_fargs3_t *a, void *u)
{
    ssize_t ret = (ssize_t)a->ret;

    (void)u;
    if (ret <= 0)
        return;

    after_sel_write_context_slow(a, ret);
}

static void before_sel_write_context(hook_fargs3_t *a, void *u)
{
    const char *buf;
    size_t size;
    char sample[CTX_MAX_LEN];
    size_t start, end;
    size_t type_off = 0, type_len = 0;

    (void)u;

    if (READ_ONCE(g_exiting) || current_uid() < 10000)
        return;

    buf = (const char *)a->arg1;
    size = (size_t)a->arg2;
    if (!buf || !size || size > CTX_MAX_LEN)
        return;
    if (!safe_read_kernel(sample, buf, size))
        return;

    end = trim_ctx_buf_end(sample, size);
    start = skip_ws(sample, 0, end);
    if (!extract_ctx_type_range(sample, start, end, &type_off, &type_len))
        return;

    if (!is_blocked_type_ct(sample + type_off, type_len)) {
        if (debug_log_allowed()) {
            size_t slen = end < sizeof(sample) - 1 ? end : sizeof(sample) - 1;
            sample[slen] = '\0';
            pr_info("[dirtyduck_414] context pass uid=%u ctx=\"%s\"\n",
                    current_uid(), sample);
        }
        return;
    }

    stat_inc(&g_hit_context);
    if (debug_log_allowed()) {
        size_t slen = end < sizeof(sample) - 1 ? end : sizeof(sample) - 1;
        sample[slen] = '\0';
        pr_info("[dirtyduck_414] context hide uid=%u ctx=\"%s\"\n",
                current_uid(), sample);
    }

    a->arg1 = (uint64_t)g_invalid_selinux_ctx;
    a->arg2 = (uint64_t)(sizeof(g_invalid_selinux_ctx) - 1);
}

/* -------------------------------------------------------------------------
 * Hook 4: sel_write_access(file, buf, size) [argc=3]
 * Handles blocked types in scon/tcon via same-length substitution and masks
 * stock-context DirtySepolicy / Duck / TEESimulator pairs in response buffer.
 * ------------------------------------------------------------------------- */

static void before_sel_write_access(hook_fargs3_t *a, void *u)
{
    char *buf;
    size_t size;
    char sample[CTX_MAX_LEN];
    size_t end;
    size_t tok1_start, tok1_end;
    size_t tok2_start, tok2_end;
    bool blk1 = false, blk2 = false;
    size_t off1 = 0, len1 = 0, off2 = 0, len2 = 0;

    (void)u;
    a->local.data0 = ACCESS_MODE_NONE;
    a->local.data1 = 0;

    if (READ_ONCE(g_exiting) || current_uid() < 10000)
        return;

    buf = (char *)a->arg1;
    size = (size_t)a->arg2;
    if (!buf || !size || size > CTX_MAX_LEN)
        return;
    if (!safe_read_kernel(sample, buf, size))
        return;

    end = trim_ctx_buf_end(sample, size);
    tok1_start = skip_ws(sample, 0, end);
    tok1_end = skip_non_ws(sample, tok1_start, end);
    tok2_start = skip_ws(sample, tok1_end, end);
    tok2_end = skip_non_ws(sample, tok2_start, end);

    if (extract_ctx_type_range(sample, tok1_start, tok1_end, &off1, &len1))
        blk1 = is_blocked_type_ct(sample + off1, len1);
    if (extract_ctx_type_range(sample, tok2_start, tok2_end, &off2, &len2))
        blk2 = is_blocked_type_ct(sample + off2, len2);

    if (blk1 || blk2) {
        stat_inc(&g_hit_access_block);
        if (debug_log_allowed()) {
            size_t slen = end < sizeof(sample) - 1 ? end : sizeof(sample) - 1;
            sample[slen] = '\0';
            pr_info("[dirtyduck_414] access hide uid=%u query=\"%s\"\n",
                    current_uid(), sample);
        }
        /* Zero-mutation redirect: sel_write_access reads scon="u:r:___:s0",
         * fails security_context_str_to_sid with -EINVAL without writing buf. */
        a->arg1 = (uint64_t)g_invalid_access_query;
        a->arg2 = (uint64_t)(sizeof(g_invalid_access_query) - 1);
        return;
    }

    if (is_system_server_self_process_query(sample + tok1_start, end - tok1_start)) {
        a->local.data0 = ACCESS_MODE_MASK_EXECMEM;
        stat_inc(&g_hit_access_mask);
        if (debug_log_allowed()) {
            size_t slen = end < sizeof(sample) - 1 ? end : sizeof(sample) - 1;
            sample[slen] = '\0';
            pr_info("[dirtyduck_414] access mask_execmem uid=%u query=\"%s\"\n",
                    current_uid(), sample);
        }
    } else if (should_mask_stock_access_zero(sample + tok1_start, end - tok1_start)) {
        a->local.data0 = ACCESS_MODE_MASK_ZERO;
        stat_inc(&g_hit_access_mask);
        if (debug_log_allowed()) {
            size_t slen = end < sizeof(sample) - 1 ? end : sizeof(sample) - 1;
            sample[slen] = '\0';
            pr_info("[dirtyduck_414] access mask_zero uid=%u query=\"%s\"\n",
                    current_uid(), sample);
        }
    } else if (debug_log_allowed()) {
        size_t slen = end < sizeof(sample) - 1 ? end : sizeof(sample) - 1;
        sample[slen] = '\0';
        pr_info("[dirtyduck_414] access pass uid=%u query=\"%s\"\n",
                current_uid(), sample);
    }
}

static void after_sel_write_access(hook_fargs3_t *a, void *u)
{
    uint64_t mode;
    char *rbuf;
    ssize_t ret;

    (void)u;

    mode = a->local.data0;
    rbuf = (char *)a->arg1;
    ret = (ssize_t)a->ret;

    if (!READ_ONCE(g_exiting) && ret > 0 && rbuf) {
        if (mode == ACCESS_MODE_MASK_EXECMEM) {
            ssize_t new_ret = patch_response_clear_bits(rbuf, ret, PROCESS_EXECMEM_BIT);
            if (new_ret > 0) {
                ret = new_ret;
                a->ret = (uint64_t)new_ret;
            }
        } else if (mode == ACCESS_MODE_MASK_ZERO) {
            ssize_t new_ret = patch_response_allowed_zero(rbuf, ret);
            if (new_ret > 0) {
                ret = new_ret;
                a->ret = (uint64_t)new_ret;
            }
        }
        /* Only patch seqno if SukiSU Nova sh_security_compute_av_user is NOT active. */
        if (!g_sh_coexist && current_uid() >= 10000) {
            ssize_t new_ret = patch_response_seqno(rbuf, ret, 1);
            if (new_ret > 0)
                a->ret = (uint64_t)new_ret;
        }
    }
}

/* -------------------------------------------------------------------------
 * Freestanding string-buffer formatter (zero kf_sprintf dependency)
 * ------------------------------------------------------------------------- */

struct strbuf {
    char *buf;
    size_t cap;
    size_t pos;
};

static void sb_init(struct strbuf *sb, char *buf, size_t cap)
{
    sb->buf = buf;
    sb->cap = cap;
    sb->pos = 0;
    if (buf && cap)
        buf[0] = '\0';
}

static void sb_putc(struct strbuf *sb, char c)
{
    if (!sb || !sb->buf || sb->pos + 1 >= sb->cap)
        return;
    sb->buf[sb->pos++] = c;
    sb->buf[sb->pos] = '\0';
}

static void sb_puts(struct strbuf *sb, const char *s)
{
    if (!sb || !s)
        return;
    while (*s)
        sb_putc(sb, *s++);
}

static void sb_put_u32(struct strbuf *sb, u32 v)
{
    char tmp[12];
    int n = 0;

    if (v == 0) {
        sb_putc(sb, '0');
        return;
    }
    while (v > 0 && n < (int)sizeof(tmp)) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0)
        sb_putc(sb, tmp[--n]);
}

static void sb_put_hex(struct strbuf *sb, u32 v)
{
    static const char hex[] = "0123456789abcdef";
    char tmp[8];
    int n = 0;

    sb_puts(sb, "0x");
    if (v == 0) {
        sb_putc(sb, '0');
        return;
    }
    while (v > 0 && n < (int)sizeof(tmp)) {
        tmp[n++] = hex[v & 0xf];
        v >>= 4;
    }
    while (n > 0)
        sb_putc(sb, tmp[--n]);
}

/* -------------------------------------------------------------------------
 * Optional standalone-only hook (installed ONLY when sh_coexist == 0)
 * ------------------------------------------------------------------------- */

static void before_selinux_status_update_policyload(hook_fargs2_t *a, void *u)
{
    (void)u;
    if (!READ_ONCE(g_exiting) && kver < VERSION(6, 6, 0))
        a->skip_origin = 1;
}

/* -------------------------------------------------------------------------
 * Hook installation (with LTO suffix fallback) / safe teardown
 * ------------------------------------------------------------------------- */

struct suffix_lookup {
    const char *base;
    unsigned long addr;
};

static bool suffix_match_non_cfi(const char *name, const char *base)
{
    size_t i;

    if (!name || !base)
        return false;
    for (i = 0; base[i]; i++) {
        if (name[i] != base[i])
            return false;
    }
    if ((name[i] != '.' && name[i] != '$') || !name[i + 1])
        return false;
    /* Skip CFI jump-table stubs */
    if (contains_lit(name + i + 1, bounded_strlen(name + i + 1, 64), "cfi"))
        return false;
    return true;
}

static int suffix_lookup_cb(void *data, const char *name,
                            struct module *mod, unsigned long addr)
{
    struct suffix_lookup *lk = (struct suffix_lookup *)data;

    (void)mod;
    if (!lk || lk->addr || !addr)
        return 0;
    if (!suffix_match_non_cfi(name, lk->base))
        return 0;
    lk->addr = addr;
    return 1;
}

static unsigned long resolve_symbol_flex(const char *sym)
{
    unsigned long addr;
    struct suffix_lookup lk;

    if (!sym)
        return 0;

    addr = (unsigned long)kallsyms_lookup_name(sym);
    if (addr)
        return addr;

    /* Fallback for Clang ThinLTO/FullLTO suffixed static symbols on <= 6.1 */
    if (kver <= VERSION(6, 1, 0) && kallsyms_on_each_symbol) {
        lk.base = sym;
        lk.addr = 0;
        kallsyms_on_each_symbol(suffix_lookup_cb, &lk);
        if (lk.addr)
            return lk.addr;
    }
    return 0;
}

static int add_hook(const char *sym, int argc, void *before, void *after)
{
    unsigned long addr;
    hook_err_t err;

    if (g_hook_count >= MAX_HOOKS)
        return -ENOSPC;

    addr = resolve_symbol_flex(sym);
    if (!addr) {
        pr_warn("[dirtyduck_414] symbol not found: %s\n", sym);
        return -ENOENT;
    }

    err = hook_wrap((void *)addr, argc, before, after, NULL);
    if (err != HOOK_NO_ERR) {
        pr_err("[dirtyduck_414] hook_wrap %s failed err=%d\n", sym, (int)err);
        return -EIO;
    }

    g_hooks[g_hook_count].func = (void *)addr;
    g_hooks[g_hook_count].before = before;
    g_hooks[g_hook_count].after = after;
    g_hooks[g_hook_count].name = sym;
    g_hook_count++;
    return 0;
}

static void remove_all_hooks_safe(void)
{
    int i;

    WRITE_ONCE(g_exiting, 1);
    asm volatile("dsb ish" ::: "memory");

    for (i = g_hook_count - 1; i >= 0; i--) {
        if (g_hooks[i].func) {
            /* remove=0 keeps the hook_chain_t trampoline memory alive so no
             * concurrent CPU can jump into freed memory during unload. */
            hook_unwrap_remove(g_hooks[i].func, g_hooks[i].before,
                               g_hooks[i].after, 0);
            g_hooks[i].func = NULL;
        }
    }
    g_hook_count = 0;

    /* Bounded grace-period drain before KPatch frees module memory */
    if (g_synchronize_rcu_fn)
        g_synchronize_rcu_fn();
    if (g_msleep_fn)
        g_msleep_fn(50);
}

/* -------------------------------------------------------------------------
 * KPM lifecycle: init, control, exit
 * ------------------------------------------------------------------------- */

static u32 parse_mask_arg(const char *args, size_t len, u32 default_mask)
{
    size_t i;

    if (!args || !len)
        return default_mask;
    if (contains_lit(args, len, "minimal"))
        return 0x3U;

    /* Parse "mask=<hex_or_dec>" e.g. mask=1, mask=2, mask=4, mask=8, mask=0xf */
    for (i = 0; i + 5 < len; i++) {
        if (ascii_lower(args[i]) == 'm' && ascii_lower(args[i + 1]) == 'a' &&
            ascii_lower(args[i + 2]) == 's' && ascii_lower(args[i + 3]) == 'k' &&
            args[i + 4] == '=') {
            size_t p = i + 5;
            u32 val = 0;
            bool is_hex = false;
            bool got_digit = false;

            if (p + 1 < len && args[p] == '0' &&
                (args[p + 1] == 'x' || args[p + 1] == 'X')) {
                is_hex = true;
                p += 2;
            }
            while (p < len) {
                char c = args[p];
                if (c >= '0' && c <= '9') {
                    val = is_hex ? ((val << 4) | (u32)(c - '0'))
                                 : (val * 10U + (u32)(c - '0'));
                    got_digit = true;
                } else if (is_hex && c >= 'a' && c <= 'f') {
                    val = (val << 4) | (u32)(c - 'a' + 10);
                    got_digit = true;
                } else if (is_hex && c >= 'A' && c <= 'F') {
                    val = (val << 4) | (u32)(c - 'A' + 10);
                    got_digit = true;
                } else {
                    break;
                }
                p++;
            }
            if (got_digit)
                return val & 0x1fU;
        }
    }
    return default_mask;
}

static long init(const char *args, const char *event, void *__user r)
{
    int installed = 0;
    size_t args_len = bounded_strlen(args, 128);
    u32 default_mask;
    u32 want_mask;

    (void)r;

    WRITE_ONCE(g_exiting, 0);
    g_hook_count = 0;
    g_hook_mask = 0;

    g_probe_read_fn = (void *)kallsyms_lookup_name("copy_from_kernel_nofault");
    if (!g_probe_read_fn)
        g_probe_read_fn = (void *)kallsyms_lookup_name("probe_kernel_read");
    g_synchronize_rcu_fn = (void *)kallsyms_lookup_name("synchronize_rcu");
    g_msleep_fn = (void *)kallsyms_lookup_name("msleep");
    g_copy_to_user_fn = (void *)kallsyms_lookup_name("_copy_to_user");
    g_has_seq_buf_ctu = kallsyms_lookup_name("seq_buf_to_user") ? 1 : 0;

    /* Auto-detect SukiSU Nova / SukiSU-Ultra in-kernel selinux_hide sh_* */
    g_sh_coexist =
        (kallsyms_lookup_name("sh_security_compute_av_user") != 0 ||
         kallsyms_lookup_name("sh_security_context_to_sid_core") != 0 ||
         kallsyms_lookup_name("sh_selinux_kernel_status_page") != 0) ? 1 : 0;

    /*
     * When SukiSU Nova sh_* is active (g_sh_coexist=1):
     *  - bit 0 (0x1) security_inode_setxattr: closes NETLINK_SELINUX adbroot
     *  - bit 1 (0x2) selinux_setprocattr:     closes attr/current adbroot & keeps
     *                                         setprocattr timing symmetric (~50/50)
     *  - bit 2 (0x4) sel_write_context:       closes DirtySepolicy adbroot VALID,
     *                                         while delegating ksu/ksu_file to sh_*
     *                                         so selinuxfs timing stays ~0ns (50/50)
     *  - bit 3 (0x8) sel_write_access:        closes adbd->adbroot binder &
     *                                         DirtySepolicy/TEESim access pairs.
     * All 3 context hooks (0x1, 0x2, 0x4) are zero-mutation before-only (after=NULL).
     * Default in sh_coexist=1 is 0xf; standalone 4.14 defaults to 0x1f.
     */
    default_mask = g_sh_coexist ? 0xfU : 0x1fU;
    want_mask = parse_mask_arg(args, args_len, default_mask);

    if ((want_mask & (1U << 0)) &&
        add_hook("security_inode_setxattr", 5,
                 before_security_inode_setxattr,
                 NULL) == 0) {
        g_hook_mask |= (1U << 0);
        installed++;
    }

    if ((want_mask & (1U << 1)) &&
        add_hook("selinux_setprocattr", 3,
                 before_selinux_setprocattr,
                 NULL) == 0) {
        g_hook_mask |= (1U << 1);
        installed++;
    }

    if (want_mask & (1U << 2)) {
        int rc_ctx = g_sh_coexist
            ? add_hook("sel_write_context", 3, NULL, after_sel_write_context)
            : add_hook("sel_write_context", 3, before_sel_write_context, NULL);
        if (rc_ctx == 0) {
            g_hook_mask |= (1U << 2);
            installed++;
        }
    }

    if ((want_mask & (1U << 3)) &&
        add_hook("sel_write_access", 3,
                 before_sel_write_access,
                 after_sel_write_access) == 0) {
        g_hook_mask |= (1U << 3);
        installed++;
    }

    /* Standalone 4.14 (no sh_*) only: keep status page policyload frozen */
    if ((want_mask & (1U << 4)) && !g_sh_coexist && kver < VERSION(5, 19, 0)) {
        if (add_hook("selinux_status_update_policyload", 2,
                     before_selinux_status_update_policyload,
                     NULL) == 0) {
            g_hook_mask |= (1U << 4);
            installed++;
        }
    }

    if (!installed) {
        pr_err("[dirtyduck_414] init failed: 0 hooks installed (kver=%x want=0x%x)\n",
               kver, want_mask);
        return -ENOENT;
    }

    pr_info("[dirtyduck_414] loaded v=%s kver=%u.%u.%u sh_coexist=%d hooks=%d mask=0x%x ctu=%d dbg=%d event=%s\n",
            DIRTYDUCK_VERSION,
            (unsigned)(kver >> 16), (unsigned)((kver >> 8) & 0xff), (unsigned)(kver & 0xff),
            g_sh_coexist, g_hook_count, g_hook_mask,
            g_has_seq_buf_ctu ? 1 : (g_copy_to_user_fn ? 2 : 0),
            READ_ONCE(g_debug), event ?: "-");
    return 0;
}

static long control(const char *args, char *__user out_msg, int outlen)
{
    char argbuf[128];
    char echo[192];
    struct strbuf sb;
    size_t args_len = 0;

    argbuf[0] = '\0';
    if (args && safe_read_cstr(argbuf, sizeof(argbuf), args))
        args_len = bounded_strlen(argbuf, sizeof(argbuf) - 1);

    sb_init(&sb, echo, sizeof(echo));

    if (contains_lit(argbuf, args_len, "debug 1") || contains_lit(argbuf, args_len, "debug on")) {
        WRITE_ONCE(g_debug_logs, 0);
        WRITE_ONCE(g_debug, 1);
        sb_puts(&sb, "debug=1 limit=");
        sb_put_u32(&sb, DEBUG_LOG_LIMIT);
        sb_putc(&sb, '\n');
    } else if (contains_lit(argbuf, args_len, "debug 0") || contains_lit(argbuf, args_len, "debug off")) {
        WRITE_ONCE(g_debug, 0);
        sb_puts(&sb, "debug=0\n");
    } else if (contains_lit(argbuf, args_len, "reset")) {
        WRITE_ONCE(g_hit_setxattr, 0);
        WRITE_ONCE(g_hit_procattr, 0);
        WRITE_ONCE(g_hit_context, 0);
        WRITE_ONCE(g_hit_access_block, 0);
        WRITE_ONCE(g_hit_access_mask, 0);
        WRITE_ONCE(g_debug_logs, 0);
        sb_puts(&sb, "counters reset\n");
    } else {
        /* status / warm / default */
        sb_puts(&sb, "v=");
        sb_puts(&sb, DIRTYDUCK_VERSION);
        sb_puts(&sb, " sh=");
        sb_put_u32(&sb, (u32)g_sh_coexist);
        sb_puts(&sb, " hooks=");
        sb_put_u32(&sb, (u32)g_hook_count);
        sb_puts(&sb, " mask=");
        sb_put_hex(&sb, g_hook_mask);
        sb_puts(&sb, " dbg=");
        sb_put_u32(&sb, (u32)READ_ONCE(g_debug));
        sb_puts(&sb, " setxattr=");
        sb_put_u32(&sb, READ_ONCE(g_hit_setxattr));
        sb_puts(&sb, " procattr=");
        sb_put_u32(&sb, READ_ONCE(g_hit_procattr));
        sb_puts(&sb, " ctx=");
        sb_put_u32(&sb, READ_ONCE(g_hit_context));
        sb_puts(&sb, " acc_blk=");
        sb_put_u32(&sb, READ_ONCE(g_hit_access_block));
        sb_puts(&sb, " acc_msk=");
        sb_put_u32(&sb, READ_ONCE(g_hit_access_mask));
        sb_putc(&sb, '\n');
    }

    /* Always emit to dmesg via printk (verified working on 4.14) */
    pr_info("[dirtyduck_414] ctl: %s", echo);

    /* Copy to user only if out_msg is a valid user VA and a safe copy helper
     * is available (avoids KPatch-Next's broken 4.14 trace_seq fallback). */
    if (out_msg && outlen > 0 && sb.pos > 0) {
        unsigned long uaddr = (unsigned long)out_msg;
        if (uaddr >= 0x10000UL && uaddr < 0x0001000000000000UL) {
            int copy_len = (int)sb.pos + 1;
            if (copy_len > outlen)
                copy_len = outlen;
            if (g_has_seq_buf_ctu) {
                if (compat_copy_to_user(out_msg, echo, copy_len) < 0)
                    return -EFAULT;
            } else if (g_copy_to_user_fn) {
                if (g_copy_to_user_fn(out_msg, echo, (unsigned long)copy_len) != 0)
                    return -EFAULT;
            }
        }
    }
    return 0;
}

static long exit_(void *__user r)
{
    (void)r;
    remove_all_hooks_safe();
    pr_info("[dirtyduck_414] unloaded v=%s setxattr=%u procattr=%u ctx=%u acc_blk=%u acc_msk=%u\n",
            DIRTYDUCK_VERSION,
            READ_ONCE(g_hit_setxattr),
            READ_ONCE(g_hit_procattr),
            READ_ONCE(g_hit_context),
            READ_ONCE(g_hit_access_block),
            READ_ONCE(g_hit_access_mask));
    return 0;
}

KPM_INIT(init);
KPM_CTL0(control);
KPM_EXIT(exit_);
