/* guard.c - PS5 Guard v0.3 core.
 *
 * Read-only scanner + snapshot/diff:
 *   - walks configured roots (opendir/readdir/lstat, never follows symlinks)
 *   - SHA-256 for files <= 1 GiB; above that an edges hash (first + last
 *     16 MiB) marked big/edges, so no file is left without a fingerprint
 *   - hashes watched config files from config_paths= (flagged config)
 *   - diffs against baseline.json (path key; changed if size/mtime/sha differ)
 *   - flags added/changed entries (elf, script, autoload-path, config,
 *     known-bad/good)
 *   - writes report.json and keeps the latest report in memory
 *
 * v0.3 adds: API key/session auth helpers, baseline digest, local trust
 * lists, watch mode (stat-only periodic check), quarantine (move/restore/
 * delete), an optional autoload gate, and a localhost port probe.
 *
 * The only files ever written are inside the data directory:
 *   guard.ini, baseline.json, report.json, rules/ text files, quarantine/
 *   and .tmp rename siblings. The only files ever moved out of a root are
 *   moved *into* quarantine/ on an explicit request (or by the gate).
 */
#define _GNU_SOURCE
#include "guard.h"
#include "elfscan.h"
#include "ember.h"
#include "sha256.h"

#include <ctype.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifdef HOST_BUILD
#define GUARD_DEFAULT_DATA "./guard-data"
#else
#define GUARD_DEFAULT_DATA "/data/ps5guard"
#endif

#define GUARD_MAX_ROOTS        16
#define GUARD_MAX_DEPTH        32
#define GUARD_MAX_HASH_BYTES   (1024ULL * 1024ULL * 1024ULL)
#define GUARD_EDGE_BYTES       (16ULL * 1024ULL * 1024ULL)
#define GUARD_MAX_CONFIGS      32
#define GUARD_REPORT_LIST_MAX  2000
#define GUARD_REPORT_SUSP_MAX  1000
#define GUARD_MAX_RULES        200000
#define GUARD_RULES_LINE       (256 * 1024)   /* max bytes per rules file */
#define GUARD_BASELINE_MAX     (64u * 1024u * 1024u)
#define GUARD_INI_MAX          (256u * 1024u)
#define GUARD_AUTOLOAD_MAX     (1024u * 1024u)

#define DEFAULT_ROOTS "/data/homebrew,/data/OnionHEN/payloads,/data/etaHEN/payloads,/data/pldmgr/payloads"
#define DEFAULT_CONFIG_PATHS \
    "/data/pldmgr/autoload.txt,/data/pldmgr/pldmgr_config.txt," \
    "/data/ps5_tailscale/ps5ts.conf,/data/shadowmount/config.ini," \
    "/data/shadowmount/manual.lst,/data/OnionHEN/config.ini," \
    "/data/etaHEN/config-multifw-experimental.ini,/data/nanodns/nanodns.ini"
#define DEFAULT_PORTS_EXPECTED \
    "5920,5921,5922,7860,8080,8081,8084,8888,9021"
#define GUARD_QUARANTINE_MAX   4096

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

/* Flag bits. */
#define GF_ELF         0x01
#define GF_SCRIPT      0x02
#define GF_AUTOLOAD    0x04
#define GF_KNOWN_BAD   0x08
#define GF_KNOWN_GOOD  0x10
#define GF_CONFIG      0x20
#define GF_ELF_RISK    0x40
#define GF_SUSPICIOUS  (GF_ELF | GF_SCRIPT | GF_AUTOLOAD | GF_KNOWN_BAD | GF_CONFIG | GF_ELF_RISK)

/* Rule seeds embedded by the Makefile (xxd -i over the rules/ text files). */
extern unsigned char GUARD_RULES_KNOWN_GOOD[];
extern unsigned int  GUARD_RULES_KNOWN_GOOD_len;
extern unsigned char GUARD_RULES_KNOWN_BAD[];
extern unsigned int  GUARD_RULES_KNOWN_BAD_len;
extern unsigned char GUARD_RULES_KNOWN_BAD_NAMES[];
extern unsigned int  GUARD_RULES_KNOWN_BAD_NAMES_len;

#define GUARD_MAX_BAD_NAMES 256
#define GUARD_BAD_NAME_LEN  120

typedef struct {
    char    *path;
    uint64_t size;
    int64_t  mtime;
    char     sha[65];      /* "" only when unreadable */
    int      big;          /* > 1 GiB: sha is an edges hash */
    int      edges;        /* sha = SHA-256(first16MiB + last16MiB) */
    int      cfg;          /* watched config file (not under a root) */
    int      elf;          /* content starts with 0x7f ELF */
    guard_elfinfo *ei;     /* deep ELF inspection (NULL unless analyzed) */
    float    ember_p;      /* Brother Eye (EMBER263) probability, valid if has_ember */
    int      has_ember;
} guard_file;

typedef struct {
    guard_file *v;
    size_t      n;
    size_t      cap;
} guard_list;

typedef struct {
    char  (*v)[65];
    size_t  n;
    size_t  cap;
} ruleset;

typedef struct {
    const guard_file *f;
    const guard_file *prev;    /* baseline entry for changed files */
    int               flags;
    const char       *change;  /* "added" | "changed" | "removed" */
} ref_entry;

typedef struct {
    ref_entry *v;
    size_t     n;
    size_t     cap;
} rlist;

typedef struct {
    int      enabled;
    int      port_base;
    int      port_bound;
    char     data_dir[GUARD_MAX_PATH];
    char     sysroot[GUARD_MAX_PATH];   /* GUARD_SYSROOT prefix for /data/... */
    char     roots_csv[GUARD_MAX_PATH];
    char     roots[GUARD_MAX_ROOTS][GUARD_MAX_PATH];
    int      nroots;
    char     config_csv[GUARD_MAX_PATH];
    char     configs[GUARD_MAX_CONFIGS][GUARD_MAX_PATH];
    int      nconfigs;
    char     bind[64];
    int      autoscan_enabled;
    int      autoscan_delay_ms;
    int64_t  enabled_time;

    char     api_key[68];
    char     session_token[68];
    int      auth_required;
    int      no_auth;

    char     watch_interval_env[12];
    int      watch_enabled;
    int      watch_interval_s;
    int64_t  watch_last_ms;
    int64_t  watch_last_epoch;
    char     watch_last_digest[65];
    int      watch_last_result;   /* 0 never, 1 clean, 2 changed */
    int64_t  watch_last_changed;
    uint64_t watch_triggers;
    int64_t  watch_trigger_ms;

    int      gate_enabled;

    int      scan_interval_s;      /* 0 = off; else seconds between scans */
    int64_t  sched_next_ms;
    int64_t  sched_last_epoch;
    uint64_t sched_runs;

    uint64_t alert_seq;
    int64_t  alert_epoch;
    char     alert_kind[24];
    int64_t  alert_count;

    char     ports_expected_csv[GUARD_MAX_PATH];
    int      ports_expected[64];
    int      nports_expected;

    guard_list baseline;
    int        has_baseline;
    char       baseline_time[64];
    int64_t    baseline_epoch;
    char       baseline_sha256[65];
    char       baseline_hmac[65];   /* HMAC-SHA256 over the baseline digest */
    char       hmac_key_hex[68];    /* local 32-byte key (hex), 0600 file */

    guard_list last_files;     /* latest completed scan (this run) */
    int        has_scan;

    char      *report;
    size_t     report_len;
    int        has_report;

    int        scanning;
    int64_t    scan_started_ms;
    int64_t    scan_start_epoch;
    uint64_t   files_seen;
    uint64_t   bytes_hashed;
    char       current[GUARD_MAX_PATH];

    char       last_time[64];
    int64_t    last_epoch;
    int64_t    last_elapsed_ms;
    uint64_t   last_files_n;
    uint64_t   last_bytes_hashed;
    char       last_state[16];   /* never | running | done | error */
    char       last_error[256];
    char       scan_origin[16];  /* manual | boot | watch | gate */
    uint64_t   q_seq;
} guard_state;

static guard_state G;

/* Tiny append-only log for field diagnostics (writes only inside the data dir). */
static void guard_log(const char *fmt, ...)
{
    char    path[GUARD_MAX_PATH + 32];
    char    msg[400];
    va_list ap;
    FILE   *f;

    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    snprintf(path, sizeof(path), "%s/guard.log", G.data_dir);
    f = fopen(path, "a");
    if (f) {
        fprintf(f, "[%ld] %s\n", (long)time(NULL), msg);
        fclose(f);
    }
}

static pthread_mutex_t MU = PTHREAD_MUTEX_INITIALIZER;

/* Shared 64 KiB hashing buffer + lock: the scan thread and /api/autoload
 * client threads can hash concurrently, so the buffer is serialized. */
static uint8_t HASH_BUF[64 * 1024];
static pthread_mutex_t HASH_MU = PTHREAD_MUTEX_INITIALIZER;

/* ---- small helpers ---------------------------------------------------- */

static void set_err(char *err, size_t errsz, const char *msg)
{
    if (err && errsz)
        snprintf(err, errsz, "%s", msg ? msg : "error");
}

static void copy_str(char *dst, size_t dstsz, const char *src)
{
    if (dst && dstsz)
        snprintf(dst, dstsz, "%s", src ? src : "");
}

static int64_t mono_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static void fmt_local(int64_t epoch, char *out, size_t outsz)
{
    time_t    t = (time_t)epoch;
    struct tm tmv;

    if (!out || outsz == 0)
        return;
    out[0] = '\0';
    if (epoch <= 0 || !localtime_r(&t, &tmv))
        return;
    strftime(out, outsz, "%Y-%m-%d %H:%M:%S", &tmv);
}

static int64_t parse_time_text(const char *s)
{
    int       y, mo, d, h, mi, se;
    struct tm tmv;

    /* No strptime in the PS5 libc: parse our own "YYYY-MM-DD HH:MM:SS". */
    if (!s || sscanf(s, "%d-%d-%d %d:%d:%d", &y, &mo, &d, &h, &mi, &se) != 6)
        return 0;
    memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = y - 1900;
    tmv.tm_mon  = mo - 1;
    tmv.tm_mday = d;
    tmv.tm_hour = h;
    tmv.tm_min  = mi;
    tmv.tm_sec  = se;
    tmv.tm_isdst = -1;
    return (int64_t)mktime(&tmv);
}

static void trim_inplace(char *s)
{
    char  *p = s;
    size_t n;

    if (!s)
        return;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        p++;
    if (p != s)
        memmove(s, p, strlen(p) + 1);
    n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                     s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = '\0';
}

/* ---- random + digest helpers ----------------------------------------- */

static int hex_nib(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void sha256_buf_hex(const void *data, size_t len, char out[65])
{
    sha256_ctx ctx;
    uint8_t    h[32];

    sha256_init(&ctx);
    if (len)
        sha256_update(&ctx, (const uint8_t *)data, len);
    sha256_final(&ctx, h);
    sha256_hex(h, out);
}

static void random_hex(char *out, size_t nbytes)
{
    uint8_t buf[32];
    size_t  i;
    int     fd;

    if (nbytes > sizeof(buf))
        nbytes = sizeof(buf);
    fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;

        while (got < nbytes) {
            ssize_t n = read(fd, buf + got, nbytes - got);

            if (n <= 0) {
                if (n < 0 && errno == EINTR)
                    continue;
                break;
            }
            got += (size_t)n;
        }
        close(fd);
        if (got == nbytes) {
            for (i = 0; i < nbytes; i++)
                sprintf(out + i * 2, "%02x", buf[i]);
            out[nbytes * 2] = '\0';
            return;
        }
    }
    {
        static const char hx[] = "0123456789abcdef";
        uint64_t x = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 16) ^
                     (uint64_t)mono_ms();

        for (i = 0; i < nbytes; i++) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out[i * 2] = hx[(x >> 4) & 15];
            out[i * 2 + 1] = hx[x & 15];
        }
        out[nbytes * 2] = '\0';
    }
}

/* Create every component of `path` (absolute or relative). */
static int mkdir_p(const char *path)
{
    char        tmp[GUARD_MAX_PATH];
    size_t      len;
    struct stat st;
    char       *p;

    if (!path || !*path)
        return -1;
    len = strlen(path);
    if (len >= sizeof(tmp))
        return -1;
    memcpy(tmp, path, len + 1);
    while (len > 1 && tmp[len - 1] == '/')
        tmp[--len] = '\0';

    for (p = tmp + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
        return -1;
    if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode))
        return -1;
    return 0;
}

static char *read_file_all(const char *path, size_t max, size_t *out_len)
{
    FILE  *f = fopen(path, "rb");
    char  *buf;
    size_t cap = 4096, len = 0;

    if (!f)
        return NULL;
    buf = malloc(cap);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    for (;;) {
        size_t n;

        if (len + 1 >= cap) {
            char *nb;

            if (cap >= max)
                break;
            nb = realloc(buf, cap * 2 > max ? max : cap * 2);
            if (!nb) {
                free(buf);
                fclose(f);
                return NULL;
            }
            buf = nb;
            cap = cap * 2 > max ? max : cap * 2;
        }
        n = fread(buf + len, 1, cap - len - 1, f);
        len += n;
        if (n == 0) {
            if (ferror(f)) {
                free(buf);
                fclose(f);
                return NULL;
            }
            break;
        }
    }
    fclose(f);
    buf[len] = '\0';
    if (out_len)
        *out_len = len;
    return buf;
}

static int write_file_atomic(const char *path, const char *data, size_t len,
                             char *err, size_t errsz)
{
    char  tmp[GUARD_MAX_PATH + 32];
    FILE *f;
    int   n;

    n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) {
        set_err(err, errsz, "path too long");
        return -1;
    }
    f = fopen(tmp, "wb");
    if (!f) {
        if (err && errsz)
            snprintf(err, errsz, "open %s: %s", tmp, strerror(errno));
        return -1;
    }
    if ((len && fwrite(data, 1, len, f) != len) || fflush(f) != 0) {
        if (err && errsz)
            snprintf(err, errsz, "write %s: %s", tmp, strerror(errno));
        fclose(f);
        unlink(tmp);
        return -1;
    }
    fsync(fileno(f));
    if (fclose(f) != 0) {
        if (err && errsz)
            snprintf(err, errsz, "close %s: %s", tmp, strerror(errno));
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        if (err && errsz)
            snprintf(err, errsz, "rename %s: %s", path, strerror(errno));
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* First-run rule seeds: write only when the data file does not exist yet, so
 * user edits (and rules added after the first run) always survive. */
static void seed_rules_file(const char *rules_dir, const char *name,
                            const unsigned char *data, unsigned int len)
{
    char path[GUARD_MAX_PATH + 64];
    char err[256] = "";

    if (!data || len == 0)
        return;
    if (snprintf(path, sizeof(path), "%s/%s", rules_dir, name) >=
        (int)sizeof(path))
        return;
    if (access(path, F_OK) == 0)
        return;
    if (write_file_atomic(path, (const char *)data, (size_t)len, err,
                          sizeof(err)) != 0)
        printf("ps5-guard: could not write seed %s: %s\n", path, err);
    else
        printf("ps5-guard: seeded %s (%u bytes)\n", path, len);
}

/* ---- guard_list ------------------------------------------------------- */

static void glist_free(guard_list *l)
{
    size_t i;

    if (!l)
        return;
    for (i = 0; i < l->n; i++) {
        free(l->v[i].path);
        guard_elf_free(l->v[i].ei);
    }
    free(l->v);
    memset(l, 0, sizeof(*l));
}

static int glist_push(guard_list *l, const guard_file *f)
{
    if (l->n == l->cap) {
        size_t      nc = l->cap ? l->cap * 2 : 64;
        guard_file *nv = realloc(l->v, nc * sizeof(*nv));

        if (!nv)
            return -1;
        l->v = nv;
        l->cap = nc;
    }
    l->v[l->n] = *f;
    l->v[l->n].path = strdup(f->path ? f->path : "");
    if (!l->v[l->n].path) {
        memset(&l->v[l->n], 0, sizeof(l->v[l->n]));
        return -1;
    }
    l->v[l->n].ei = guard_elf_dup(f->ei);
    if (f->ei && !l->v[l->n].ei) {
        free(l->v[l->n].path);
        memset(&l->v[l->n], 0, sizeof(l->v[l->n]));
        return -1;
    }
    l->n++;
    return 0;
}

static int glist_copy(guard_list *dst, const guard_list *src)
{
    size_t i;

    memset(dst, 0, sizeof(*dst));
    for (i = 0; i < src->n; i++) {
        if (glist_push(dst, &src->v[i]) != 0) {
            glist_free(dst);
            return -1;
        }
    }
    return 0;
}

static int cmp_file_path(const void *a, const void *b)
{
    const guard_file *x = a, *y = b;

    return strcmp(x->path ? x->path : "", y->path ? y->path : "");
}

static void glist_sort(guard_list *l)
{
    if (l->n > 1)
        qsort(l->v, l->n, sizeof(l->v[0]), cmp_file_path);
}

/* ---- guard.ini -------------------------------------------------------- */

/* Parse key=value lines. Unknown keys are ignored; missing file = defaults. */
static void ini_load(const char *path)
{
    FILE *f = fopen(path, "r");
    char  line[GUARD_MAX_PATH + 64];

    if (!f)
        return;
    while (fgets(line, sizeof(line), f)) {
        char *p = line, *eq, *val;

        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '#' || *p == ';' || *p == '\n' || *p == '\r' || *p == '\0')
            continue;
        eq = strchr(p, '=');
        if (!eq)
            continue;
        *eq = '\0';
        val = eq + 1;
        trim_inplace(p);
        trim_inplace(val);

        if (strcmp(p, "enabled") == 0) {
            G.enabled = atoi(val) != 0;
        } else if (strcmp(p, "port") == 0) {
            int v = atoi(val);
            if (v > 0 && v < 65536)
                G.port_base = v;
        } else if (strcmp(p, "roots") == 0) {
            if (*val)
                copy_str(G.roots_csv, sizeof(G.roots_csv), val);
        } else if (strcmp(p, "enabled_time") == 0) {
            long long v = strtoll(val, NULL, 10);
            if (v > 0)
                G.enabled_time = (int64_t)v;
        } else if (strcmp(p, "api_key") == 0) {
            if (*val)
                copy_str(G.api_key, sizeof(G.api_key), val);
        } else if (strcmp(p, "auth") == 0) {
            G.auth_required = atoi(val) != 0;
        } else if (strcmp(p, "config_paths") == 0) {
            copy_str(G.config_csv, sizeof(G.config_csv), val);
        } else if (strcmp(p, "watch") == 0) {
            G.watch_enabled = atoi(val) != 0;
        } else if (strcmp(p, "watch_interval") == 0) {
            int v = atoi(val);
            if (v > 0 && v < 86400)
                G.watch_interval_s = v;
        } else if (strcmp(p, "gate") == 0) {
            G.gate_enabled = atoi(val) != 0;
        } else if (strcmp(p, "scan_interval") == 0) {
            int v = atoi(val);
            if (v >= 0 && v <= 604800)
                G.scan_interval_s = v;
        } else if (strcmp(p, "ports_expected") == 0) {
            copy_str(G.ports_expected_csv, sizeof(G.ports_expected_csv), val);
        }
    }
    fclose(f);
}

/* Set one `key=value` line in guard.ini, keeping every other line. */
static int ini_set_key(const char *key, const char *value, char *err,
                       size_t errsz)
{
    char  path[GUARD_MAX_PATH + 32];
    char *old;
    size_t oldlen = 0;
    jbuf   out;
    const char *p;
    size_t klen;
    int    rc;

    snprintf(path, sizeof(path), "%s/guard.ini", G.data_dir);
    old = read_file_all(path, GUARD_INI_MAX, &oldlen);
    klen = strlen(key);
    jb_init(&out);
    if (old) {
        p = old;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t      len = nl ? (size_t)(nl - p + 1) : strlen(p);
            const char *q = p, *le = p + len;
            int         skip = 0;

            while (q < le && (*q == ' ' || *q == '\t'))
                q++;
            if ((size_t)(le - q) > klen && strncmp(q, key, klen) == 0) {
                const char *r = q + klen;

                while (r < le && (*r == ' ' || *r == '\t'))
                    r++;
                if (r < le && *r == '=')
                    skip = 1;
            }
            if (!skip)
                jb_append(&out, p, len);
            p += len;
        }
        if (out.len > 0 && out.data[out.len - 1] != '\n')
            jb_putc(&out, '\n');
    }
    jb_printf(&out, "%s=%s\n", key, value ? value : "");
    free(old);
    if (out.oom) {
        jb_free(&out);
        set_err(err, errsz, "out of memory");
        return -1;
    }
    rc = write_file_atomic(path, out.data, out.len, err, errsz);
    jb_free(&out);
    if (rc == 0)
        chmod(path, 0600);
    return rc;
}

/* Write enabled/enabled_time into guard.ini, preserving every other line
 * (comments, unknown keys, port, roots). Creates the file with the effective
 * config when it does not exist yet. Caller holds MU. */
static int ini_save_enabled(int enabled, int64_t when, char *err, size_t errsz)
{
    char  path[GUARD_MAX_PATH + 32];
    char *old;
    size_t oldlen = 0;
    jbuf   out;
    const char *p;
    int    rc;

    snprintf(path, sizeof(path), "%s/guard.ini", G.data_dir);
    old = read_file_all(path, GUARD_INI_MAX, &oldlen);

    jb_init(&out);
    if (!old) {
        jb_printf(&out, "enabled=%d\nenabled_time=%lld\nport=%d\nroots=%s\n",
                  enabled, (long long)when, G.port_base, G.roots_csv);
    } else {
        p = old;
        while (*p) {
            const char *nl = strchr(p, '\n');
            size_t      len = nl ? (size_t)(nl - p + 1) : strlen(p);
            const char *q = p, *le = p + len;
            int         skip = 0;

            while (q < le && (*q == ' ' || *q == '\t'))
                q++;
            if ((size_t)(le - q) >= 7 && strncmp(q, "enabled", 7) == 0) {
                const char *r = q + 7;

                while (r < le && (*r == ' ' || *r == '\t'))
                    r++;
                if (r < le && *r == '=')
                    skip = 1;
            }
            if ((size_t)(le - q) >= 12 && strncmp(q, "enabled_time", 12) == 0) {
                const char *r = q + 12;

                while (r < le && (*r == ' ' || *r == '\t'))
                    r++;
                if (r < le && *r == '=')
                    skip = 1;
            }
            if (!skip)
                jb_append(&out, p, len);
            p += len;
        }
        if (out.len > 0 && out.data[out.len - 1] != '\n')
            jb_putc(&out, '\n');
        jb_printf(&out, "enabled=%d\nenabled_time=%lld\n", enabled,
                  (long long)when);
    }
    free(old);

    if (out.oom) {
        jb_free(&out);
        set_err(err, errsz, "out of memory");
        return -1;
    }
    rc = write_file_atomic(path, out.data, out.len, err, errsz);
    jb_free(&out);
    return rc;
}

static void ini_create_default(void)
{
    char  path[GUARD_MAX_PATH + 32];
    char  body[GUARD_MAX_PATH * 2 + 256];
    char  err[256];
    int   n;

    snprintf(path, sizeof(path), "%s/guard.ini", G.data_dir);
    if (access(path, F_OK) == 0)
        return;
    n = snprintf(body, sizeof(body),
                 "enabled=%d\nport=%d\nroots=%s\nconfig_paths=%s\n"
                 "ports_expected=%s\nwatch=0\ngate=0\nauth=1\n"
                 "scan_interval=%d\n",
                 G.enabled, G.port_base, G.roots_csv, G.config_csv,
                 G.ports_expected_csv, G.scan_interval_s);
    if (n <= 0 || (size_t)n >= sizeof(body))
        return;
    if (write_file_atomic(path, body, (size_t)n, err, sizeof(err)) != 0)
        printf("ps5-guard: could not create guard.ini: %s\n", err);
}

static void split_roots(void)
{
    char  tmp[GUARD_MAX_PATH];
    char *save = NULL, *p;

    G.nroots = 0;
    copy_str(tmp, sizeof(tmp), G.roots_csv);
    for (p = strtok_r(tmp, ",", &save); p && G.nroots < GUARD_MAX_ROOTS;
         p = strtok_r(NULL, ",", &save)) {
        trim_inplace(p);
        if (!*p)
            continue;
        copy_str(G.roots[G.nroots], GUARD_MAX_PATH, p);
        G.nroots++;
    }
}

static void split_configs(void)
{
    char  tmp[GUARD_MAX_PATH];
    char *save = NULL, *p;

    G.nconfigs = 0;
    copy_str(tmp, sizeof(tmp), G.config_csv);
    for (p = strtok_r(tmp, ",", &save); p && G.nconfigs < GUARD_MAX_CONFIGS;
         p = strtok_r(NULL, ",", &save)) {
        trim_inplace(p);
        if (!*p)
            continue;
        copy_str(G.configs[G.nconfigs], GUARD_MAX_PATH, p);
        G.nconfigs++;
    }
}

static int parse_port_num(const char *s)
{
    char *end = NULL;
    long  v;

    if (!s || !*s)
        return -1;
    v = strtol(s, &end, 10);
    if (!end || *end != '\0' || v <= 0 || v >= 65536)
        return -1;
    return (int)v;
}

static void split_ports_expected(void)
{
    char  tmp[GUARD_MAX_PATH];
    char *save = NULL, *p;

    G.nports_expected = 0;
    copy_str(tmp, sizeof(tmp), G.ports_expected_csv);
    for (p = strtok_r(tmp, ",", &save); p && G.nports_expected < 64;
         p = strtok_r(NULL, ",", &save)) {
        int v;

        trim_inplace(p);
        v = parse_port_num(p);
        if (v > 0)
            G.ports_expected[G.nports_expected++] = v;
    }
}

/* ---- JSON scanning helpers (for our own baseline/report formats) ------ */

typedef struct {
    const char *p;
    const char *end;
} jscan;

static void js_ws(jscan *s)
{
    while (s->p < s->end && (*s->p == ' ' || *s->p == '\t' ||
                             *s->p == '\n' || *s->p == '\r'))
        s->p++;
}

static int js_expect(jscan *s, char c)
{
    js_ws(s);
    if (s->p < s->end && *s->p == c) {
        s->p++;
        return 0;
    }
    return -1;
}

static int js_hex4(const char *p, unsigned *out)
{
    unsigned v = 0;
    int      i;

    for (i = 0; i < 4; i++) {
        int c = (unsigned char)p[i], d;

        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return -1;
        v = (v << 4) | (unsigned)d;
    }
    *out = v;
    return 0;
}

/* Parse a JSON string. `out` may be NULL to skip. Returns 0 on success. */
static int js_string(jscan *s, char *out, size_t outsz)
{
    size_t o = 0;

    js_ws(s);
    if (s->p >= s->end || *s->p != '"')
        return -1;
    s->p++;
    while (s->p < s->end) {
        unsigned char c = (unsigned char)*s->p++;

        if (c == '"') {
            if (out && outsz)
                out[o < outsz ? o : outsz - 1] = '\0';
            return 0;
        }
        if (c != '\\') {
            if (out && outsz && o + 1 < outsz)
                out[o++] = (char)c;
            continue;
        }
        if (s->p >= s->end)
            return -1;
        c = (unsigned char)*s->p++;
        switch (c) {
        case '"': case '\\': case '/':
            break;
        case 'b': c = '\b'; break;
        case 'f': c = '\f'; break;
        case 'n': c = '\n'; break;
        case 'r': c = '\r'; break;
        case 't': c = '\t'; break;
        case 'u': {
            unsigned      v;
            unsigned char tmp[3];
            size_t        tn = 0, k;

            if (s->end - s->p < 4 || js_hex4(s->p, &v) != 0)
                return -1;
            s->p += 4;
            if (v < 0x80) {
                tmp[0] = (unsigned char)v;
                tn = 1;
            } else if (v < 0x800) {
                tmp[0] = (unsigned char)(0xC0 | (v >> 6));
                tmp[1] = (unsigned char)(0x80 | (v & 0x3F));
                tn = 2;
            } else {
                tmp[0] = (unsigned char)(0xE0 | (v >> 12));
                tmp[1] = (unsigned char)(0x80 | ((v >> 6) & 0x3F));
                tmp[2] = (unsigned char)(0x80 | (v & 0x3F));
                tn = 3;
            }
            for (k = 0; k < tn; k++)
                if (out && outsz && o + 1 < outsz)
                    out[o++] = (char)tmp[k];
            continue;
        }
        default:
            return -1;
        }
        if (out && outsz && o + 1 < outsz)
            out[o++] = (char)c;
    }
    return -1;
}

static int js_int(jscan *s, int64_t *out)
{
    int      neg = 0;
    uint64_t v = 0;

    js_ws(s);
    if (s->p < s->end && *s->p == '-') {
        neg = 1;
        s->p++;
    }
    if (s->p >= s->end || !isdigit((unsigned char)*s->p))
        return -1;
    while (s->p < s->end && isdigit((unsigned char)*s->p)) {
        v = v * 10 + (uint64_t)(*s->p - '0');
        if (v > 0x7fffffffffffffffULL)
            return -1;
        s->p++;
    }
    /* Skip fractional/exponent part of a JSON number, if any. */
    if (s->p < s->end && (*s->p == '.' || *s->p == 'e' || *s->p == 'E')) {
        s->p++;
        while (s->p < s->end && (isdigit((unsigned char)*s->p) ||
                                 *s->p == '+' || *s->p == '-' ||
                                 *s->p == 'e' || *s->p == 'E'))
            s->p++;
    }
    if (out)
        *out = neg ? -(int64_t)v : (int64_t)v;
    return 0;
}

static int js_skip_value(jscan *s)
{
    js_ws(s);
    if (s->p >= s->end)
        return -1;
    if (*s->p == '"')
        return js_string(s, NULL, 0);
    if (*s->p == '{' || *s->p == '[') {
        char open = *s->p;
        char close = open == '{' ? '}' : ']';

        s->p++;
        js_ws(s);
        if (s->p < s->end && *s->p == close) {
            s->p++;
            return 0;
        }
        for (;;) {
            if (open == '{') {
                if (js_string(s, NULL, 0) != 0 || js_expect(s, ':') != 0)
                    return -1;
            }
            if (js_skip_value(s) != 0)
                return -1;
            js_ws(s);
            if (s->p < s->end && *s->p == ',') {
                s->p++;
                continue;
            }
            if (s->p < s->end && *s->p == close) {
                s->p++;
                return 0;
            }
            return -1;
        }
    }
    /* number / true / false / null */
    while (s->p < s->end && *s->p != ',' && *s->p != '}' &&
           *s->p != ']' && !isspace((unsigned char)*s->p))
        s->p++;
    return 0;
}

/* ---- baseline.json ---------------------------------------------------- */

static int baseline_parse(const char *buf, size_t len, guard_list *out,
                          char *tstr, size_t tsz, int64_t *epoch)
{
    jscan s = { buf, buf + len };
    char  key[48];

    tstr[0] = '\0';
    *epoch = 0;
    if (js_expect(&s, '{') != 0)
        return -1;

    for (;;) {
        js_ws(&s);
        if (s.p < s.end && *s.p == '}') {
            s.p++;
            break;
        }
        if (js_string(&s, key, sizeof(key)) != 0 || js_expect(&s, ':') != 0)
            return -1;

        if (strcmp(key, "time") == 0) {
            if (js_string(&s, tstr, tsz) != 0)
                return -1;
        } else if (strcmp(key, "time_epoch") == 0) {
            if (js_int(&s, epoch) != 0)
                return -1;
        } else if (strcmp(key, "files") == 0) {
            if (js_expect(&s, '[') != 0)
                return -1;
            js_ws(&s);
            if (s.p < s.end && *s.p == ']') {
                s.p++;
            } else {
                for (;;) {
                    guard_file f;
                    char       fkey[32];
                    char       pbuf[GUARD_MAX_PATH];
                    int64_t    int64v;

                    memset(&f, 0, sizeof(f));
                    pbuf[0] = '\0';
                    if (js_expect(&s, '{') != 0)
                        return -1;
                    for (;;) {
                        js_ws(&s);
                        if (s.p < s.end && *s.p == '}') {
                            s.p++;
                            break;
                        }
                        if (js_string(&s, fkey, sizeof(fkey)) != 0 ||
                            js_expect(&s, ':') != 0)
                            return -1;
                        if (strcmp(fkey, "path") == 0) {
                            if (js_string(&s, pbuf, sizeof(pbuf)) != 0)
                                return -1;
                        } else if (strcmp(fkey, "size") == 0) {
                            if (js_int(&s, &int64v) != 0)
                                return -1;
                            f.size = int64v > 0 ? (uint64_t)int64v : 0;
                        } else if (strcmp(fkey, "mtime") == 0) {
                            if (js_int(&s, &f.mtime) != 0)
                                return -1;
                        } else if (strcmp(fkey, "sha256") == 0) {
                            char sha[96];

                            if (js_string(&s, sha, sizeof(sha)) != 0)
                                return -1;
                            copy_str(f.sha, sizeof(f.sha), sha);
                        } else if (strcmp(fkey, "big") == 0) {
                            int64_t v;

                            if (js_int(&s, &v) != 0)
                                return -1;
                            f.big = v != 0;
                        } else if (strcmp(fkey, "edges") == 0) {
                            int64_t v;

                            if (js_int(&s, &v) != 0)
                                return -1;
                            f.edges = v != 0;
                        } else if (strcmp(fkey, "cfg") == 0) {
                            int64_t v;

                            if (js_int(&s, &v) != 0)
                                return -1;
                            f.cfg = v != 0;
                        } else if (strcmp(fkey, "elf") == 0) {
                            int64_t v;

                            if (js_int(&s, &v) != 0)
                                return -1;
                            f.elf = v != 0;
                        } else {
                            if (js_skip_value(&s) != 0)
                                return -1;
                        }
                        js_ws(&s);
                        if (s.p < s.end && *s.p == ',') {
                            s.p++;
                            continue;
                        }
                        if (s.p < s.end && *s.p == '}') {
                            s.p++;
                            break;
                        }
                        return -1;
                    }
                    if (pbuf[0]) {
                        f.path = pbuf;
                        if (glist_push(out, &f) != 0)
                            return -1;
                    }
                    js_ws(&s);
                    if (s.p < s.end && *s.p == ',') {
                        s.p++;
                        continue;
                    }
                    if (s.p < s.end && *s.p == ']') {
                        s.p++;
                        break;
                    }
                    return -1;
                }
            }
        } else {
            if (js_skip_value(&s) != 0)
                return -1;
        }
        js_ws(&s);
        if (s.p < s.end && *s.p == ',') {
            s.p++;
            continue;
        }
        if (s.p < s.end && *s.p == '}') {
            s.p++;
            break;
        }
        return -1;
    }

    if (*epoch == 0 && tstr[0])
        *epoch = parse_time_text(tstr);
    return 0;
}

static void baseline_load(void)
{
    char     path[GUARD_MAX_PATH + 32];
    size_t   len = 0;
    char    *buf;
    guard_list list;
    char     tstr[64];
    int64_t  ep = 0;

    snprintf(path, sizeof(path), "%s/baseline.json", G.data_dir);
    buf = read_file_all(path, GUARD_BASELINE_MAX, &len);
    if (!buf)
        return;
    memset(&list, 0, sizeof(list));
    G.baseline_sha256[0] = '\0';
    if (baseline_parse(buf, len, &list, tstr, sizeof(tstr), &ep) != 0) {
        printf("ps5-guard: baseline.json is corrupt; ignoring it\n");
        glist_free(&list);
        free(buf);
        return;
    }
    sha256_buf_hex(buf, len, G.baseline_sha256);
    free(buf);
    glist_sort(&list);
    G.baseline = list;
    G.has_baseline = 1;
    G.baseline_epoch = ep;
    copy_str(G.baseline_time, sizeof(G.baseline_time), tstr);
    if (!G.baseline_time[0] && ep > 0)
        fmt_local(ep, G.baseline_time, sizeof(G.baseline_time));
}

/* ---- baseline HMAC ---------------------------------------------------- */

static int is_hex64(const char *s)
{
    int i;

    for (i = 0; i < 64; i++)
        if (hex_nib((unsigned char)s[i]) < 0)
            return 0;
    return 1;
}

/* Load <data>/hmac.key (64 hex chars, 0600) or create it once. */
static void hmac_key_load(void)
{
    char   path[GUARD_MAX_PATH + 32];
    char  *buf;
    size_t len = 0;

    snprintf(path, sizeof(path), "%s/hmac.key", G.data_dir);
    buf = read_file_all(path, 256, &len);
    if (buf && len >= 64 && is_hex64(buf)) {
        memcpy(G.hmac_key_hex, buf, 64);
        G.hmac_key_hex[64] = '\0';
        free(buf);
        chmod(path, 0600);
        return;
    }
    free(buf);
    random_hex(G.hmac_key_hex, 32);
    {
        char line[80];
        char err[128] = "";
        int  n = snprintf(line, sizeof(line), "%s\n", G.hmac_key_hex);

        if (write_file_atomic(path, line, (size_t)n, err, sizeof(err)) != 0)
            printf("ps5-guard: could not persist hmac.key: %s\n", err);
        else
            chmod(path, 0600);
    }
}

/* Caller holds MU (or is still single-threaded during init). */
static void baseline_hmac_recompute(void)
{
    char    msg[256];
    int     n;
    uint8_t mac[32];

    G.baseline_hmac[0] = '\0';
    if (!G.baseline_sha256[0] || !G.hmac_key_hex[0])
        return;
    n = snprintf(msg, sizeof(msg), "ps5guard-baseline-v1\n%s\n%lld\n%llu\n",
                 G.baseline_sha256, (long long)G.baseline_epoch,
                 (unsigned long long)G.baseline.n);
    if (n <= 0 || (size_t)n >= sizeof(msg))
        return;
    sha256_hmac((const uint8_t *)G.hmac_key_hex, strlen(G.hmac_key_hex),
                (const uint8_t *)msg, (size_t)n, mac);
    sha256_hex(mac, G.baseline_hmac);
}

/* ---- scan history (history.jsonl) ------------------------------------- */

#define GUARD_HISTORY_MAX (512u * 1024u)

static void history_append(int64_t epoch, const char *origin, uint64_t files,
                           uint64_t bytes, int64_t elapsed_ms,
                           const long counts[4], size_t ngated)
{
    char       path[GUARD_MAX_PATH + 32];
    char       tstr[64];
    char       line[640];
    int        n;
    FILE      *fp;
    struct stat st;

    fmt_local(epoch, tstr, sizeof(tstr));
    n = snprintf(line, sizeof(line),
                 "{\"time\":\"%s\",\"epoch\":%lld,\"origin\":\"%s\","
                 "\"files\":%llu,\"bytes\":%llu,\"elapsed_ms\":%lld,"
                 "\"added\":%ld,\"changed\":%ld,\"removed\":%ld,"
                 "\"suspicious\":%ld,\"gated\":%zu}\n",
                 tstr, (long long)epoch, origin ? origin : "manual",
                 (unsigned long long)files, (unsigned long long)bytes,
                 (long long)elapsed_ms, counts[0], counts[1], counts[2],
                 counts[3], ngated);
    if (n <= 0 || (size_t)n >= sizeof(line))
        return;
    snprintf(path, sizeof(path), "%s/history.jsonl", G.data_dir);
    fp = fopen(path, "a");
    if (!fp)
        return;
    fwrite(line, 1, (size_t)n, fp);
    fclose(fp);
    if (stat(path, &st) == 0 && (uint64_t)st.st_size > GUARD_HISTORY_MAX) {
        /* Keep the newest half of the file, on line boundaries. */
        char  *buf;
        size_t len = 0;
        size_t keep = GUARD_HISTORY_MAX / 2;
        size_t start;
        char   err[128] = "";

        buf = read_file_all(path, 4u * 1024u * 1024u, &len);
        if (!buf)
            return;
        start = len > keep ? len - keep : 0;
        while (start < len && buf[start] != '\n')
            start++;
        if (start < len)
            start++;
        if (start < len)
            write_file_atomic(path, buf + start, len - start, err,
                              sizeof(err));
        free(buf);
    }
}

int guard_history_json(jbuf *b, int limit)
{
    char   path[GUARD_MAX_PATH + 32];
    char  *buf;
    size_t len = 0;
    size_t *starts;
    size_t  n = 0, i;
    size_t  pos = 0;
    size_t  nlines = 0;

    if (limit < 1)
        limit = 20;
    if (limit > 200)
        limit = 200;
    starts = calloc((size_t)limit, sizeof(*starts));
    if (!starts)
        return -1;
    snprintf(path, sizeof(path), "%s/history.jsonl", G.data_dir);
    buf = read_file_all(path, 2u * 1024u * 1024u, &len);
    if (buf) {
        while (pos < len) {
            size_t s = pos, e;

            while (pos < len && buf[pos] != '\n')
                pos++;
            e = pos;
            if (pos < len)
                pos++;
            while (s < e && (buf[s] == ' ' || buf[s] == '\t'))
                s++;
            while (e > s && (buf[e - 1] == '\r' || buf[e - 1] == ' '))
                e--;
            if (e > s + 1 && buf[s] == '{' && buf[e - 1] == '}') {
                starts[nlines % (size_t)limit] = s;
                /* store lengths in the low bits is messy: re-scan below */
                buf[e] = '\0';
                /* Also remember the end in a parallel trick: encode end by
                 * keeping a second array is simpler, so store e-s(-1) in
                 * the upper 32 bits is not portable. Instead, since every
                 * line is NUL terminated now, emit by strlen from start. */
                nlines++;
            }
        }
        jb_puts(b, "{\"ok\":true,\"count\":");
        jb_printf(b, "%zu,\"history\":[", nlines);
        for (i = 0; i < nlines && i < (size_t)limit; i++) {
            size_t idx = (nlines - 1 - i) % (size_t)limit; /* newest first */
            const char *s = buf + starts[idx];

            if (i)
                jb_putc(b, ',');
            jb_puts(b, s);
        }
        jb_puts(b, "]}\n");
        free(buf);
    } else {
        jb_puts(b, "{\"ok\":true,\"count\":0,\"history\":[]}\n");
    }
    free(starts);
    (void)n;
    return b->oom ? -1 : 0;
}

/* Top-level metadata from a previously written report.json. */
static void report_meta_load(const char *buf, size_t len)
{
    jscan   s = { buf, buf + len };
    char    key[48];
    char    tstr[64] = "";
    int64_t ep = 0, elapsed = 0, files = 0, bytes = 0;

    if (js_expect(&s, '{') != 0)
        return;
    for (;;) {
        js_ws(&s);
        if (s.p < s.end && *s.p == '}') {
            s.p++;
            break;
        }
        if (js_string(&s, key, sizeof(key)) != 0 || js_expect(&s, ':') != 0)
            return;
        if (strcmp(key, "time") == 0) {
            if (js_string(&s, tstr, sizeof(tstr)) != 0)
                return;
        } else if (strcmp(key, "time_epoch") == 0) {
            if (js_int(&s, &ep) != 0)
                return;
        } else if (strcmp(key, "elapsed_ms") == 0) {
            if (js_int(&s, &elapsed) != 0)
                return;
        } else if (strcmp(key, "files") == 0) {
            if (js_int(&s, &files) != 0)
                return;
        } else if (strcmp(key, "bytes_hashed") == 0) {
            if (js_int(&s, &bytes) != 0)
                return;
        } else {
            if (js_skip_value(&s) != 0)
                return;
        }
        js_ws(&s);
        if (s.p < s.end && *s.p == ',') {
            s.p++;
            continue;
        }
        if (s.p < s.end && *s.p == '}') {
            s.p++;
            break;
        }
        return;
    }

    G.last_epoch = ep;
    copy_str(G.last_time, sizeof(G.last_time), tstr);
    if (!G.last_time[0] && ep > 0)
        fmt_local(ep, G.last_time, sizeof(G.last_time));
    G.last_elapsed_ms = elapsed > 0 ? elapsed : 0;
    G.last_files_n = files > 0 ? (uint64_t)files : 0;
    G.last_bytes_hashed = bytes > 0 ? (uint64_t)bytes : 0;
    snprintf(G.last_state, sizeof(G.last_state), "done");
    G.has_report = 1;
}

static void report_load(void)
{
    char   path[GUARD_MAX_PATH + 32];
    size_t len = 0;
    char  *buf;

    snprintf(path, sizeof(path), "%s/report.json", G.data_dir);
    buf = read_file_all(path, GUARD_BASELINE_MAX, &len);
    if (!buf)
        return;
    report_meta_load(buf, len);
    if (G.has_report) {
        char *copy = malloc(len + 1);

        if (copy) {
            memcpy(copy, buf, len + 1);
            G.report = copy;
            G.report_len = len;
        }
    }
    free(buf);
}

/* ---- rules/known_bad.txt / rules/known_good.txt ----------------------- */

static int cmp_sha(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

static int ruleset_add(ruleset *r, const char sha[65])
{
    if (r->n >= GUARD_MAX_RULES)
        return -1;
    if (r->n == r->cap) {
        size_t nc = r->cap ? r->cap * 2 : 64;
        char (*nv)[65] = realloc(r->v, nc * sizeof(*nv));

        if (!nv)
            return -1;
        r->v = nv;
        r->cap = nc;
    }
    memcpy(r->v[r->n], sha, 65);
    r->n++;
    return 0;
}

/* Append hashes from `path` to the ruleset (no reset, no sort). */
static void rules_load_file(ruleset *r, const char *path)
{
    FILE *f;
    char  line[512];
    size_t i;

    f = fopen(path, "r");
    if (!f)
        return;
    while (fgets(line, sizeof(line), f)) {
        char  *p = line;
        char   tok[80];
        size_t k = 0;
        int    ok = 1;

        while (*p && isspace((unsigned char)*p))
            p++;
        if (*p == '#' || !*p)
            continue;
        while (*p && !isspace((unsigned char)*p) && k < sizeof(tok) - 1)
            tok[k++] = (char)tolower((unsigned char)*p++);
        tok[k] = '\0';
        if (k != 64)
            continue;
        for (i = 0; i < 64; i++)
            if (!isxdigit((unsigned char)tok[i]))
                ok = 0;
        if (ok)
            ruleset_add(r, tok);
    }
    fclose(f);
}

static void rules_finish(ruleset *r)
{
    size_t i;

    if (r->n > 1) {
        size_t w = 1;

        qsort(r->v, r->n, sizeof(r->v[0]), cmp_sha);
        for (i = 1; i < r->n; i++) {
            if (strcmp(r->v[i], r->v[w - 1]) != 0) {
                memcpy(r->v[w], r->v[i], 65);
                w++;
            }
        }
        r->n = w;
    }
}

static void rules_load(ruleset *r, const char *path)
{
    memset(r, 0, sizeof(*r));
    rules_load_file(r, path);
    rules_finish(r);
}

/* Official lists + local additions (rules/local_good.txt, local_bad.txt). */
static void trust_rules_load(ruleset *good, ruleset *bad)
{
    char path[GUARD_MAX_PATH + 64];

    memset(good, 0, sizeof(*good));
    memset(bad, 0, sizeof(*bad));
    snprintf(path, sizeof(path), "%s/rules/known_good.txt", G.data_dir);
    rules_load_file(good, path);
    snprintf(path, sizeof(path), "%s/rules/local_good.txt", G.data_dir);
    rules_load_file(good, path);
    rules_finish(good);
    snprintf(path, sizeof(path), "%s/rules/known_bad.txt", G.data_dir);
    rules_load_file(bad, path);
    snprintf(path, sizeof(path), "%s/rules/local_bad.txt", G.data_dir);
    rules_load_file(bad, path);
    rules_finish(bad);
}

static void ruleset_free(ruleset *r)
{
    free(r->v);
    memset(r, 0, sizeof(*r));
}

static int ruleset_has(const ruleset *r, const char *sha)
{
    if (!sha || strlen(sha) != 64 || r->n == 0)
        return 0;
    return bsearch(sha, r->v, r->n, sizeof(r->v[0]), cmp_sha) != NULL;
}

/* ---- known-bad file-name patterns (rules/known_bad_names.txt) -------- */

static char g_bad_names[GUARD_MAX_BAD_NAMES][GUARD_BAD_NAME_LEN];
static int  g_bad_names_n;
static pthread_mutex_t NAME_MU = PTHREAD_MUTEX_INITIALIZER;

static int glob_match_ci(const char *pat, const char *str)
{
    while (*pat) {
        if (*pat == '*') {
            while (*pat == '*')
                pat++;
            if (!*pat)
                return 1;
            for (;;) {
                if (glob_match_ci(pat, str))
                    return 1;
                if (!*str)
                    return 0;
                str++;
            }
        }
        if (!*str)
            return 0;
        if (*pat != '?' &&
            tolower((unsigned char)*pat) != tolower((unsigned char)*str))
            return 0;
        pat++;
        str++;
    }
    return *str == '\0';
}

static void bad_names_load(void)
{
    char  path[GUARD_MAX_PATH + 48];
    FILE *f;
    char  line[256];

    snprintf(path, sizeof(path), "%s/rules/known_bad_names.txt", G.data_dir);
    f = fopen(path, "r");
    pthread_mutex_lock(&NAME_MU);
    g_bad_names_n = 0;
    if (f) {
        while (g_bad_names_n < GUARD_MAX_BAD_NAMES && fgets(line, sizeof(line), f)) {
            char *p = line;
            size_t k = 0;

            while (*p && isspace((unsigned char)*p))
                p++;
            if (!*p || *p == '#')
                continue;
            while (*p && !isspace((unsigned char)*p) && k + 1 < GUARD_BAD_NAME_LEN)
                g_bad_names[g_bad_names_n][k++] =
                    (char)tolower((unsigned char)*p++);
            if (k == 0)
                continue;
            g_bad_names[g_bad_names_n][k] = '\0';
            g_bad_names_n++;
        }
        fclose(f);
    }
    pthread_mutex_unlock(&NAME_MU);
}

static int bad_name_match(const char *path)
{
    const char *base = strrchr(path ? path : "", '/');
    char        low[GUARD_BAD_NAME_LEN];
    size_t      i;
    int         hit = 0;

    base = base ? base + 1 : (path ? path : "");
    for (i = 0; base[i] && i + 1 < sizeof(low); i++)
        low[i] = (char)tolower((unsigned char)base[i]);
    low[i] = '\0';

    pthread_mutex_lock(&NAME_MU);
    for (i = 0; i < (size_t)g_bad_names_n && !hit; i++) {
        if (glob_match_ci(g_bad_names[i], low))
            hit = 1;
    }
    pthread_mutex_unlock(&NAME_MU);
    return hit;
}

static int bad_names_count(void)
{
    int n;

    pthread_mutex_lock(&NAME_MU);
    n = g_bad_names_n;
    pthread_mutex_unlock(&NAME_MU);
    return n;
}

/* ---- flags ------------------------------------------------------------ */

static int ends_with_ci(const char *s, const char *suffix)
{
    size_t sl = strlen(s), xl = strlen(suffix);

    if (xl > sl)
        return 0;
    return strcasecmp(s + sl - xl, suffix) == 0;
}

static int contains_ci(const char *hay, const char *needle)
{
    size_t nl = strlen(needle), hl = strlen(hay), i;

    if (nl == 0 || nl > hl)
        return 0;
    for (i = 0; i + nl <= hl; i++)
        if (strncasecmp(hay + i, needle, nl) == 0)
            return 1;
    return 0;
}

static int has_ext(const char *path, const char *ext)
{
    const char *dot = strrchr(path, '.');

    if (!dot)
        return 0;
    return strcasecmp(dot + 1, ext) == 0;
}

static int compute_flags(const guard_file *f, const ruleset *bad,
                         const ruleset *good)
{
    const char *path = f->path ? f->path : "";
    int         fl = 0;

    if (f->elf || has_ext(path, "elf") || has_ext(path, "bin"))
        fl |= GF_ELF;
    if (has_ext(path, "sh") || has_ext(path, "py") || has_ext(path, "js"))
        fl |= GF_SCRIPT;
    if (contains_ci(path, "/payloads/") || contains_ci(path, "/autoload") ||
        ends_with_ci(path, ".auto_start") || contains_ci(path, "OnionHEN") ||
        contains_ci(path, "etaHEN") || contains_ci(path, "pldmgr"))
        fl |= GF_AUTOLOAD;
    if (f->cfg)
        fl |= GF_CONFIG;
    if (bad_name_match(path))
        fl |= GF_KNOWN_BAD;
    if (f->sha[0]) {
        if (ruleset_has(bad, f->sha))
            fl |= GF_KNOWN_BAD;
        if (ruleset_has(good, f->sha))
            fl |= GF_KNOWN_GOOD;
    }
    if (f->ei && f->ei->score >= GUARD_ELF_RISK_SCORE)
        fl |= GF_ELF_RISK;
    return fl;
}

/* ---- report serialization --------------------------------------------- */

static int rlist_push(rlist *l, const guard_file *f, const guard_file *prev,
                      int flags, const char *change)
{
    if (l->n == l->cap) {
        size_t     nc = l->cap ? l->cap * 2 : 64;
        ref_entry *nv = realloc(l->v, nc * sizeof(*nv));

        if (!nv)
            return -1;
        l->v = nv;
        l->cap = nc;
    }
    l->v[l->n].f = f;
    l->v[l->n].prev = prev;
    l->v[l->n].flags = flags;
    l->v[l->n].change = change;
    l->n++;
    return 0;
}

static void rlist_free(rlist *l)
{
    free(l->v);
    memset(l, 0, sizeof(*l));
}

static void emit_flags(jbuf *b, int flags)
{
    int first = 1;

    jb_putc(b, '[');
#define EMIT_FLAG(bit, name)                                  \
    do {                                                      \
        if (flags & (bit)) {                                  \
            if (!first) jb_putc(b, ',');                      \
            first = 0;                                        \
            jb_str(b, (name));                                \
        }                                                     \
    } while (0)
    EMIT_FLAG(GF_ELF, "elf");
    EMIT_FLAG(GF_SCRIPT, "script");
    EMIT_FLAG(GF_AUTOLOAD, "autoload-path");
    EMIT_FLAG(GF_CONFIG, "config");
    EMIT_FLAG(GF_KNOWN_BAD, "known-bad");
    EMIT_FLAG(GF_KNOWN_GOOD, "known-good");
    EMIT_FLAG(GF_ELF_RISK, "elf-risk");
#undef EMIT_FLAG
    jb_putc(b, ']');
}

/* ---- autoload audit --------------------------------------------------- */

typedef struct {
    char    *name;
    uint64_t size;
    char     sha[65];
    int      elf;
    int      edges;
    int      flags;      /* rules flags only: GF_KNOWN_BAD / GF_KNOWN_GOOD */
} al_file;

typedef struct {
    al_file *v;
    size_t   n;
    size_t   cap;
} al_list;

static void sysroot_path(char *out, size_t outsz, const char *abs)
{
    snprintf(out, outsz, "%s%s", G.sysroot, abs);
}

static void al_list_free(al_list *l)
{
    size_t i;

    if (!l)
        return;
    for (i = 0; i < l->n; i++)
        free(l->v[i].name);
    free(l->v);
    memset(l, 0, sizeof(*l));
}

static int al_list_push(al_list *l, const char *name, uint64_t size,
                        const char *sha, int elf, int edges, int flags)
{
    if (l->n == l->cap) {
        size_t   nc = l->cap ? l->cap * 2 : 16;
        al_file *nv = realloc(l->v, nc * sizeof(*nv));

        if (!nv)
            return -1;
        l->v = nv;
        l->cap = nc;
    }
    memset(&l->v[l->n], 0, sizeof(l->v[l->n]));
    l->v[l->n].name = strdup(name ? name : "");
    if (!l->v[l->n].name)
        return -1;
    l->v[l->n].size = size;
    copy_str(l->v[l->n].sha, sizeof(l->v[l->n].sha), sha);
    l->v[l->n].elf = elf;
    l->v[l->n].edges = edges;
    l->v[l->n].flags = flags;
    l->n++;
    return 0;
}

/* Shared hash routine: full SHA-256 up to GUARD_MAX_HASH_BYTES, otherwise an
 * edges hash = SHA-256(first 16 MiB || last 16 MiB) with *edges set. Reads
 * the first 4 bytes for ELF detection and counts the bytes it read. */
static int hash_fd(int fd, uint64_t size, char sha[65], int *is_elf, int *big,
                   int *edges, uint64_t *counted)
{
    sha256_ctx ctx;
    uint8_t    h[32];
    uint8_t    magic[4] = {0, 0, 0, 0};
    size_t     mlen = 0;
    ssize_t    n;
    int        err = 0;
    int        ed = size > GUARD_MAX_HASH_BYTES;
    uint64_t   total = 0, remain;

    pthread_mutex_lock(&HASH_MU);
    sha256_init(&ctx);
    if (lseek(fd, 0, SEEK_SET) != 0)
        err = 1;

    remain = ed ? GUARD_EDGE_BYTES : size;
    while (!err && remain > 0) {
        size_t want = remain < sizeof(HASH_BUF) ? (size_t)remain : sizeof(HASH_BUF);

        n = read(fd, HASH_BUF, want);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            err = 1;
            break;
        }
        if (n == 0)
            break;
        if (mlen < 4) {
            size_t take = (size_t)n < 4 - mlen ? (size_t)n : 4 - mlen;

            memcpy(magic + mlen, HASH_BUF, take);
            mlen += take;
        }
        sha256_update(&ctx, HASH_BUF, (size_t)n);
        total += (uint64_t)n;
        remain -= (uint64_t)n;
    }

    if (!err && ed) {
        off_t off = (off_t)(size - GUARD_EDGE_BYTES);

        if (lseek(fd, off, SEEK_SET) != off)
            err = 1;
        remain = GUARD_EDGE_BYTES;
        while (!err && remain > 0) {
            size_t want = remain < sizeof(HASH_BUF) ? (size_t)remain : sizeof(HASH_BUF);

            n = read(fd, HASH_BUF, want);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                err = 1;
                break;
            }
            if (n == 0)
                break;
            sha256_update(&ctx, HASH_BUF, (size_t)n);
            total += (uint64_t)n;
            remain -= (uint64_t)n;
        }
    }
    pthread_mutex_unlock(&HASH_MU);
    if (err)
        return -1;
    sha256_final(&ctx, h);
    if (sha)
        sha256_hex(h, sha);
    if (is_elf)
        *is_elf = (mlen == 4 && magic[0] == 0x7f && magic[1] == 'E' &&
                   magic[2] == 'L' && magic[3] == 'F');
    if (big)
        *big = ed;
    if (edges)
        *edges = ed;
    if (counted)
        *counted = total;
    return 0;
}

/* Hash a regular file for the autoload audit (magic always read). */
static int hash_meta(const char *path, uint64_t size, char sha[65],
                     int *is_elf, int *edges)
{
    int fd, rc;

    if (sha)
        sha[0] = '\0';
    if (is_elf)
        *is_elf = 0;
    if (edges)
        *edges = 0;
    fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    rc = hash_fd(fd, size, sha, is_elf, NULL, edges, NULL);
    close(fd);
    return rc;
}

static int al_rules_flags(const ruleset *bad, const ruleset *good,
                          const char *sha, const char *name)
{
    int fl = 0;

    if (name && bad_name_match(name))
        fl |= GF_KNOWN_BAD;
    if (sha && sha[0]) {
        if (ruleset_has(bad, sha))
            fl |= GF_KNOWN_BAD;
        if (ruleset_has(good, sha))
            fl |= GF_KNOWN_GOOD;
    }
    return fl;
}

static int cmp_al_file(const void *a, const void *b)
{
    const al_file *x = a, *y = b;

    return strcmp(x->name ? x->name : "", y->name ? y->name : "");
}

/* Collect regular files under root (depth <= 2, hidden skipped unless they
 * are *.auto_start and keep_auto_start is set). Symlinks are never followed. */
static void al_collect_dir(const char *root, const char *rel, int depth,
                           al_list *out, int keep_auto_start,
                           const ruleset *bad, const ruleset *good)
{
    char          dir[GUARD_MAX_PATH];
    DIR          *d;
    struct dirent *de;

    if (rel && *rel) {
        if (snprintf(dir, sizeof(dir), "%s/%s", root, rel) >=
            (int)sizeof(dir))
            return;
    } else {
        copy_str(dir, sizeof(dir), root);
    }
    d = opendir(dir);
    if (!d)
        return;

    while ((de = readdir(d)) != NULL) {
        char        full[GUARD_MAX_PATH];
        char        name[GUARD_MAX_PATH];
        struct stat st;
        int         auto_start;

        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        auto_start = ends_with_ci(de->d_name, ".auto_start");
        if (de->d_name[0] == '.' && !(keep_auto_start && auto_start))
            continue;
        if (snprintf(full, sizeof(full), "%s/%s", dir, de->d_name) >=
            (int)sizeof(full))
            continue;
        if (lstat(full, &st) != 0 || S_ISLNK(st.st_mode))
            continue;
        if (S_ISDIR(st.st_mode)) {
            char nrel[GUARD_MAX_PATH];

            if (depth >= 2 || de->d_name[0] == '.')
                continue;
            if (rel && *rel) {
                if (snprintf(nrel, sizeof(nrel), "%s/%s", rel,
                             de->d_name) >= (int)sizeof(nrel))
                    continue;
            } else {
                copy_str(nrel, sizeof(nrel), de->d_name);
            }
            al_collect_dir(root, nrel, depth + 1, out, keep_auto_start,
                           bad, good);
            continue;
        }
        if (!S_ISREG(st.st_mode))
            continue;

        if (rel && *rel) {
            if (snprintf(name, sizeof(name), "%s/%s", rel, de->d_name) >=
                (int)sizeof(name))
                continue;
        } else {
            copy_str(name, sizeof(name), de->d_name);
        }
        {
            uint64_t size = st.st_size > 0 ? (uint64_t)st.st_size : 0;
            char     sha[65] = "";
            int      elf = 0, edges = 0;

            if (hash_meta(full, size, sha, &elf, &edges) != 0)
                continue;
            if (!elf && (has_ext(name, "elf") || has_ext(name, "bin")))
                elf = 1;
            al_list_push(out, name, size, sha, elf, edges,
                         al_rules_flags(bad, good, sha, name));
        }
    }
    closedir(d);
}

static void al_emit_file(jbuf *b, const al_file *f)
{
    jb_puts(b, "{\"name\":");
    jb_str(b, f->name ? f->name : "");
    jb_printf(b, ",\"size\":%llu,\"sha256\":",
              (unsigned long long)f->size);
    jb_str(b, f->sha);
    jb_printf(b, ",\"elf\":%s,\"edges\":%s,\"flags\":",
              f->elf ? "true" : "false", f->edges ? "true" : "false");
    emit_flags(b, f->flags);
    jb_putc(b, '}');
}

/* Emit one entry, update summary counters, free the file list. */
static void al_emit_entry(jbuf *b, int *first, const char *source,
                          const char *id, const char *path, int present,
                          al_list *files, long *entries, long *present_n,
                          long *missing_n, long *files_total,
                          long *unknown_total)
{
    size_t i;
    long   unknown = 0;

    if (!present) {
        al_list_free(files);
        files = NULL;
    }
    if (files) {
        for (i = 0; i < files->n; i++) {
            const al_file *f = &files->v[i];

            if (f->elf && !(f->flags & (GF_KNOWN_GOOD | GF_KNOWN_BAD)))
                unknown++;
        }
    }
    if (!*first)
        jb_putc(b, ',');
    *first = 0;

    jb_puts(b, "{\"source\":");
    jb_str(b, source);
    jb_puts(b, ",\"id\":");
    jb_str(b, id);
    jb_puts(b, ",\"path\":");
    jb_str(b, path);
    jb_puts(b, ",\"status\":");
    jb_str(b, present ? "present" : "missing");
    jb_puts(b, ",\"files\":[");
    if (files) {
        for (i = 0; i < files->n; i++) {
            if (i)
                jb_putc(b, ',');
            al_emit_file(b, &files->v[i]);
        }
    }
    jb_puts(b, "]}");

    (*entries)++;
    if (present)
        (*present_n)++;
    else
        (*missing_n)++;
    if (files) {
        *files_total += (long)files->n;
        *unknown_total += unknown;
    }
    al_list_free(files);
}

/* One directory-sourced entry (OnionHEN payloads, etaHEN payloads/daemons).
 * Missing or empty dirs are skipped silently. */
static void al_emit_dir(jbuf *b, int *first, const char *source,
                        const char *id, const char *dir, int keep_auto_start,
                        const ruleset *bad, const ruleset *good,
                        long *entries, long *present_n, long *missing_n,
                        long *files_total, long *unknown_total)
{
    struct stat st;
    al_list     files;

    memset(&files, 0, sizeof(files));
    if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode))
        return;
    al_collect_dir(dir, "", 0, &files, keep_auto_start, bad, good);
    if (files.n == 0) {
        al_list_free(&files);
        return;
    }
    if (files.n > 1)
        qsort(files.v, files.n, sizeof(files.v[0]), cmp_al_file);
    al_emit_entry(b, first, source, id, dir, 1, &files, entries, present_n,
                  missing_n, files_total, unknown_total);
}

/* pldmgr_config.txt: AUTOLOAD_ENABLED (bool, -1 = unknown) + AUTOLOAD_DELAY. */
static void pldmgr_meta(int *enabled, char *delay, size_t delaysz)
{
    char  path[GUARD_MAX_PATH + 64];
    char *buf;
    char *save = NULL, *line;

    *enabled = -1;
    if (delay && delaysz)
        delay[0] = '\0';
    sysroot_path(path, sizeof(path), "/data/pldmgr/pldmgr_config.txt");
    buf = read_file_all(path, GUARD_AUTOLOAD_MAX, NULL);
    if (!buf)
        return;
    for (line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char  *eq, *key, *val;
        size_t vl;

        trim_inplace(line);
        if (!line[0] || line[0] == '#' || line[0] == ';')
            continue;
        eq = strchr(line, '=');
        if (!eq)
            continue;
        *eq = '\0';
        key = line;
        val = eq + 1;
        trim_inplace(key);
        trim_inplace(val);
        vl = strlen(val);
        if (vl >= 2 && val[0] == '"' && val[vl - 1] == '"') {
            val[vl - 1] = '\0';
            val++;
        }
        if (strcasecmp(key, "AUTOLOAD_ENABLED") == 0) {
            if (!strcasecmp(val, "true") || !strcmp(val, "1") ||
                !strcasecmp(val, "yes") || !strcasecmp(val, "on"))
                *enabled = 1;
            else if (!strcasecmp(val, "false") || !strcmp(val, "0") ||
                     !strcasecmp(val, "no") || !strcasecmp(val, "off"))
                *enabled = 0;
            else
                *enabled = -1;
        } else if (strcasecmp(key, "AUTOLOAD_DELAY") == 0) {
            if (val[0] && delay && delaysz)
                snprintf(delay, delaysz, "%s", val);
        }
    }
    free(buf);
}

int guard_autoload_json(jbuf *b)
{
    char    base[GUARD_MAX_PATH];
    char    path[GUARD_MAX_PATH + 64];
    char    pgood[GUARD_MAX_PATH + 48];
    char    pbad[GUARD_MAX_PATH + 48];
    char    tstr[64];
    char    meta_delay[128] = "";
    int     meta_enabled = -1;
    int     first = 1;
    long    entries = 0, present_n = 0, missing_n = 0;
    long    files_total = 0, unknown_total = 0;
    ruleset bad, good;
    char   *buf;
    int64_t now = (int64_t)time(NULL);

    (void)pgood;
    (void)pbad;
    trust_rules_load(&good, &bad);

    pldmgr_meta(&meta_enabled, meta_delay, sizeof(meta_delay));
    fmt_local(now, tstr, sizeof(tstr));

    jb_puts(b, "{\"ok\":true,\"time\":");
    jb_str(b, tstr);
    jb_puts(b, ",\"meta\":{\"autoload_enabled\":");
    if (meta_enabled >= 0)
        jb_puts(b, meta_enabled ? "true" : "false");
    else
        jb_puts(b, "null");
    jb_puts(b, ",\"autoload_delay\":");
    if (meta_delay[0])
        jb_str(b, meta_delay);
    else
        jb_puts(b, "null");
    jb_puts(b, "},\"entries\":[");

    /* pldmgr: autoload.txt lists payload ids (one directory per id). */
    sysroot_path(base, sizeof(base), "/data/pldmgr");
    snprintf(path, sizeof(path), "%s/autoload.txt", base);
    buf = read_file_all(path, GUARD_AUTOLOAD_MAX, NULL);
    if (buf) {
        char *save = NULL, *line;

        for (line = strtok_r(buf, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
            char        dir[GUARD_MAX_PATH + 64];
            struct stat st;
            al_list     files;
            int         is_dir;

            trim_inplace(line);
            if (!line[0] || line[0] == '#' || line[0] == '!')
                continue;
            if (line[0] == '/' || strstr(line, "..") != NULL)
                continue;               /* never escape the payloads dir */
            if (snprintf(dir, sizeof(dir), "%s/payloads/%s", base, line) >=
                (int)sizeof(dir))
                continue;
            memset(&files, 0, sizeof(files));
            is_dir = (stat(dir, &st) == 0 && S_ISDIR(st.st_mode));
            if (is_dir) {
                al_collect_dir(dir, "", 0, &files, 0, &bad, &good);
                if (files.n > 1)
                    qsort(files.v, files.n, sizeof(files.v[0]), cmp_al_file);
            }
            al_emit_entry(b, &first, "pldmgr", line, dir, is_dir, &files,
                          &entries, &present_n, &missing_n, &files_total,
                          &unknown_total);
        }
        free(buf);
    }

    /* OnionHEN: payloads dir (+ *.auto_start files). */
    sysroot_path(base, sizeof(base), "/data/OnionHEN");
    snprintf(path, sizeof(path), "%s/payloads", base);
    al_emit_dir(b, &first, "onionhen", "payloads", path, 1, &bad, &good,
                &entries, &present_n, &missing_n, &files_total,
                &unknown_total);

    /* etaHEN: payloads + daemons dirs. */
    sysroot_path(base, sizeof(base), "/data/etaHEN");
    snprintf(path, sizeof(path), "%s/payloads", base);
    al_emit_dir(b, &first, "etahen", "payloads", path, 1, &bad, &good,
                &entries, &present_n, &missing_n, &files_total,
                &unknown_total);
    snprintf(path, sizeof(path), "%s/daemons", base);
    al_emit_dir(b, &first, "etahen", "daemons", path, 1, &bad, &good,
                &entries, &present_n, &missing_n, &files_total,
                &unknown_total);

    jb_printf(b, "],\"summary\":{\"entries\":%ld,\"present\":%ld,"
                 "\"missing\":%ld,\"files\":%ld,\"unknown_elfs\":%ld}}",
              entries, present_n, missing_n, files_total, unknown_total);

    ruleset_free(&bad);
    ruleset_free(&good);
    return b->oom ? -1 : 0;
}

/* ---- system audit: appmeta/app param.json + USB mounts ---------------- */

#define SA_MAX_TITLES 192
#define SA_MAX_ISSUES 256
#define SA_MAX_UNREG  64

typedef struct {
    char id[16];
    char name[160];
    char cid[128];
    char ver[48];
    char app_cid[128];
    char app_ver[48];
    int  has_meta;
    int  has_app;
    int  flag_cid;
    int  flag_ver;
    int  flag_dup;
} sa_title;

typedef struct {
    char id[16];
    char kind[32];
    char detail[192];
} sa_issue;

static int sa_title_id(const char *name)
{
    size_t i;

    if (!name || strlen(name) != 9)
        return 0;
    for (i = 0; i < 4; i++)
        if (!(name[i] >= 'A' && name[i] <= 'Z'))
            return 0;
    for (i = 4; i < 9; i++)
        if (!(name[i] >= '0' && name[i] <= '9'))
            return 0;
    return 1;
}

/* First "key":"value" string in a JSON buffer (escapes: \\ and \"). */
static int json_peek_str(const char *buf, const char *key, char *out,
                         size_t outsz)
{
    char        pat[64];
    const char *p;
    size_t      o = 0;

    if (!buf || !out || outsz == 0)
        return -1;
    out[0] = '\0';
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(buf, pat);
    if (!p)
        return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;
    if (*p != ':')
        return -1;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;
    if (*p != '"')
        return -1;
    p++;
    while (*p && *p != '"' && o + 1 < outsz) {
        if (*p == '\\' && p[1]) {
            p++;
            if (*p == 'n' || *p == 't' || *p == 'r')
                out[o++] = ' ';
            else
                out[o++] = *p;
            p++;
            continue;
        }
        out[o++] = *p++;
    }
    out[o] = '\0';
    return 0;
}

static void sa_issue_add(sa_issue *iss, int *n, const char *id,
                         const char *kind, const char *detail)
{
    if (*n >= SA_MAX_ISSUES)
        return;
    memset(&iss[*n], 0, sizeof(iss[*n]));
    copy_str(iss[*n].id, sizeof(iss[*n].id), id ? id : "");
    copy_str(iss[*n].kind, sizeof(iss[*n].kind), kind ? kind : "");
    copy_str(iss[*n].detail, sizeof(iss[*n].detail), detail ? detail : "");
    (*n)++;
}

static int sa_cmp_id(const void *a, const void *b)
{
    const sa_title *x = a, *y = b;

    return strcmp(x->id, y->id);
}

int guard_sysaudit_json(jbuf *b)
{
    sa_title *titles;
    sa_issue *issues;
    char     (*unreg)[16];
    char     (*appnames)[16];
    char      root[GUARD_MAX_PATH + 32];
    char      path[GUARD_MAX_PATH + 96];
    char     *buf;
    size_t    len, i;
    int       nt = 0, ni = 0, nu = 0, nap = 0;
    DIR      *d;
    struct dirent *de;

    /* These tables are ~170 KiB in total. Client threads run with a small
     * default stack on the console, so keep them off the stack. */
    titles = calloc(SA_MAX_TITLES, sizeof(*titles));
    issues = calloc(SA_MAX_ISSUES, sizeof(*issues));
    unreg = calloc(SA_MAX_UNREG, sizeof(*unreg));
    appnames = calloc(SA_MAX_TITLES, sizeof(*appnames));
    if (!titles || !issues || !unreg || !appnames) {
        free(titles);
        free(issues);
        free(unreg);
        free(appnames);
        return -1;
    }

    snprintf(root, sizeof(root), "%s/user/appmeta", G.sysroot);
    d = opendir(root);
    if (d) {
        while ((de = readdir(d)) != NULL && nt < SA_MAX_TITLES) {
            if (!sa_title_id(de->d_name))
                continue;
            memset(&titles[nt], 0, sizeof(titles[nt]));
            copy_str(titles[nt].id, sizeof(titles[nt].id), de->d_name);
            snprintf(path, sizeof(path), "%s/%s/param.json", root,
                     de->d_name);
            buf = read_file_all(path, 65536, &len);
            if (buf) {
                char tid[16] = "";

                titles[nt].has_meta = 1;
                json_peek_str(buf, "titleName", titles[nt].name,
                              sizeof(titles[nt].name));
                json_peek_str(buf, "contentId", titles[nt].cid,
                              sizeof(titles[nt].cid));
                json_peek_str(buf, "contentVersion", titles[nt].ver,
                              sizeof(titles[nt].ver));
                if (json_peek_str(buf, "titleId", tid, sizeof(tid)) == 0 &&
                    tid[0] && strcmp(tid, de->d_name) != 0) {
                    char det[128];

                    snprintf(det, sizeof(det), "param titleId %s != dir %s",
                             tid, de->d_name);
                    sa_issue_add(issues, &ni, de->d_name, "meta-titleid", det);
                }
                free(buf);
            } else {
                sa_issue_add(issues, &ni, de->d_name, "meta-param-missing",
                             "appmeta param.json missing or unreadable");
            }
            nt++;
        }
        closedir(d);
    }

    snprintf(root, sizeof(root), "%s/user/app", G.sysroot);
    d = opendir(root);
    if (d) {
        while ((de = readdir(d)) != NULL && nap < SA_MAX_TITLES) {
            if (sa_title_id(de->d_name)) {
                copy_str(appnames[nap], sizeof(appnames[nap]), de->d_name);
                nap++;
            }
        }
        closedir(d);
    }

    for (i = 0; i < (size_t)nt; i++) {
        sa_title *t = &titles[i];

        snprintf(path, sizeof(path), "%s/%s", root, t->id);
        if (access(path, F_OK) == 0) {
            t->has_app = 1;
            snprintf(path, sizeof(path), "%s/%s/sce_sys/param.json", root,
                     t->id);
            buf = read_file_all(path, 65536, &len);
            if (buf) {
                json_peek_str(buf, "contentId", t->app_cid,
                              sizeof(t->app_cid));
                json_peek_str(buf, "contentVersion", t->app_ver,
                              sizeof(t->app_ver));
                free(buf);
            } else {
                sa_issue_add(issues, &ni, t->id, "app-param-missing",
                             "app folder has no readable sce_sys/param.json");
            }
        }
        if (!t->has_app)
            sa_issue_add(issues, &ni, t->id, "app-missing",
                         "registered in appmeta but /user/app folder missing");
        if (t->has_meta && t->has_app && t->app_cid[0] && t->cid[0] &&
            strcmp(t->cid, t->app_cid) != 0) {
            char det[256];

            t->flag_cid = 1;
            snprintf(det, sizeof(det), "meta %s != app %s", t->cid,
                     t->app_cid);
            sa_issue_add(issues, &ni, t->id, "content-mismatch", det);
        }
        if (t->has_meta && t->has_app && t->app_ver[0] && t->ver[0] &&
            strcmp(t->ver, t->app_ver) != 0) {
            char det[128];

            t->flag_ver = 1;
            snprintf(det, sizeof(det), "meta %s != app %s", t->ver,
                     t->app_ver);
            sa_issue_add(issues, &ni, t->id, "version-mismatch", det);
        }
    }

    /* app folders with no appmeta registration */
    for (i = 0; i < (size_t)nap; i++) {
        int found = 0, k;

        for (k = 0; k < nt; k++)
            if (strcmp(titles[k].id, appnames[i]) == 0) {
                found = 1;
                break;
            }
        if (!found && nu < SA_MAX_UNREG)
            copy_str(unreg[nu++], 16, appnames[i]);
    }

    /* duplicate contentId across titles */
    for (i = 0; i < (size_t)nt; i++) {
        int k;

        if (!titles[i].cid[0])
            continue;
        for (k = (int)i + 1; k < nt; k++) {
            if (titles[k].cid[0] && strcmp(titles[i].cid, titles[k].cid) == 0) {
                titles[i].flag_dup = 1;
                titles[k].flag_dup = 1;
                sa_issue_add(issues, &ni, titles[i].id, "duplicate-content-id",
                             titles[k].id);
            }
        }
    }

    qsort(titles, (size_t)nt, sizeof(titles[0]), sa_cmp_id);

    jb_puts(b, "{\"ok\":true,\"titles\":[");
    for (i = 0; i < (size_t)nt; i++) {
        sa_title *t = &titles[i];
        int       first = 1;

        if (i)
            jb_putc(b, ',');
        jb_puts(b, "{\"id\":");
        jb_str(b, t->id);
        jb_puts(b, ",\"name\":");
        jb_str(b, t->name);
        jb_puts(b, ",\"content_id\":");
        jb_str(b, t->cid);
        jb_puts(b, ",\"version\":");
        jb_str(b, t->ver);
        jb_puts(b, ",\"app_content_id\":");
        jb_str(b, t->app_cid);
        jb_puts(b, ",\"app_version\":");
        jb_str(b, t->app_ver);
        jb_printf(b, ",\"has_meta\":%s,\"has_app\":%s,\"flags\":[",
                  t->has_meta ? "true" : "false",
                  t->has_app ? "true" : "false");
#define SA_FLAG(cond, name)                            \
        do {                                           \
            if (cond) {                                \
                if (!first) jb_putc(b, ',');           \
                first = 0;                             \
                jb_puts(b, name);                      \
            }                                          \
        } while (0)
        SA_FLAG(t->flag_cid, "\"content-mismatch\"");
        SA_FLAG(t->flag_ver, "\"version-mismatch\"");
        SA_FLAG(t->flag_dup, "\"duplicate-content-id\"");
#undef SA_FLAG
        jb_puts(b, "]}");
    }
    jb_puts(b, "],\"issues\":[");
    for (i = 0; i < (size_t)ni; i++) {
        if (i)
            jb_putc(b, ',');
        jb_puts(b, "{\"id\":");
        jb_str(b, issues[i].id);
        jb_puts(b, ",\"kind\":");
        jb_str(b, issues[i].kind);
        jb_puts(b, ",\"detail\":");
        jb_str(b, issues[i].detail);
        jb_putc(b, '}');
    }
    jb_puts(b, "],\"unregistered\":[");
    for (i = 0; i < (size_t)nu; i++) {
        if (i)
            jb_putc(b, ',');
        jb_str(b, unreg[i]);
    }
    jb_printf(b, "],\"summary\":{\"titles\":%d,\"issues\":%d,"
                 "\"unregistered\":%d},", nt, ni, nu);

    jb_puts(b, "\"usb\":{\"found\":[");
    {
        static const char *usb_paths[] = {
            "/mnt/usb0", "/mnt/usb1", "/mnt/usb2", "/mnt/usb3",
            "/mnt/usb4", "/mnt/usb5", "/mnt/usb6", "/mnt/usb7",
            "/mnt/ext0", "/mnt/ext1"
        };
        int first = 1;
        size_t k;

        for (k = 0; k < sizeof(usb_paths) / sizeof(usb_paths[0]); k++) {
            char up[GUARD_MAX_PATH];
            struct stat st;

            snprintf(up, sizeof(up), "%s%s", G.sysroot, usb_paths[k]);
            if (stat(up, &st) == 0 && S_ISDIR(st.st_mode)) {
                if (!first)
                    jb_putc(b, ',');
                first = 0;
                jb_str(b, usb_paths[k]);
            }
        }
    }
    jb_puts(b, "],\"roots\":[");
    {
        int first = 1;

        for (i = 0; i < (size_t)G.nroots; i++) {
            if (strncmp(G.roots[i], "/mnt/", 5) == 0) {
                if (!first)
                    jb_putc(b, ',');
                first = 0;
                jb_str(b, G.roots[i]);
            }
        }
    }
    jb_puts(b, "]}}");
    free(titles);
    free(issues);
    free(unreg);
    free(appnames);
    return b->oom ? -1 : 0;
}

/* ---- trust lists status ----------------------------------------------- */

static void emit_rule_file(jbuf *b, const char *path)
{
    struct stat st;
    char        tstr[64];

    if (stat(path, &st) != 0) {
        jb_puts(b, "null");
        return;
    }
    fmt_local((int64_t)st.st_mtime, tstr, sizeof(tstr));
    jb_puts(b, "{\"exists\":true,\"updated\":");
    jb_str(b, tstr);
    jb_printf(b, ",\"updated_epoch\":%lld}", (long long)st.st_mtime);
}

int guard_rules_json(jbuf *b)
{
    char     pgood[GUARD_MAX_PATH + 48];
    char     pbad[GUARD_MAX_PATH + 48];
    char     lgood[GUARD_MAX_PATH + 48];
    char     lbad[GUARD_MAX_PATH + 48];
    char     pnames[GUARD_MAX_PATH + 48];
    char     ug[64] = "", ub[64] = "", uu[64] = "";
    ruleset  good, bad, lgo, lbd;
    struct stat sg, sb, slg, slb, sn;
    int      hg, hb, hlg, hlb, hn;
    int64_t  tg = 0, tb = 0, tlg = 0, tlb = 0, tn = 0, tu;

    bad_names_load();
    pthread_mutex_lock(&MU);
    snprintf(pgood, sizeof(pgood), "%s/rules/known_good.txt", G.data_dir);
    snprintf(pbad, sizeof(pbad), "%s/rules/known_bad.txt", G.data_dir);
    snprintf(lgood, sizeof(lgood), "%s/rules/local_good.txt", G.data_dir);
    snprintf(lbad, sizeof(lbad), "%s/rules/local_bad.txt", G.data_dir);
    snprintf(pnames, sizeof(pnames), "%s/rules/known_bad_names.txt", G.data_dir);
    trust_rules_load(&good, &bad);
    rules_load(&lgo, lgood);
    rules_load(&lbd, lbad);
    pthread_mutex_unlock(&MU);

    hg = stat(pgood, &sg) == 0;
    hb = stat(pbad, &sb) == 0;
    hlg = stat(lgood, &slg) == 0;
    hlb = stat(lbad, &slb) == 0;
    hn = stat(pnames, &sn) == 0;
    if (hg) { tg = (int64_t)sg.st_mtime; fmt_local(tg, ug, sizeof(ug)); }
    if (hb) { tb = (int64_t)sb.st_mtime; fmt_local(tb, ub, sizeof(ub)); }
    if (hlg) tlg = (int64_t)slg.st_mtime;
    if (hlb) tlb = (int64_t)slb.st_mtime;
    if (hn) tn = (int64_t)sn.st_mtime;
    tu = tg;
    if (tb > tu) tu = tb;
    if (tlg > tu) tu = tlg;
    if (tlb > tu) tu = tlb;
    if (tn > tu) tu = tn;
    if (tu > 0)
        fmt_local(tu, uu, sizeof(uu));

    jb_puts(b, "{\"ok\":true");
    jb_printf(b, ",\"known_good\":%zu,\"known_bad\":%zu", good.n, bad.n);
    jb_printf(b, ",\"known_bad_names\":%d", bad_names_count());
    jb_printf(b, ",\"local_good\":%zu,\"local_bad\":%zu", lgo.n, lbd.n);
    jb_puts(b, ",\"updated\":");
    jb_str(b, uu);
    jb_printf(b, ",\"updated_epoch\":%lld", (long long)tu);
    jb_puts(b, ",\"paths\":{\"known_good\":");
    jb_str(b, pgood);
    jb_puts(b, ",\"known_bad\":");
    jb_str(b, pbad);
    jb_puts(b, ",\"local_good\":");
    jb_str(b, lgood);
    jb_puts(b, ",\"local_bad\":");
    jb_str(b, lbad);
    jb_puts(b, ",\"known_bad_names\":");
    jb_str(b, pnames);
    jb_puts(b, "},\"files\":{\"known_good\":");
    emit_rule_file(b, pgood);
    jb_puts(b, ",\"known_bad\":");
    emit_rule_file(b, pbad);
    jb_puts(b, ",\"local_good\":");
    emit_rule_file(b, lgood);
    jb_puts(b, ",\"local_bad\":");
    emit_rule_file(b, lbad);
    jb_puts(b, ",\"known_bad_names\":");
    emit_rule_file(b, pnames);
    jb_puts(b, "}}");

    ruleset_free(&good);
    ruleset_free(&bad);
    ruleset_free(&lgo);
    ruleset_free(&lbd);
    return b->oom ? -1 : 0;
}

/* ---- local trust accept ----------------------------------------------- */

int guard_trust_add(const char *sha, const char *verdict, const char *name,
                    int *added, char *err, size_t errsz)
{
    char   low[65];
    char   path[GUARD_MAX_PATH + 48];
    char   safe[120];
    char  *old = NULL;
    size_t oldlen = 0, i, k;
    int    is_good;
    jbuf   out;
    int    rc;

    if (!sha || strlen(sha) != 64) {
        set_err(err, errsz, "sha256 must be 64 hex chars");
        return -1;
    }
    for (i = 0; i < 64; i++) {
        int d = hex_nib((unsigned char)sha[i]);

        if (d < 0) {
            set_err(err, errsz, "sha256 must be 64 hex chars");
            return -1;
        }
        low[i] = "0123456789abcdef"[d];
    }
    low[64] = '\0';
    is_good = !verdict || strcmp(verdict, "bad") != 0;   /* default: good */
    snprintf(path, sizeof(path), "%s/rules/%s.txt", G.data_dir,
             is_good ? "local_good" : "local_bad");

    /* Sanitize the label: one line, printable, short. */
    k = 0;
    if (name) {
        for (i = 0; name[i] && k < sizeof(safe) - 1; i++) {
            unsigned char c = (unsigned char)name[i];

            if (c == '\n' || c == '\r' || c == '\t')
                c = ' ';
            if (c < 0x20 || c == 0x7f)
                continue;
            safe[k++] = (char)c;
        }
    }
    while (k > 0 && safe[k - 1] == ' ')
        k--;
    if (k == 0) {
        snprintf(safe, sizeof(safe), "local");
        k = strlen(safe);
    }
    safe[k] = '\0';

    pthread_mutex_lock(&MU);
    old = read_file_all(path, 4u * 1024u * 1024u, &oldlen);
    if (old) {
        const char *p = old;
        int         found = 0;

        while (*p && !found) {
            const char *nl = strchr(p, '\n');
            size_t      len = nl ? (size_t)(nl - p) : strlen(p);

            for (i = 0; i < len && isspace((unsigned char)p[i]); i++)
                ;
            if (i < len && p[i] != '#' && len - i >= 64 &&
                strncasecmp(p + i, low, 64) == 0 &&
                (i + 64 == len || isspace((unsigned char)p[i + 64])))
                found = 1;
            if (!nl)
                break;
            p = nl + 1;
        }
        if (found) {
            free(old);
            pthread_mutex_unlock(&MU);
            if (added)
                *added = 0;
            return 0;
        }
    }

    jb_init(&out);
    if (old && oldlen) {
        jb_append(&out, old, oldlen);
        if (oldlen && old[oldlen - 1] != '\n')
            jb_putc(&out, '\n');
    }
    jb_printf(&out, "%s  %s\n", low, safe);
    free(old);
    if (out.oom) {
        jb_free(&out);
        pthread_mutex_unlock(&MU);
        set_err(err, errsz, "out of memory");
        return -1;
    }
    rc = write_file_atomic(path, out.data, out.len, err, errsz);
    jb_free(&out);
    if (rc == 0) {
        chmod(path, 0644);
        guard_log("trust add: %s -> %s", low, is_good ? "local_good" : "local_bad");
    }
    pthread_mutex_unlock(&MU);
    if (rc == 0 && added)
        *added = 1;
    return rc;
}

static void emit_entry(jbuf *b, const ref_entry *e)
{
    const guard_file *f = e->f;
    int               i;

    jb_puts(b, "{\"path\":");
    jb_str(b, f->path ? f->path : "");
    jb_printf(b, ",\"size\":%llu,\"mtime\":%lld",
              (unsigned long long)f->size, (long long)f->mtime);
    jb_puts(b, ",\"sha256\":");
    jb_str(b, f->sha);
    jb_printf(b, ",\"big\":%s", f->big ? "true" : "false");
    jb_printf(b, ",\"edges\":%s", f->edges ? "true" : "false");
    jb_puts(b, ",\"change\":");
    jb_str(b, e->change);
    if (e->prev) {
        jb_puts(b, ",\"prev\":{\"size\":");
        jb_printf(b, "%llu", (unsigned long long)e->prev->size);
        jb_printf(b, ",\"mtime\":%lld,\"sha256\":", (long long)e->prev->mtime);
        jb_str(b, e->prev->sha);
        jb_putc(b, '}');
    }
    jb_puts(b, ",\"flags\":");
    emit_flags(b, e->flags);
    if (f->ei) {
        const guard_elfinfo *x = f->ei;

        jb_puts(b, ",\"elf\":{\"score\":");
        jb_printf(b, "%u,\"type\":%u,\"wx\":%s,\"high_sec\":%s,"
                     "\"high_windows\":%u,\"entropy_avg\":%.2f,"
                     "\"entropy_max\":%.2f,\"imports\":%u,\"cats\":[",
                  (unsigned)x->score, (unsigned)x->etype,
                  x->wx ? "true" : "false",
                  x->high_sec ? "true" : "false",
                  (unsigned)x->high_windows, (double)x->entropy_avg,
                  (double)x->entropy_max, (unsigned)x->imports);
        if (x->cats & GUARD_ELF_CAT_NET)
            jb_puts(b, "\"net\"");
        if (x->cats & GUARD_ELF_CAT_EXEC) {
            if (x->cats & GUARD_ELF_CAT_NET)
                jb_putc(b, ',');
            jb_puts(b, "\"exec\"");
        }
        if (x->cats & GUARD_ELF_CAT_DBG) {
            if (x->cats & (GUARD_ELF_CAT_NET | GUARD_ELF_CAT_EXEC))
                jb_putc(b, ',');
            jb_puts(b, "\"dbg\"");
        }
        if (x->cats & GUARD_ELF_CAT_PACK) {
            if (x->cats & (GUARD_ELF_CAT_NET | GUARD_ELF_CAT_EXEC |
                           GUARD_ELF_CAT_DBG))
                jb_putc(b, ',');
            jb_puts(b, "\"pack\"");
        }
        jb_puts(b, "],\"strings\":[");
        for (i = 0; i < (int)x->nmatch; i++) {
            if (i)
                jb_putc(b, ',');
            jb_str(b, x->matches[i]);
        }
        jb_puts(b, "]}");
    }
    if (f->has_ember)
        jb_printf(b, ",\"ember\":%.4f", (double)f->ember_p);
    jb_putc(b, '}');
}

static void emit_list(jbuf *b, const char *name, const rlist *l, size_t cap)
{
    size_t i, lim = l->n < cap ? l->n : cap;

    jb_puts(b, ",\"");
    jb_puts(b, name);
    jb_puts(b, "\":[");
    for (i = 0; i < lim; i++) {
        if (i)
            jb_putc(b, ',');
        emit_entry(b, &l->v[i]);
    }
    jb_putc(b, ']');
}

static int severity(int flags)
{
    if (flags & GF_KNOWN_BAD) return 0;
    if (flags & GF_ELF_RISK)  return 1;
    if (flags & GF_CONFIG)    return 2;
    if (flags & GF_AUTOLOAD)  return 3;
    if (flags & GF_ELF)       return 4;
    if (flags & GF_SCRIPT)    return 5;
    return 6;
}

static int cmp_susp(const void *a, const void *b)
{
    const ref_entry *x = a, *y = b;
    int              sx = severity(x->flags), sy = severity(y->flags);

    if (sx != sy)
        return sx - sy;
    return strcmp(x->f->path ? x->f->path : "", y->f->path ? y->f->path : "");
}

static int file_changed(const guard_file *cur, const guard_file *old)
{
    if (cur->size != old->size)
        return 1;
    if (cur->mtime != old->mtime)
        return 1;
    if (strcmp(cur->sha, old->sha) != 0)
        return 1;
    return 0;
}

/* ---- scanner ---------------------------------------------------------- */

static void progress_begin(const char *path)
{
    pthread_mutex_lock(&MU);
    G.files_seen++;
    snprintf(G.current, sizeof(G.current), "%s", path);
    pthread_mutex_unlock(&MU);
}

static void progress_bytes(uint64_t n)
{
    if (!n)
        return;
    pthread_mutex_lock(&MU);
    G.bytes_hashed += n;
    pthread_mutex_unlock(&MU);
}

/* ---- quarantine hook (implemented below) ----------------------------- */
static int quarantine_move_internal(const char *path, const char *reason,
                                    const char *sha, char *id_out,
                                    size_t idsz, char *err, size_t errsz);

/* Insert path-sorted lists: drop consecutive duplicate paths. */
static void glist_dedupe(guard_list *l)
{
    size_t i, w = 0;

    for (i = 0; i < l->n; i++) {
        if (w > 0 && strcmp(l->v[w - 1].path, l->v[i].path) == 0) {
            free(l->v[i].path);
            guard_elf_free(l->v[i].ei);
            continue;
        }
        if (w != i)
            l->v[w] = l->v[i];
        w++;
    }
    l->n = w;
}

static int glist_contains_path(const guard_list *l, const char *path)
{
    size_t i;

    for (i = 0; i < l->n; i++)
        if (strcmp(l->v[i].path, path) == 0)
            return 1;
    return 0;
}

static const guard_file *glist_find(const guard_list *l, const char *path)
{
    size_t lo = 0, hi = l->n;

    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int    c = strcmp(l->v[mid].path, path);

        if (c == 0)
            return &l->v[mid];
        if (c < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    return NULL;
}

/* Digest of a path-sorted list's metadata (path|size|mtime), used to
 * remember the tree state that already triggered a watch scan. */
static void list_meta_digest(const guard_list *l, char out[65])
{
    sha256_ctx ctx;
    uint8_t    h[32];
    char       line[GUARD_MAX_PATH + 96];
    size_t     i;
    int        n;

    sha256_init(&ctx);
    for (i = 0; i < l->n; i++) {
        n = snprintf(line, sizeof(line), "%s|%llu|%lld\n",
                     l->v[i].path ? l->v[i].path : "",
                     (unsigned long long)l->v[i].size,
                     (long long)l->v[i].mtime);
        if (n > 0)
            sha256_update(&ctx, (const uint8_t *)line,
                          (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1);
    }
    sha256_final(&ctx, h);
    sha256_hex(h, out);
}

static void walk_file(const char *path, const struct stat *st, guard_list *out)
{
    guard_file f;
    int        fd, rc;
    uint64_t   counted = 0;

    memset(&f, 0, sizeof(f));
    f.path = (char *)path;
    f.size = st->st_size > 0 ? (uint64_t)st->st_size : 0;
    f.mtime = (int64_t)st->st_mtime;

    progress_begin(path);

    fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return;
    rc = hash_fd(fd, f.size, f.sha, &f.elf, &f.big, &f.edges, &counted);
    close(fd);
    progress_bytes(counted);
    if (rc != 0)
        return;
    if (f.elf && !f.big) {
        float ep;

        f.ei = guard_elf_analyze(path, f.size);
        ep = guard_ember_file(path, f.size);
        if (ep >= 0.0f) {
            f.ember_p = ep;
            f.has_ember = 1;
        }
    }
    if (glist_push(out, &f) != 0) { /* OOM: skip this entry */ }
    guard_elf_free(f.ei);
}

static void walk_dir(const char *dir, int depth, guard_list *out)
{
    DIR           *d;
    struct dirent *de;

    if (depth > GUARD_MAX_DEPTH)
        return;
    d = opendir(dir);
    if (!d)
        return;

    while ((de = readdir(d)) != NULL) {
        char        path[GUARD_MAX_PATH];
        struct stat st;
        int         n;

        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        n = snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(path))
            continue;
        if (lstat(path, &st) != 0)
            continue;
        if (S_ISLNK(st.st_mode))
            continue;                      /* never follow symlinks */
        if (S_ISDIR(st.st_mode)) {
            if (depth < GUARD_MAX_DEPTH)
                walk_dir(path, depth + 1, out);
            continue;
        }
        if (!S_ISREG(st.st_mode))
            continue;
        walk_file(path, &st, out);
    }
    closedir(d);
}

/* Stat-only walk used by watch mode (no file reads). */
static void walk_dir_meta(const char *dir, int depth, guard_list *out)
{
    DIR           *d;
    struct dirent *de;

    if (depth > GUARD_MAX_DEPTH)
        return;
    d = opendir(dir);
    if (!d)
        return;
    while ((de = readdir(d)) != NULL) {
        char        path[GUARD_MAX_PATH];
        struct stat st;
        int         n;
        guard_file  f;

        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        n = snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(path))
            continue;
        if (lstat(path, &st) != 0 || S_ISLNK(st.st_mode))
            continue;
        if (S_ISDIR(st.st_mode)) {
            if (depth < GUARD_MAX_DEPTH)
                walk_dir_meta(path, depth + 1, out);
            continue;
        }
        if (!S_ISREG(st.st_mode))
            continue;
        memset(&f, 0, sizeof(f));
        f.path = path;
        f.size = st.st_size > 0 ? (uint64_t)st.st_size : 0;
        f.mtime = (int64_t)st.st_mtime;
        if (glist_push(out, &f) != 0) { /* OOM: skip */ }
    }
    closedir(d);
}

/* Add watched config files (config_paths=) to `out`. meta_only skips hashes. */
static void collect_configs(guard_list *out, int meta_only)
{
    int i;

    for (i = 0; i < G.nconfigs; i++) {
        char        full[GUARD_MAX_PATH];
        struct stat st;
        guard_file  f;

        sysroot_path(full, sizeof(full), G.configs[i]);
        if (lstat(full, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode))
            continue;
        if (glist_contains_path(out, full))
            continue;
        memset(&f, 0, sizeof(f));
        f.path = full;
        f.size = st.st_size > 0 ? (uint64_t)st.st_size : 0;
        f.mtime = (int64_t)st.st_mtime;
        f.cfg = 1;
        if (!meta_only) {
            int      fd = open(full, O_RDONLY | O_NOFOLLOW), rc;
            uint64_t counted = 0;

            if (fd < 0)
                continue;
            rc = hash_fd(fd, f.size, f.sha, &f.elf, &f.big, &f.edges, &counted);
            close(fd);
            if (rc != 0)
                continue;
        }
        if (glist_push(out, &f) != 0) { /* OOM: skip */ }
    }
}

typedef struct {
    char path[GUARD_MAX_PATH];
    char sha[65];
    char id[64];
} gate_item;

/* Brother Eye (EMBER263) probability below which the gate trusts a file
 * instead of quarantining it (the model's "benign" line, see docs). */
#define GATE_EMBER_BENIGN 0.30f

/* Optional autoload gate: move new/changed unverified ELF/script payloads in
 * autoload paths into quarantine before the report is built. Requires a
 * baseline (first run never modifies anything). Caller holds no MU.
 * An ELF that Brother Eye scores below GATE_EMBER_BENIGN is trusted with
 * guard_trust_add() and stays in place (v1.3.0). */
static size_t gate_filter(guard_list *cur, const guard_list *base,
                          int has_base, const ruleset *bad,
                          const ruleset *good, gate_item *items, size_t max)
{
    size_t i = 0, n = 0;

    if (!has_base)
        return 0;
    while (i < cur->n) {
        guard_file      *f = &cur->v[i];
        const guard_file *old;
        int              fl;

        if (f->cfg) {
            i++;
            continue;
        }
        fl = compute_flags(f, bad, good);
        if (!(fl & GF_AUTOLOAD) || !(fl & (GF_ELF | GF_SCRIPT)) ||
            (fl & GF_KNOWN_GOOD)) {
            i++;
            continue;
        }
        old = glist_find(base, f->path);
        if (old && !file_changed(f, old)) {
            i++;
            continue;
        }
        /* Brother Eye gates the gate: an ELF the EMBER263 model scores
         * benign is trusted and left where it is, so a homebrew update's
         * new hash does not end up quarantined (and alerted) every time. */
        if (f->elf && f->has_ember && f->ember_p < GATE_EMBER_BENIGN) {
            int  added = 0;
            char terr[200] = "";

            if (guard_trust_add(f->sha, "good", "Brother Eye: gate auto-trust",
                                &added, terr, sizeof(terr)) == 0) {
                guard_log("gate: %s benign (Brother Eye %.4f), trusted instead of quarantined",
                          f->path, f->ember_p);
                i++;
                continue;
            }
            guard_log("gate: %s benign (Brother Eye %.4f) but could not be trusted: %s",
                      f->path, f->ember_p, terr);
        }
        {
            char id[64] = "", err[200] = "";
            int  rc = quarantine_move_internal(f->path, "gate", f->sha, id,
                                               sizeof(id), err, sizeof(err));

            guard_log("gate: %s -> %s (%s)", f->path,
                      rc == 0 ? "quarantined" : "failed",
                      rc == 0 ? id : err);
            if (rc == 0 && n < max) {
                snprintf(items[n].path, sizeof(items[n].path), "%s", f->path);
                copy_str(items[n].sha, sizeof(items[n].sha), f->sha);
                copy_str(items[n].id, sizeof(items[n].id), id);
                n++;
                free(f->path);
                guard_elf_free(f->ei);
                memmove(&cur->v[i], &cur->v[i + 1],
                        (cur->n - i - 1) * sizeof(cur->v[0]));
                cur->n--;
                continue;   /* same index now holds the next entry */
            }
        }
        i++;
    }
    return n;
}

/* ---- finding rules (v1.1 report layer) -------------------------------- */

#define FIND_MAX_ITEMS      24
#define FIND_BASELINE_OLD_S (30LL * 86400LL)

typedef struct {
    const char *id;
    const char *category;     /* integrity | persistence | config | code | hygiene */
    int         severity;     /* 0 info .. 4 critical */
    const char *title_en, *title_ar;
    const char *what_en,  *what_ar;
    const char *why_en,   *why_ar;
    const char *check_en, *check_ar;
} finding_def;

/* Rule order = output order = severity order (critical first). IDs are
 * stable; docs/THREAT_MODEL.md maps each one to the threat it covers. */
enum {
    FR_KNOWN_BAD = 0, FR_NEW_ELF_AL, FR_CHG_ELF_AL, FR_GATE, FR_EMBER_BAD, FR_LOAD_LIST,
    FR_NEW_SCRIPT_AL, FR_CHG_SCRIPT_AL, FR_OTHER_CONFIG, FR_ELF_RISK_NEW,
    FR_ELF_RISK_CHG, FR_ELF_WX_NOIMP, FR_ELF_NET, FR_AL_REMOVED,
    FR_CONFIG_REMOVED, FR_BASE_OLD, FR_MASQUERADE, FR_NO_BASELINE,
    FR_COUNT
};

static const char *FIND_SEV_NAME[5] = {
    "info", "low", "medium", "high", "critical"
};

static const finding_def FINDS[FR_COUNT] = {
    {
        "PG-001", "integrity", 4,
        "Known-malicious or blacklisted file",
        "ملف مصنّف خبيث أو محظور",
        "A new or changed file matches the known-bad hash list or a known-bad filename pattern.",
        "ملف جديد أو معدّل يطابق قائمة الهاشات الخبيثة أو نمط اسم محظور.",
        "This is the strongest signal in the guard: the file is treated as a hostile payload. In an autoload path it can run with full console privileges at boot.",
        "هذه أقوى إشارة عند الحارس: الملف يُعامل كـpayload معادٍ. وإذا كان في مسار autoload فقد يُشغَّل بصلاحيات كاملة عند الإقلاع.",
        "Do not reboot with it in place. Quarantine it, review the hash, and trust it only if you are certain of its source.",
        "لا تعِد التشغيل وهو موجود. احجره وراجع الهاش، ولا تثق به إلا إذا كنت متأكدًا من مصدره."
    },
    {
        "PG-002", "persistence", 3,
        "New unsigned ELF in an autoload path",
        "ELF جديد غير موثوق في مسار autoload",
        "A new ELF file appeared under an autoload/payload path and its hash is not in the known-good list.",
        "ظهر ملف ELF جديد تحت مسار autoload/payloads وهاشه غير موجود في قائمة الثقة.",
        "Payloads in these paths are started automatically by pldmgr/OnionHEN/ShadowMount with full privileges before you interact with the console. This is the usual persistence spot for a backdoor.",
        "البايلودات في هذه المسارات يشغّلها pldmgr/OnionHEN/ShadowMount تلقائيًا بصلاحيات كاملة قبل أن تتفاعل مع الجهاز، وهذا هو المكان المعتاد للاستمرارية الخفية.",
        "Confirm the file source. If unrecognized, quarantine it before rebooting and review the autoload audit. If it is yours, add its hash to trusted.",
        "تأكد من مصدر الملف. إذا لم تعرفه فاحجره قبل إعادة التشغيل وراجع تدقيق الأوتولود. إذا كان لك فأضف هاشه للثقة."
    },
    {
        "PG-003", "persistence", 3,
        "Autoload ELF changed since baseline",
        "ELF في مسار autoload تغيّر عن خط الأساس",
        "An ELF under an autoload path no longer matches the baseline hash and is not known-good.",
        "ملف ELF تحت مسار autoload لم يعد مطابقًا لبصمة خط الأساس وليس موثوقًا.",
        "A replaced payload silently changes what runs at boot. Updates are legitimate, but switching an implant onto an existing trusted file is a common trick.",
        "تبديل بايلود يغيّر ما يُشغَّل عند الإقلاع بصمت؛ التحديث مشروع، لكن زرع ملف خبيث مكان ملف معروف أسلوب شائع.",
        "Compare with the previous hash, confirm the update came from the project you know (or from your own change), then trust it or quarantine it.",
        "قارن الهاش السابق وتأكد أن التحديث من المصدر الذي تعرفه (أو من تعديلك)، ثم وثقه أو احجره."
    },
    {
        "PG-004", "persistence", 3,
        "Gate quarantined untrusted autoload file(s)",
        "البوابة حجرت ملفات غير موثوقة في الأوتولود",
        "The boot/fast gate moved new or changed unverified ELF/script files out of autoload paths into quarantine.",
        "بوابة الإقلاع نقلت ملفات ELF/سكربت جديدة أو متغيرة غير موثوقة من مسارات autoload إلى الحجر.",
        "Those files would have been run automatically at boot. The gate stopped them before execution, but something placed or altered them.",
        "هذه الملفات كانت ستُشغَّل تلقائيًا عند الإقلاع؛ البوابة أوقفتها قبل التنفيذ، لكن أحدًا أنشأها أو عدّلها.",
        "Open the quarantine list (reason: gate) and review names and hashes. Restore and trust only what you recognize; otherwise delete.",
        "افتح قائمة الحجر (السبب: gate) وراجع الأسماء والهاشات. استعد ووثق فقط ما تعرفه، وإلا فاحذفه."
    },
    {
        "PG-018", "code", 3,
        "Brother Eye classified an ELF as malicious",
        "Brother Eye صنّف ملف ELF خبيثًا",
        "A new or changed ELF file that the on-console EMBER263 model scores 0.90 or more (malicious).",
        "ملف ELF جديد أو متغيّر يعطيه نموذج EMBER263 على الكونسول 0.90 أو أكثر (خبيث).",
        "The classifier reads the file's structure and bytes (nothing is run). A score this high is what the model gives known malware; it is a second opinion beside the hash lists.",
        "المصنّف يقرأ بنية الملف وبايتاته (بدون تشغيل أي شيء)، وهذه النتيجة هي ما يعطيه النموذج للبرمجيات الخبيثة المعروفة؛ رأي ثانٍ بجانب قوائم الهاش.",
        "Do not trust or run this file. Check where it came from, and quarantine it if you did not expect it.",
        "لا تثق بهذا الملف ولا تشغّله. راجع مصدره، واحجره إذا لم تكن تتوقعه."
    },
    {
        "PG-005", "config", 3,
        "Autoload list changed",
        "قائمة الأوتولود تغيّرت",
        "The watched autoload.txt file differs from the baseline.",
        "ملف autoload.txt المراقب يختلف عن خط الأساس.",
        "This list decides which payloads execute at boot; an added, removed or reordered line is the simplest way to gain persistence or disable protection.",
        "هذه القائمة تقرر أي بايلود يُشغَّل عند الإقلاع؛ إضافة أو حذف أو تغيير ترتيب سطر هي أبسط طريق للاستمرارية أو تعطيل الحماية.",
        "Review the current list in the autoload audit and undo anything you did not add yourself.",
        "راجع القائمة الحالية في تدقيق الأوتولود وألغِ أي تغيير لم تقم به."
    },
    {
        "PG-006", "persistence", 2,
        "New script in an autoload path",
        "سكربت جديد في مسار autoload",
        "A new .sh/.py/.js file appeared under an autoload/payload path and is not known-good.",
        "ظهر ملف سكربت جديد بامتداد sh/py/js تحت مسار autoload/payloads وليس موثوقًا.",
        "Scripts there may be executed by startup hooks and can download or launch anything.",
        "السكربتات في هذه المسارات قد تنفذها خطوات الإقلاع وتستطيع تنزيل أو تشغيل أي شيء.",
        "Read the script (it is text), confirm it belongs there, then trust or quarantine it.",
        "اقرأ السكربت (فهو نص)، تأكد أنه من مصدرك، ثم وثقه أو احجره."
    },
    {
        "PG-007", "persistence", 2,
        "Autoload script changed",
        "سكربت أوتولود تغيّر",
        "A script under an autoload path changed relative to the baseline.",
        "سكربت تحت مسار autoload تغيّر عن خط الأساس.",
        "A one-line edit can redirect a download or add a payload somewhere else.",
        "تعديل سطر واحد يكفي لتحويل رابط تنزيل أو إضافة بايلود.",
        "Compare the content with the previous version and trust it only after review.",
        "قارن المحتوى بالنسخة السابقة ولا تثق به قبل المراجعة."
    },
    {
        "PG-008", "config", 2,
        "Watched config changed",
        "ملف إعدادات مراقب تغيّر",
        "A watched config file (network/plugin/daemon settings) differs from the baseline.",
        "ملف إعدادات مراقب (شبكة/إضافات/خدمات) يختلف عن خط الأساس.",
        "Configs can enable listeners or change DNS, FTP or daemon behaviour. Often legitimate, sometimes tampering.",
        "الإعدادات تقدر تفتح منافذ أو تغيّر DNS أو FTP أو سلوك الخدمات؛ غالبًا تعديل مشروع وأحيانًا عبث.",
        "Confirm you changed it (or the app did). Re-baseline after an intended edit.",
        "تأكد أنك عدّلته (أو التطبيق). أعد خط الأساس بعد أي تعديل مقصود."
    },
    {
        "PG-009", "code", 2,
        "New ELF with elevated static risk evidence",
        "ELF جديد بمؤشرات خطورة ثابتة مرتفعة",
        "A new ELF outside autoload paths scores 4 or more on the static evidence scale: packed, W^X, high entropy, suspicious imports or strings.",
        "ELF جديد خارج مسار autoload درجة أدلته الثابتة 4 أو أكثر: تغليف، W^X، إنتروبيا عالية، أو استيرادات/نصوص مريبة.",
        "High static evidence does not prove malware, but packed or self-modifying binaries are the usual shape of an implant and deserve manual review.",
        "الأدلة الثابتة لا تثبت الخبث، لكن الملفات المغلّفة أو ذات المقاطع القابلة للتنفيذ والتعديل هي الشكل المعتاد للزرائع وتستحق المراجعة اليدوية.",
        "Open its ELF details (score, W^X, sections, strings), confirm the source, and trust it if it is a tool you installed.",
        "افتح تفاصيله (الدرجة، W^X، المقاطع، النصوص) وتأكد من المصدر؛ وثقه إذا كانت أداة نصبتها أنت."
    },
    {
        "PG-010", "code", 2,
        "Changed ELF with elevated static risk evidence",
        "ELF تغيّر وعليه مؤشرات خطورة ثابتة مرتفعة",
        "An ELF outside autoload paths changed and scores 4 or more on the static evidence scale.",
        "ELF خارج مسار autoload تغيّر ودرجة أدلته الثابتة 4 أو أكثر.",
        "A changed binary with packed or W^X traits can hide new code inside a familiar file.",
        "ملف ثنائي تغيّر وعليه سمات تغليف أو W^X قد يخفي كودًا جديدًا داخل ملف مألوف.",
        "Compare the old and new hashes, confirm the update source, then trust it or quarantine it.",
        "قارن الهاش القديم بالجديد وتأكد من مصدر التحديث، ثم وثقه أو احجره."
    },
    {
        "PG-011", "code", 2,
        "Packed ELF: W^X segment without imports",
        "ELF مغلّف: مقطع قابل للكتابة والتنفيذ بلا استيرادات",
        "An ELF has a writable+executable PT_LOAD segment and no dynamic imports, a typical layout of packed or self-unpacking code.",
        "ملف ELF فيه مقطع PT_LOAD قابل للكتابة والتنفيذ وبلا استيرادات ديناميكية، وهو الشكل المعتاد لكود مغلّف يفك نفسه.",
        "Normal homebrew links against system libraries and does not need writable+executable memory at the same time; this pattern hides the real code.",
        "الهومبري العادي يرتبط بمكتبات النظام ولا يحتاج ذاكرة قابلة للكتابة والتنفيذ معًا؛ هذا النمط يخفي الكود الحقيقي.",
        "Treat it as suspicious unless you know it is a packed tool. Inspect strings and verify the source.",
        "تعامل معه بحذر إلا إذا كنت تعرف أنه أداة مغلّفة. افحص النصوص وتأكد من المصدر."
    },
    {
        "PG-012", "code", 2,
        "ELF references network or download strings",
        "ELF يحتوي نصوص شبكة أو تنزيل",
        "Strings inside an ELF hit network/download tokens (URLs, sockets, download APIs).",
        "نصوص داخل ELF طابقت كلمات شبكة/تنزيل (روابط، sockets، واجهات تنزيل).",
        "Network capability is not bad by itself, but in a new or changed binary it means it can fetch or exfiltrate data.",
        "قدرة الشبكة ليست شرًا بذاتها، لكن وجودها في ملف جديد أو معدّل تعني قدرته على جلب أو تسريب البيانات.",
        "Check whether you expect this binary to use the network and confirm its source.",
        "تأكد إن كنت تتوقع من هذا الملف استخدام الشبكة، وتحقق من مصدره."
    },
    {
        "PG-013", "integrity", 1,
        "Autoload payload removed",
        "بايلود أُزيل من مسار autoload",
        "A file that was in an autoload path at baseline is gone now.",
        "ملف كان في مسار autoload وقت خط الأساس اختفى الآن.",
        "Usually an uninstall or cleanup, but removing a protection payload or replacing it under another name can be part of tampering.",
        "عادةً إزالة أو تنظيف، لكن إزالة بايلود حماية أو استبداله باسم آخر قد يكون عبثًا.",
        "Confirm you removed it; if not, check the autoload list and recent changes.",
        "تأكد أنك أزلته؛ إن لم يكن منك فراجع قائمة الأوتولود والتغييرات الأخيرة."
    },
    {
        "PG-014", "config", 1,
        "Watched config file missing",
        "ملف إعدادات مراقب مفقود",
        "A watched config file existed at baseline and is missing now.",
        "ملف إعدادات كان موجودًا وقت خط الأساس ومفقود الآن.",
        "Deleting a config resets a safety-related service to defaults or disables it.",
        "حذف الإعداد يعيد خدمة مرتبطة بالأمان إلى الافتراضي أو يعطّلها.",
        "Check whether the related app or service was uninstalled or reset intentionally.",
        "تحقق هل أُزيل التطبيق أو الخدمة المرتبطة أو أُعيد ضبطها بقصد."
    },
    {
        "PG-015", "hygiene", 1,
        "Baseline is older than 30 days",
        "خط الأساس أقدم من 30 يومًا",
        "The last trusted baseline snapshot was taken more than 30 days ago.",
        "آخر لقطة أساس موثوقة أُخذت قبل أكثر من 30 يومًا.",
        "Detection only compares against the baseline; an old baseline lets slow tampering blend in and no longer reflects the current install.",
        "الكشف يقارن بخط الأساس فقط؛ قدم اللقطة يخلي العبث البطيء يندس ولا تعكس التثبيت الحالي.",
        "Scan, review the result, then set a new baseline.",
        "افحص وراجع النتيجة ثم ثبّت خط أساس جديدًا."
    },
    {
        "PG-016", "code", 1,
        "ELF extension without ELF content",
        "امتداد ELF بمحتوى ليس ELF",
        "A file with a .elf/.bin extension does not start with the ELF magic.",
        "ملف بامتداد elf/bin لا يبدأ ببصمة ELF.",
        "Renamed data is often harmless, but attackers rename scripts or archives to look like payloads or hide what a file really is.",
        "إعادة التسمية غالبًا غير ضارة، لكن المهاجمين يسمّون سكربتات أو أرشيفات كأنها بايلودات لإخفاء حقيقتها.",
        "Inspect the first bytes (file type) and confirm the source.",
        "افحص أول البايتات (نوع الملف) وتأكد من المصدر."
    },
    {
        "PG-017", "hygiene", 0,
        "No baseline set yet",
        "لا يوجد خط أساس بعد",
        "The guard has no trusted snapshot to compare against; this scan treats every file as new.",
        "لا توجد لدى الحارس لقطة موثوقة للمقارنة؛ هذا الفحص يعتبر كل ملف جديدًا.",
        "Without a baseline there is no tamper detection, and every file lands in the added list.",
        "بدون خط أساس لا يوجد كشف عبث، وكل الملفات تظهر كجديدة.",
        "Review the scan, then set a baseline to snapshot the current state.",
        "راجع الفحص ثم اضغط تعيين لقطة أساس لأخذ بصمة الوضع الحالي."
    }
};

static int is_autoload_list_path(const char *path)
{
    const char *b = strrchr(path ? path : "", '/');

    b = b ? b + 1 : (path ? path : "");
    return strcasecmp(b, "autoload.txt") == 0;
}

/* Per-entry predicate for one rule. List membership supplies the change. */
static int finding_match(int rule, const ref_entry *e)
{
    int               fl = e->flags;
    const guard_file *f = e->f;
    int               added = e->change && strcmp(e->change, "added") == 0;
    int               chg = e->change && strcmp(e->change, "changed") == 0;
    int               rem = e->change && strcmp(e->change, "removed") == 0;
    const char       *path = f && f->path ? f->path : "";

    switch (rule) {
    case FR_KNOWN_BAD:
        return (added || chg) && (fl & GF_KNOWN_BAD);
    case FR_NEW_ELF_AL:
        return added && (fl & GF_ELF) && (fl & GF_AUTOLOAD) &&
               !(fl & GF_KNOWN_GOOD);
    case FR_CHG_ELF_AL:
        return chg && (fl & GF_ELF) && (fl & GF_AUTOLOAD) &&
               !(fl & GF_KNOWN_GOOD);
    case FR_EMBER_BAD:
        return (added || chg) && (fl & GF_ELF) && !(fl & GF_KNOWN_GOOD) &&
               f->has_ember && f->ember_p >= 0.90f;
    case FR_NEW_SCRIPT_AL:
        return added && (fl & GF_SCRIPT) && (fl & GF_AUTOLOAD) &&
               !(fl & GF_KNOWN_GOOD);
    case FR_CHG_SCRIPT_AL:
        return chg && (fl & GF_SCRIPT) && (fl & GF_AUTOLOAD) &&
               !(fl & GF_KNOWN_GOOD);
    case FR_LOAD_LIST:
        return chg && (fl & GF_CONFIG) && is_autoload_list_path(path);
    case FR_OTHER_CONFIG:
        return chg && (fl & GF_CONFIG) && !is_autoload_list_path(path);
    case FR_ELF_RISK_NEW:
        return added && (fl & GF_ELF) && !(fl & GF_AUTOLOAD) &&
               !(fl & GF_KNOWN_GOOD) && (fl & GF_ELF_RISK) && f->ei;
    case FR_ELF_RISK_CHG:
        return chg && (fl & GF_ELF) && !(fl & GF_AUTOLOAD) &&
               !(fl & GF_KNOWN_GOOD) && (fl & GF_ELF_RISK) && f->ei;
    case FR_ELF_WX_NOIMP:
        return (added || chg) && (fl & GF_ELF) && !(fl & GF_AUTOLOAD) &&
               !(fl & GF_KNOWN_GOOD) && f->ei && f->ei->wx &&
               f->ei->imports == 0;
    case FR_ELF_NET:
        return (added || chg) && (fl & GF_ELF) && !(fl & GF_AUTOLOAD) &&
               !(fl & GF_KNOWN_GOOD) && f->ei &&
               (f->ei->cats & GUARD_ELF_CAT_NET);
    case FR_AL_REMOVED:
        return rem && (fl & GF_AUTOLOAD) && (fl & (GF_ELF | GF_SCRIPT));
    case FR_CONFIG_REMOVED:
        return rem && (fl & GF_CONFIG);
    case FR_MASQUERADE:
        return (added || chg) && !f->elf &&
               (has_ext(path, "elf") || has_ext(path, "bin")) &&
               !(fl & GF_KNOWN_GOOD);
    default:
        return 0;
    }
}

/* Append `"findings":[...]` plus `"findings_summary":{...}` to a report. */
static void emit_findings_json(jbuf *out, const rlist *add, const rlist *chg,
                               const rlist *rem, const gate_item *gated,
                               size_t ngated, int has_base, int64_t base_epoch,
                               int64_t now_epoch)
{
    int sevcount[5] = {0, 0, 0, 0, 0};
    int total = 0, first = 1, rule;

    jb_puts(out, ",\"findings\":[");
    for (rule = 0; rule < FR_COUNT; rule++) {
        const finding_def *d = &FINDS[rule];
        const ref_entry   *hits[FIND_MAX_ITEMS];
        int                hit_n = 0, item_n = 0, i;

        memset(hits, 0, sizeof(hits));
        if (rule == FR_NO_BASELINE) {
            if (has_base)
                continue;
            hit_n = 1;
        } else if (rule == FR_BASE_OLD) {
            if (!has_base || base_epoch <= 0 ||
                now_epoch - base_epoch <= FIND_BASELINE_OLD_S)
                continue;
            hit_n = 1;
        } else if (rule == FR_GATE) {
            if (ngated == 0)
                continue;
            hit_n = (int)ngated;
        } else {
            const rlist *lists[3] = {add, chg, rem};
            size_t       k;

            if (!has_base)
                continue;
            for (i = 0; i < 3; i++) {
                for (k = 0; k < lists[i]->n; k++) {
                    if (!finding_match(rule, &lists[i]->v[k]))
                        continue;
                    hit_n++;
                    if (item_n < FIND_MAX_ITEMS)
                        hits[item_n++] = &lists[i]->v[k];
                }
            }
            if (hit_n == 0)
                continue;
        }

        if (!first)
            jb_putc(out, ',');
        first = 0;
        sevcount[d->severity]++;
        total++;

        jb_puts(out, "{\"id\":");
        jb_str(out, d->id);
        jb_puts(out, ",\"severity\":");
        jb_str(out, FIND_SEV_NAME[d->severity]);
        jb_printf(out, ",\"rank\":%d,\"category\":", d->severity);
        jb_str(out, d->category);
        jb_puts(out, ",\"title\":{\"en\":");
        jb_str(out, d->title_en);
        jb_puts(out, ",\"ar\":");
        jb_str(out, d->title_ar);
        jb_puts(out, "},\"what\":{\"en\":");
        jb_str(out, d->what_en);
        jb_puts(out, ",\"ar\":");
        jb_str(out, d->what_ar);
        jb_puts(out, "},\"why\":{\"en\":");
        jb_str(out, d->why_en);
        jb_puts(out, ",\"ar\":");
        jb_str(out, d->why_ar);
        jb_puts(out, "},\"check\":{\"en\":");
        jb_str(out, d->check_en);
        jb_puts(out, ",\"ar\":");
        jb_str(out, d->check_ar);
        jb_printf(out, "},\"count\":%d,\"items\":[", hit_n);

        if (rule == FR_GATE) {
            size_t gi, lim = ngated < FIND_MAX_ITEMS ? ngated : FIND_MAX_ITEMS;

            for (gi = 0; gi < lim; gi++) {
                if (gi)
                    jb_putc(out, ',');
                jb_puts(out, "{\"path\":");
                jb_str(out, gated[gi].path);
                jb_puts(out, ",\"sha256\":");
                jb_str(out, gated[gi].sha);
                jb_puts(out, ",\"change\":\"gated\",\"qid\":");
                jb_str(out, gated[gi].id);
                jb_putc(out, '}');
            }
        } else {
            for (i = 0; i < item_n; i++) {
                if (i)
                    jb_putc(out, ',');
                emit_entry(out, hits[i]);
            }
        }
        jb_puts(out, "]}");
    }
    jb_printf(out, "],\"findings_summary\":{\"critical\":%d,\"high\":%d,"
                   "\"medium\":%d,\"low\":%d,\"info\":%d,\"total\":%d}",
              sevcount[4], sevcount[3], sevcount[2], sevcount[1],
              sevcount[0], total);
}

/* Build report JSON from a finished scan. Caller owns *out (jb_free). */
static void build_report(const guard_list *cur, const guard_list *base,
                         int has_base, const char *base_time,
                         int64_t base_epoch, int64_t now_epoch,
                         int64_t elapsed_ms, uint64_t bytes_hashed,
                         const gate_item *gated, size_t ngated,
                         long counts_out[4], jbuf *out)
{
    rlist  add, chg, rem, susp;
    ruleset bad, good;
    char   time_str[64];
    size_t i, j;
    int    truncated = 0;

    memset(&add, 0, sizeof(add));
    memset(&chg, 0, sizeof(chg));
    memset(&rem, 0, sizeof(rem));
    memset(&susp, 0, sizeof(susp));

    trust_rules_load(&good, &bad);

    if (!has_base) {
        for (i = 0; i < cur->n; i++) {
            int fl = compute_flags(&cur->v[i], &bad, &good);

            rlist_push(&add, &cur->v[i], NULL, fl, "added");
            if (fl & GF_SUSPICIOUS)
                rlist_push(&susp, &cur->v[i], NULL, fl, "added");
        }
    } else {
        i = 0;
        j = 0;
        while (i < cur->n || j < base->n) {
            int c;

            if (j >= base->n)
                c = -1;
            else if (i >= cur->n)
                c = 1;
            else
                c = strcmp(cur->v[i].path, base->v[j].path);

            if (c < 0) {
                int fl = compute_flags(&cur->v[i], &bad, &good);

                rlist_push(&add, &cur->v[i], NULL, fl, "added");
                if (fl & GF_SUSPICIOUS)
                    rlist_push(&susp, &cur->v[i], NULL, fl, "added");
                i++;
            } else if (c > 0) {
                int fl = compute_flags(&base->v[j], &bad, &good);

                rlist_push(&rem, &base->v[j], NULL, fl, "removed");
                j++;
            } else {
                if (file_changed(&cur->v[i], &base->v[j])) {
                    int fl = compute_flags(&cur->v[i], &bad, &good);

                    rlist_push(&chg, &cur->v[i], &base->v[j], fl, "changed");
                    if (fl & GF_SUSPICIOUS)
                        rlist_push(&susp, &cur->v[i], &base->v[j], fl,
                                   "changed");
                }
                i++;
                j++;
            }
        }
    }

    if (susp.n > 1)
        qsort(susp.v, susp.n, sizeof(susp.v[0]), cmp_susp);

    if (add.n > GUARD_REPORT_LIST_MAX || chg.n > GUARD_REPORT_LIST_MAX ||
        rem.n > GUARD_REPORT_LIST_MAX || susp.n > GUARD_REPORT_SUSP_MAX)
        truncated = 1;

    fmt_local(now_epoch, time_str, sizeof(time_str));

    jb_init(out);
    jb_printf(out, "{\"ok\":true,\"version\":\"%s\",\"time\":", GUARD_VERSION);
    jb_str(out, time_str);
    jb_printf(out,
              ",\"time_epoch\":%lld,\"elapsed_ms\":%lld,\"files\":%llu,"
              "\"bytes_hashed\":%llu",
              (long long)now_epoch, (long long)elapsed_ms,
              (unsigned long long)cur->n, (unsigned long long)bytes_hashed);
    jb_puts(out, ",\"roots\":[");
    for (i = 0; i < (size_t)G.nroots; i++) {
        if (i)
            jb_putc(out, ',');
        jb_str(out, G.roots[i]);
    }
    jb_puts(out, "]");
    jb_printf(out, ",\"has_baseline\":%s,\"baseline_time\":",
              has_base ? "true" : "false");
    jb_str(out, base_time ? base_time : "");
    jb_printf(out, ",\"baseline_epoch\":%lld", (long long)base_epoch);
    if (!has_base)
        jb_puts(out, ",\"note\":\"no baseline yet\"");
    jb_printf(out,
              ",\"counts\":{\"added\":%llu,\"changed\":%llu,\"removed\":%llu,"
              "\"suspicious\":%llu,\"files\":%llu}",
              (unsigned long long)add.n, (unsigned long long)chg.n,
              (unsigned long long)rem.n, (unsigned long long)susp.n,
              (unsigned long long)cur->n);
    if (truncated)
        jb_puts(out, ",\"lists_truncated\":true");
    if (ngated > 0) {
        jb_puts(out, ",\"gated\":[");
        for (i = 0; i < ngated; i++) {
            if (i)
                jb_putc(out, ',');
            jb_puts(out, "{\"path\":");
            jb_str(out, gated[i].path);
            jb_puts(out, ",\"sha256\":");
            jb_str(out, gated[i].sha);
            jb_puts(out, ",\"id\":");
            jb_str(out, gated[i].id);
            jb_putc(out, '}');
        }
        jb_putc(out, ']');
    }
    emit_list(out, "suspicious", &susp, GUARD_REPORT_SUSP_MAX);
    emit_list(out, "added", &add, GUARD_REPORT_LIST_MAX);
    emit_list(out, "changed", &chg, GUARD_REPORT_LIST_MAX);
    emit_list(out, "removed", &rem, GUARD_REPORT_LIST_MAX);
    emit_findings_json(out, &add, &chg, &rem, gated, ngated, has_base,
                       base_epoch, now_epoch);
    jb_puts(out, "}\n");

    if (counts_out) {
        counts_out[0] = (long)add.n;
        counts_out[1] = (long)chg.n;
        counts_out[2] = (long)rem.n;
        counts_out[3] = (long)susp.n;
    }
    ruleset_free(&bad);
    ruleset_free(&good);
    rlist_free(&add);
    rlist_free(&chg);
    rlist_free(&rem);
    rlist_free(&susp);
}

/* ---- scan worker ------------------------------------------------------ */

static void *scan_thread(void *arg)
{
    guard_list cur, base;
    int        has_base = 0;
    char       base_time[64] = "";
    int64_t    base_epoch = 0;
    int64_t    start_ms, elapsed;
    int64_t    now_epoch;
    uint64_t   hashed;
    jbuf       rep;
    char       report_path[GUARD_MAX_PATH + 32];
    char       werr[256] = "";
    int        wr = -1;
    size_t     i, ngated = 0;
    int        prev_state_done;
    size_t     files_n;
    long       counts[4] = {0, 0, 0, 0};
    char       origin[16] = "manual";
    int        gate_on = 0;
    gate_item *gated;

    (void)arg;
    memset(&cur, 0, sizeof(cur));
    memset(&base, 0, sizeof(base));
    gated = calloc(64, sizeof(*gated));
    start_ms = mono_ms();

    for (i = 0; i < (size_t)G.nroots; i++)
        walk_dir(G.roots[i], 0, &cur);
    collect_configs(&cur, 0);
    glist_sort(&cur);
    glist_dedupe(&cur);
    guard_log("scan walked: files=%zu bytes_hashed=%llu elapsed_ms=%lld",
              cur.n, (unsigned long long)G.bytes_hashed, (long long)(mono_ms() - start_ms));

    elapsed = mono_ms() - start_ms;
    if (elapsed < 0)
        elapsed = 0;
    now_epoch = (int64_t)time(NULL);

    /* Snapshot baseline + progress counters under the lock. */
    pthread_mutex_lock(&MU);
    has_base = G.has_baseline;
    copy_str(base_time, sizeof(base_time), G.baseline_time);
    base_epoch = G.baseline_epoch;
    gate_on = G.gate_enabled;
    copy_str(origin, sizeof(origin), G.scan_origin);
    if (has_base && glist_copy(&base, &G.baseline) != 0) {
        /* Out of memory: fall back to the no-baseline report path. */
        has_base = 0;
        base_time[0] = '\0';
        base_epoch = 0;
    }
    hashed = G.bytes_hashed;
    pthread_mutex_unlock(&MU);

    /* Optional autoload gate (never on a first run without a baseline). */
    if (gate_on && has_base && gated) {
        ruleset good, bad;

        trust_rules_load(&good, &bad);
        ngated = gate_filter(&cur, &base, has_base, &bad, &good, gated, 64);
        ruleset_free(&good);
        ruleset_free(&bad);
    }

    build_report(&cur, &base, has_base, base_time, base_epoch,
                 now_epoch, elapsed, hashed, gated, ngated, counts, &rep);

    snprintf(report_path, sizeof(report_path), "%s/report.json", G.data_dir);
    if (rep.oom) {
        set_err(werr, sizeof(werr), "out of memory building report");
    } else {
        wr = write_file_atomic(report_path, rep.data, rep.len, werr,
                               sizeof(werr));
    }
    guard_log("scan report: %s (wr=%d, %zu bytes) origin=%s gated=%zu",
              wr == 0 ? "ok" : werr, wr, rep.len, origin, ngated);

    pthread_mutex_lock(&MU);
    G.scanning = 0;
    files_n = cur.n;
    glist_free(&G.last_files);
    G.last_files = cur;            /* take ownership */
    G.has_scan = 1;
    G.last_epoch = now_epoch;
    fmt_local(now_epoch, G.last_time, sizeof(G.last_time));
    G.last_elapsed_ms = elapsed;
    G.last_files_n = cur.n;
    G.last_bytes_hashed = hashed;
    G.files_seen = cur.n;
    G.bytes_hashed = hashed;
    G.current[0] = '\0';

    prev_state_done = (wr == 0);
    if (!prev_state_done) {
        snprintf(G.last_state, sizeof(G.last_state), "error");
        copy_str(G.last_error, sizeof(G.last_error), werr);
    } else {
        snprintf(G.last_state, sizeof(G.last_state), "done");
        G.last_error[0] = '\0';
    }

    free(G.report);
    G.report = NULL;
    G.report_len = 0;
    G.has_report = 0;
    if (!rep.oom && rep.data) {
        G.report = rep.data;
        G.report_len = rep.len;
        G.has_report = 1;
        rep.data = NULL;
    }

    /* Raise a live alert for background scans that found something. */
    if (wr == 0 && ngated > 0) {
        G.alert_seq++;
        G.alert_epoch = now_epoch;
        copy_str(G.alert_kind, sizeof(G.alert_kind), "gate");
        G.alert_count = (int64_t)ngated;
    } else if (wr == 0 &&
               (strcmp(origin, "watch") == 0 || strcmp(origin, "boot") == 0 ||
                strcmp(origin, "sched") == 0) &&
               (counts[3] > 0 || counts[0] > 0 || counts[1] > 0 ||
                counts[2] > 0)) {
        G.alert_seq++;
        G.alert_epoch = now_epoch;
        copy_str(G.alert_kind, sizeof(G.alert_kind),
                 counts[3] > 0 ? "suspicious" : "changes");
        G.alert_count = counts[3] > 0 ? (int64_t)counts[3]
                       : (int64_t)(counts[0] + counts[1] + counts[2]);
    }
    pthread_mutex_unlock(&MU);

    if (wr == 0) {
        history_append(now_epoch, origin, files_n, hashed, elapsed, counts,
                       ngated);
    }

    printf("ps5-guard: scan finished: files=%llu bytes=%llu elapsed_ms=%lld%s%s\n",
           (unsigned long long)files_n, (unsigned long long)hashed,
           (long long)elapsed, wr == 0 ? "" : " error=",
           wr == 0 ? "" : werr);

    free(gated);
    glist_free(&base);
    jb_free(&rep);
    return NULL;
}

/* Caller holds MU. */
static int start_scan_locked(const char *origin, char *err, size_t errsz)
{
    pthread_t tid;
    char      old_state[16];

    if (G.scanning) {
        set_err(err, errsz, "scan in progress");
        return 1;
    }
    if (G.nroots <= 0) {
        set_err(err, errsz, "no roots configured");
        return -1;
    }
    copy_str(old_state, sizeof(old_state), G.last_state);
    copy_str(G.scan_origin, sizeof(G.scan_origin), origin ? origin : "manual");
    G.scanning = 1;
    G.scan_started_ms = mono_ms();
    G.scan_start_epoch = (int64_t)time(NULL);
    G.files_seen = 0;
    G.bytes_hashed = 0;
    G.current[0] = '\0';
    snprintf(G.last_state, sizeof(G.last_state), "running");
    G.last_error[0] = '\0';
    guard_log("scan requested: roots=%d", G.nroots);
    {
        pthread_attr_t attr;
        int            rc;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 2u * 1024u * 1024u);
        rc = pthread_create(&tid, &attr, scan_thread, NULL);
        pthread_attr_destroy(&attr);
        if (rc != 0) {
            G.scanning = 0;
            copy_str(G.last_state, sizeof(G.last_state), old_state);
            set_err(err, errsz, "failed to start scan thread");
            guard_log("scan thread start failed: rc=%d", rc);
            return -1;
        }
    }
    pthread_detach(tid);
    return 0;
}

/* Fast boot gate: before the HTTP server starts, if gate is enabled and a
 * baseline exists, hash only the payload roots (paths containing /payloads)
 * and quarantine new/changed untrusted ELF/script files. Full scans still
 * include every root afterwards. */
static void boot_gate_check(void)
{
    guard_list cur, base;
    ruleset    good, bad;
    gate_item  gated[64];
    size_t     i, n = 0;
    uint64_t   saved_files, saved_bytes;

    if (!G.gate_enabled || !G.has_baseline)
        return;
    memset(&cur, 0, sizeof(cur));
    memset(&base, 0, sizeof(base));
    saved_files = G.files_seen;
    saved_bytes = G.bytes_hashed;
    for (i = 0; i < (size_t)G.nroots; i++)
        if (strstr(G.roots[i], "/payloads"))
            walk_dir(G.roots[i], 0, &cur);
    G.files_seen = saved_files;
    G.bytes_hashed = saved_bytes;
    G.current[0] = '\0';
    if (cur.n == 0)
        return;
    glist_sort(&cur);
    glist_dedupe(&cur);
    if (glist_copy(&base, &G.baseline) != 0) {
        glist_free(&cur);
        return;
    }
    trust_rules_load(&good, &bad);
    n = gate_filter(&cur, &base, 1, &bad, &good, gated, 64);
    ruleset_free(&good);
    ruleset_free(&bad);
    glist_free(&base);
    glist_free(&cur);
    if (n > 0) {
        G.alert_seq++;
        G.alert_epoch = (int64_t)time(NULL);
        copy_str(G.alert_kind, sizeof(G.alert_kind), "gate");
        G.alert_count = (int64_t)n;
        guard_log("boot gate: quarantined %zu untrusted autoload file(s)",
                  n);
    }
}

/* ---- public API ------------------------------------------------------- */

const char *guard_bind_addr(void)        { return G.bind; }
const char *guard_data_dir(void)         { return G.data_dir; }
int         guard_base_port(void)        { return G.port_base; }
int         guard_autoscan_enabled(void) { return G.autoscan_enabled; }
int         guard_autoscan_delay_ms(void){ return G.autoscan_delay_ms; }
const char *guard_api_key(void)          { return G.api_key; }
const char *guard_baseline_hmac(void)    { return G.baseline_hmac; }
const char *guard_session_token(void)    { return G.session_token; }
int         guard_auth_required(void)    { return G.auth_required; }

void guard_set_bound_port(int port)
{
    pthread_mutex_lock(&MU);
    G.port_bound = port;
    pthread_mutex_unlock(&MU);
}

int guard_init(const guard_options *opt)
{
    const char *env;
    char        ini_path[GUARD_MAX_PATH + 32];
    char        rules_dir[GUARD_MAX_PATH + 32];

    memset(&G, 0, sizeof(G));
    G.enabled = 1;
    G.port_base = 5920;
    G.autoscan_enabled = 1;
    G.autoscan_delay_ms = 3000;
    G.auth_required = 1;
    G.watch_enabled = 0;
    G.watch_interval_s = 60;
    G.gate_enabled = 0;
    G.scan_interval_s = 0;
    copy_str(G.bind, sizeof(G.bind), "0.0.0.0");
    copy_str(G.roots_csv, sizeof(G.roots_csv), DEFAULT_ROOTS);
    copy_str(G.config_csv, sizeof(G.config_csv), DEFAULT_CONFIG_PATHS);
    copy_str(G.ports_expected_csv, sizeof(G.ports_expected_csv),
             DEFAULT_PORTS_EXPECTED);
    snprintf(G.last_state, sizeof(G.last_state), "never");

    /* Data directory: arg > GUARD_DATA > default. */
    if (opt && opt->data_dir && *opt->data_dir)
        copy_str(G.data_dir, sizeof(G.data_dir), opt->data_dir);
    else if ((env = getenv("GUARD_DATA")) && *env)
        copy_str(G.data_dir, sizeof(G.data_dir), env);
    else
        copy_str(G.data_dir, sizeof(G.data_dir), GUARD_DEFAULT_DATA);
    if (mkdir_p(G.data_dir) != 0) {
        printf("ps5-guard: cannot create data dir %s: %s\n", G.data_dir,
               strerror(errno));
        return -1;
    }
    /* Optional fixture prefix for host tests: /data/... -> $GUARD_SYSROOT/data/... */
    if ((env = getenv("GUARD_SYSROOT")) && *env) {
        size_t l;

        copy_str(G.sysroot, sizeof(G.sysroot), env);
        l = strlen(G.sysroot);
        while (l > 1 && G.sysroot[l - 1] == '/')
            G.sysroot[--l] = '\0';
    }

    guard_ember_configure(G.data_dir);
    snprintf(ini_path, sizeof(ini_path), "%s/guard.ini", G.data_dir);
    ini_load(ini_path);
    if (G.scan_interval_s > 0)
        G.sched_next_ms = mono_ms() + (int64_t)G.scan_interval_s * 1000;

    /* Port: arg > GUARD_PORT > guard.ini > 5920. */
    if (opt && opt->port > 0) {
        G.port_base = opt->port;
    } else if ((env = getenv("GUARD_PORT")) && atoi(env) > 0 &&
               atoi(env) < 65536) {
        G.port_base = atoi(env);
    }
    /* Roots: arg > GUARD_ROOTS > guard.ini > default. */
    if (opt && opt->roots_csv && *opt->roots_csv)
        copy_str(G.roots_csv, sizeof(G.roots_csv), opt->roots_csv);
    else if ((env = getenv("GUARD_ROOTS")) && *env)
        copy_str(G.roots_csv, sizeof(G.roots_csv), env);
    /* Config paths: arg > GUARD_CONFIG_PATHS > guard.ini > default. */
    if (opt && opt->config_csv)
        copy_str(G.config_csv, sizeof(G.config_csv), opt->config_csv);
    else if ((env = getenv("GUARD_CONFIG_PATHS")) && *env)
        copy_str(G.config_csv, sizeof(G.config_csv), env);
    /* Bind: arg > GUARD_BIND > default. */
    if (opt && opt->bind && *opt->bind)
        copy_str(G.bind, sizeof(G.bind), opt->bind);
    else if ((env = getenv("GUARD_BIND")) && *env)
        copy_str(G.bind, sizeof(G.bind), env);
    /* Auto-scan switch/delay. */
    if (opt && opt->no_autoscan)
        G.autoscan_enabled = 0;
    else if ((env = getenv("GUARD_NO_AUTOSCAN")) && *env && atoi(env) != 0)
        G.autoscan_enabled = 0;
    if (opt && opt->autoscan_delay_ms > 0)
        G.autoscan_delay_ms = opt->autoscan_delay_ms;
    /* Auth switch: --no-auth > GUARD_AUTH=0 > guard.ini auth=. */
    if (opt && opt->no_auth)
        G.no_auth = 1;
    else if ((env = getenv("GUARD_AUTH")) && *env && atoi(env) == 0)
        G.no_auth = 1;
    if (G.no_auth)
        G.auth_required = 0;
    /* Watch interval: arg > GUARD_WATCH_INTERVAL > guard.ini > 60. */
    if (opt && opt->watch_interval_s > 0)
        G.watch_interval_s = opt->watch_interval_s;
    else if ((env = getenv("GUARD_WATCH_INTERVAL")) && atoi(env) > 0)
        G.watch_interval_s = atoi(env);
    if (G.watch_interval_s < 1)
        G.watch_interval_s = 1;

    ini_create_default();
    split_roots();
    split_configs();
    split_ports_expected();

    /* API key: generate once, keep it in guard.ini (never echoed in logs). */
    if (!G.api_key[0]) {
        char kerr[128] = "";

        random_hex(G.api_key, 16);
        if (ini_set_key("api_key", G.api_key, kerr, sizeof(kerr)) != 0)
            printf("ps5-guard: could not persist api_key: %s\n", kerr);
    }
    {
        char src[160];
        char file[GUARD_MAX_PATH + 32];

        snprintf(src, sizeof(src), "ps5-guard-session-v1:%s", G.api_key);
        sha256_buf_hex(src, strlen(src), G.session_token);
        snprintf(file, sizeof(file), "%s/guard.ini", G.data_dir);
        chmod(file, 0600);
        snprintf(file, sizeof(file), "%s/quarantine", G.data_dir);
        mkdir_p(file);
    }

    snprintf(rules_dir, sizeof(rules_dir), "%s/rules", G.data_dir);
    mkdir_p(rules_dir);
    seed_rules_file(rules_dir, "known_good.txt", GUARD_RULES_KNOWN_GOOD,
                    GUARD_RULES_KNOWN_GOOD_len);
    seed_rules_file(rules_dir, "known_bad.txt", GUARD_RULES_KNOWN_BAD,
                    GUARD_RULES_KNOWN_BAD_len);
    seed_rules_file(rules_dir, "known_bad_names.txt",
                    GUARD_RULES_KNOWN_BAD_NAMES,
                    GUARD_RULES_KNOWN_BAD_NAMES_len);
    bad_names_load();

    hmac_key_load();
    baseline_load();
    baseline_hmac_recompute();
    boot_gate_check();
    report_load();

    printf("ps5-guard: data=%s sysroot=%s roots=%d configs=%d enabled=%d "
           "baseline=%s report=%s auth=%s watch=%s gate=%s\n",
           G.data_dir, G.sysroot[0] ? G.sysroot : "(none)", G.nroots,
           G.nconfigs, G.enabled, G.has_baseline ? "yes" : "no",
           G.has_report ? "yes" : "no", G.auth_required ? "on" : "off",
           G.watch_enabled ? "on" : "off", G.gate_enabled ? "on" : "off");
    return 0;
}

int guard_status_json(jbuf *b)
{
    int      running;
    int64_t  elapsed;
    uint64_t files, bytes;
    int64_t  tepoch = 0;
    char     tstr[64] = "";
    const char *state;
    size_t   i;

    pthread_mutex_lock(&MU);
    running = G.scanning;
    if (running) {
        elapsed = mono_ms() - G.scan_started_ms;
        if (elapsed < 0)
            elapsed = 0;
        files = G.files_seen;
        bytes = G.bytes_hashed;
        tepoch = G.scan_start_epoch;
        fmt_local(tepoch, tstr, sizeof(tstr));
        state = "running";
    } else {
        elapsed = G.last_elapsed_ms;
        files = G.last_files_n;
        bytes = G.last_bytes_hashed;
        tepoch = G.last_epoch;
        copy_str(tstr, sizeof(tstr), G.last_time);
        state = G.last_state;
    }

    jb_puts(b, "{\"ok\":true,\"version\":\"");
    jb_esc(b, GUARD_VERSION);
    jb_printf(b, "\",\"enabled\":%s", G.enabled ? "true" : "false");
    jb_printf(b, ",\"enabled_time\":%lld", (long long)G.enabled_time);
    jb_printf(b, ",\"scanning\":%s", running ? "true" : "false");
    jb_printf(b, ",\"has_baseline\":%s", G.has_baseline ? "true" : "false");
    jb_puts(b, ",\"baseline_time\":");
    jb_str(b, G.baseline_time);
    jb_printf(b, ",\"baseline_epoch\":%lld",
              (long long)G.baseline_epoch);
    jb_printf(b, ",\"baseline_files\":%llu",
              (unsigned long long)G.baseline.n);
    jb_printf(b, ",\"can_baseline\":%s",
              (!running && G.has_scan) ? "true" : "false");
    jb_puts(b, ",\"last_scan\":{\"time\":");
    jb_str(b, tstr);
    jb_printf(b, ",\"time_epoch\":%lld,\"elapsed_ms\":%lld,\"files\":%llu,"
                 "\"bytes\":%llu,\"state\":",
              (long long)tepoch, (long long)elapsed,
              (unsigned long long)files, (unsigned long long)bytes);
    jb_str(b, state);
    jb_puts(b, ",\"error\":");
    jb_str(b, running ? "" : G.last_error);
    jb_puts(b, ",\"current\":");
    jb_str(b, running ? G.current : "");
    jb_printf(b, ",\"files_seen\":%llu,\"bytes_hashed\":%llu}",
              (unsigned long long)(running ? G.files_seen : G.last_files_n),
              (unsigned long long)(running ? G.bytes_hashed
                                           : G.last_bytes_hashed));
    jb_printf(b, ",\"port\":%d", G.port_bound > 0 ? G.port_bound
                                                   : G.port_base);
    jb_puts(b, ",\"roots\":[");
    for (i = 0; i < (size_t)G.nroots; i++) {
        if (i)
            jb_putc(b, ',');
        jb_str(b, G.roots[i]);
    }
    jb_putc(b, ']');
    jb_printf(b, ",\"autoscan\":{\"enabled\":%s,\"delay_ms\":%d}",
              G.autoscan_enabled ? "true" : "false", G.autoscan_delay_ms);
    jb_puts(b, ",\"baseline_sha256\":");
    jb_str(b, G.baseline_sha256);
    jb_puts(b, ",\"baseline_hmac\":");
    jb_str(b, G.baseline_hmac);
    jb_puts(b, ",\"baseline_hmac_algo\":\"HMAC-SHA256\"");
    jb_printf(b, ",\"watch\":{\"enabled\":%s,\"interval_s\":%d,"
                 "\"last_check_epoch\":%lld,\"last_result\":",
              G.watch_enabled ? "true" : "false", G.watch_interval_s,
              (long long)G.watch_last_epoch);
    jb_str(b, G.watch_last_result == 1 ? "clean" :
             G.watch_last_result == 2 ? "changed" : "never");
    jb_printf(b, ",\"last_changed\":%lld,\"triggers\":%llu}",
              (long long)G.watch_last_changed,
              (unsigned long long)G.watch_triggers);
    jb_printf(b, ",\"gate\":{\"enabled\":%s}",
              G.gate_enabled ? "true" : "false");
    jb_printf(b, ",\"schedule\":{\"interval_s\":%d,\"last_epoch\":%lld,"
                 "\"runs\":%llu}",
              G.scan_interval_s, (long long)G.sched_last_epoch,
              (unsigned long long)G.sched_runs);
    jb_puts(b, ",\"alert\":{\"seq\":");
    jb_printf(b, "%llu,\"epoch\":%lld,\"kind\":",
              (unsigned long long)G.alert_seq, (long long)G.alert_epoch);
    jb_str(b, G.alert_kind);
    jb_printf(b, ",\"count\":%lld}", (long long)G.alert_count);
    jb_puts(b, "}");
    pthread_mutex_unlock(&MU);
    return b->oom ? -1 : 0;
}

char *guard_report_copy(size_t *len)
{
    char  *copy = NULL;
    size_t l = 0;

    pthread_mutex_lock(&MU);
    if (G.has_report && G.report && G.report_len > 0) {
        copy = malloc(G.report_len + 1);
        if (copy) {
            memcpy(copy, G.report, G.report_len);
            copy[G.report_len] = '\0';
            l = G.report_len;
        }
    }
    pthread_mutex_unlock(&MU);
    if (len)
        *len = l;
    return copy;
}

int guard_start_scan(char *err, size_t errsz)
{
    int rc;

    pthread_mutex_lock(&MU);
    rc = start_scan_locked("manual", err, errsz);
    pthread_mutex_unlock(&MU);
    if (rc == 0)
        printf("ps5-guard: scan started\n");
    return rc;
}

void guard_autoscan_tick(void)
{
    char err[256] = "";
    int  rc;

    pthread_mutex_lock(&MU);
    if (!G.autoscan_enabled || !G.enabled || !G.has_baseline || G.scanning) {
        pthread_mutex_unlock(&MU);
        return;
    }
    rc = start_scan_locked("boot", err, sizeof(err));
    pthread_mutex_unlock(&MU);
    if (rc == 0)
        printf("ps5-guard: auto-scan started (enabled + baseline)\n");
    else
        printf("ps5-guard: auto-scan not started: %s\n", err);
}

int guard_enabled_get(void)
{
    int v;

    pthread_mutex_lock(&MU);
    v = G.enabled;
    pthread_mutex_unlock(&MU);
    return v;
}

int64_t guard_enabled_time(void)
{
    int64_t v;

    pthread_mutex_lock(&MU);
    v = G.enabled_time;
    pthread_mutex_unlock(&MU);
    return v;
}

int guard_set_enabled(int enabled, char *err, size_t errsz)
{
    int64_t when;
    int     rc;

    pthread_mutex_lock(&MU);
    if (G.enabled == (enabled ? 1 : 0)) {
        pthread_mutex_unlock(&MU);
        return 0;
    }
    when = (int64_t)time(NULL);
    rc = ini_save_enabled(enabled ? 1 : 0, when, err, errsz);
    if (rc == 0) {
        G.enabled = enabled ? 1 : 0;
        G.enabled_time = when;
    }
    pthread_mutex_unlock(&MU);
    return rc;
}

int guard_make_baseline(char *time_out, size_t time_sz, int64_t *epoch_out,
                        int *files_out, char *sha_out, size_t sha_sz,
                        char *err, size_t errsz)
{
    jbuf     b;
    char     path[GUARD_MAX_PATH + 32];
    char     tstr[64];
    int64_t  now;
    guard_list copy;
    size_t   i;
    int      rc = -1;
    int      nfiles = 0;

    pthread_mutex_lock(&MU);
    if (!G.has_scan) {
        set_err(err, errsz, "scan first");
        pthread_mutex_unlock(&MU);
        return -1;
    }
    now = (int64_t)time(NULL);
    fmt_local(now, tstr, sizeof(tstr));

    jb_init(&b);
    jb_puts(&b, "{\"time\":");
    jb_str(&b, tstr);
    jb_printf(&b, ",\"time_epoch\":%lld,\"files\":[", (long long)now);
    for (i = 0; i < G.last_files.n; i++) {
        const guard_file *f = &G.last_files.v[i];

        if (i)
            jb_putc(&b, ',');
        jb_puts(&b, "{\"path\":");
        jb_str(&b, f->path ? f->path : "");
        jb_printf(&b, ",\"size\":%llu,\"mtime\":%lld,\"sha256\":",
                  (unsigned long long)f->size, (long long)f->mtime);
        jb_str(&b, f->sha);
        jb_printf(&b, ",\"big\":%d,\"edges\":%d,\"cfg\":%d,\"elf\":%d}",
                  f->big ? 1 : 0, f->edges ? 1 : 0, f->cfg ? 1 : 0,
                  f->elf ? 1 : 0);
    }
    jb_puts(&b, "]}\n");
    if (b.oom) {
        set_err(err, errsz, "out of memory");
        jb_free(&b);
        pthread_mutex_unlock(&MU);
        return -1;
    }

    memset(&copy, 0, sizeof(copy));
    if (glist_copy(&copy, &G.last_files) != 0) {
        set_err(err, errsz, "out of memory");
        jb_free(&b);
        pthread_mutex_unlock(&MU);
        return -1;
    }

    snprintf(path, sizeof(path), "%s/baseline.json", G.data_dir);
    if (write_file_atomic(path, b.data, b.len, err, errsz) != 0) {
        glist_free(&copy);
        jb_free(&b);
        pthread_mutex_unlock(&MU);
        return -1;
    }
    sha256_buf_hex(b.data, b.len, G.baseline_sha256);
    jb_free(&b);

    glist_free(&G.baseline);
    G.baseline = copy;
    G.has_baseline = 1;
    G.baseline_epoch = now;
    copy_str(G.baseline_time, sizeof(G.baseline_time), tstr);
    baseline_hmac_recompute();
    G.watch_last_digest[0] = '\0';

    if (time_out && time_sz)
        copy_str(time_out, time_sz, tstr);
    if (sha_out && sha_sz)
        copy_str(sha_out, sha_sz, G.baseline_sha256);
    if (epoch_out)
        *epoch_out = now;
    nfiles = (int)G.last_files.n;
    if (files_out)
        *files_out = nfiles;
    rc = 0;
    pthread_mutex_unlock(&MU);
    if (rc == 0)
        printf("ps5-guard: baseline set: files=%d\n", nfiles);
    return rc;
}

/* ---- watch mode ------------------------------------------------------- */

static int is_current_config_path(const char *full)
{
    int i;

    for (i = 0; i < G.nconfigs; i++) {
        char p[GUARD_MAX_PATH];

        sysroot_path(p, sizeof(p), G.configs[i]);
        if (strcmp(p, full) == 0)
            return 1;
    }
    return 0;
}

void guard_watch_tick(void)
{
    int        enabled, interval, has_base, scanning;
    int64_t    last_ms, now_ms, now_epoch;
    guard_list meta;
    int64_t    changed = 0;
    char       err[128] = "";
    char       mdigest[65] = "";
    int        started = -1;

    pthread_mutex_lock(&MU);
    enabled = G.watch_enabled && G.enabled;
    interval = G.watch_interval_s;
    has_base = G.has_baseline;
    scanning = G.scanning;
    last_ms = G.watch_last_ms;
    pthread_mutex_unlock(&MU);
    if (!enabled || !has_base || scanning)
        return;
    now_ms = mono_ms();
    if (last_ms > 0 && now_ms - last_ms < (int64_t)interval * 1000)
        return;

    memset(&meta, 0, sizeof(meta));
    {
        size_t i;

        for (i = 0; i < (size_t)G.nroots; i++)
            walk_dir_meta(G.roots[i], 0, &meta);
    }
    collect_configs(&meta, 1);
    glist_sort(&meta);
    glist_dedupe(&meta);
    list_meta_digest(&meta, mdigest);
    now_epoch = (int64_t)time(NULL);

    pthread_mutex_lock(&MU);
    if (!G.watch_enabled || !G.enabled || !G.has_baseline || G.scanning) {
        pthread_mutex_unlock(&MU);
        glist_free(&meta);
        return;
    }
    G.watch_last_ms = now_ms;
    G.watch_last_epoch = now_epoch;
    G.watch_last_result = 1;
    G.watch_last_changed = 0;
    {
        size_t i = 0, j = 0;

        while (i < meta.n || j < G.baseline.n) {
            int c;

            if (j >= G.baseline.n)
                c = -1;
            else if (i >= meta.n)
                c = 1;
            else
                c = strcmp(meta.v[i].path, G.baseline.v[j].path);

            if (c < 0) {
                changed++;
                i++;
            } else if (c > 0) {
                const guard_file *b = &G.baseline.v[j];

                if (!b->cfg || is_current_config_path(b->path))
                    changed++;
                j++;
            } else {
                if (meta.v[i].size != G.baseline.v[j].size ||
                    meta.v[i].mtime != G.baseline.v[j].mtime)
                    changed++;
                i++;
                j++;
            }
        }
    }
    if (changed == 0) {
        G.watch_last_result = 1;
        G.watch_last_changed = 0;
        copy_str(G.watch_last_digest, sizeof(G.watch_last_digest), mdigest);
    } else if (strcmp(mdigest, G.watch_last_digest) == 0) {
        /* Same tree as the last triggered scan: do not scan in a loop. */
        G.watch_last_result = 2;
        G.watch_last_changed = changed;
    } else {
        G.watch_last_result = 2;
        G.watch_last_changed = changed;
        G.watch_triggers++;
        copy_str(G.watch_last_digest, sizeof(G.watch_last_digest), mdigest);
        guard_log("watch: %lld change(s) detected; requesting scan",
                  (long long)changed);
        if (!G.scanning) {
            started = start_scan_locked("watch", err, sizeof(err));
            if (started != 0)
                guard_log("watch: scan not started: %s", err);
        }
    }
    pthread_mutex_unlock(&MU);
    glist_free(&meta);
}

/* ---- scheduled scans -------------------------------------------------- */

void guard_schedule_tick(void)
{
    char err[128] = "";
    int  rc = -1;

    pthread_mutex_lock(&MU);
    if (G.scan_interval_s <= 0 || !G.enabled || !G.has_baseline ||
        G.scanning) {
        pthread_mutex_unlock(&MU);
        return;
    }
    if (G.sched_next_ms <= 0) {
        G.sched_next_ms = mono_ms() + (int64_t)G.scan_interval_s * 1000;
        pthread_mutex_unlock(&MU);
        return;
    }
    if (mono_ms() < G.sched_next_ms) {
        pthread_mutex_unlock(&MU);
        return;
    }
    rc = start_scan_locked("sched", err, sizeof(err));
    G.sched_next_ms = mono_ms() + (int64_t)G.scan_interval_s * 1000;
    if (rc == 0) {
        G.sched_last_epoch = (int64_t)time(NULL);
        G.sched_runs++;
    }
    pthread_mutex_unlock(&MU);
    if (rc == 0)
        printf("ps5-guard: scheduled scan started\n");
    else
        guard_log("sched: scan not started: %s", err);
}

int guard_set_schedule(int interval_s, char *err, size_t errsz)
{
    char val[24];
    int  rc;

    if (interval_s < 0 || interval_s > 604800) {
        set_err(err, errsz, "interval out of range (0..604800)");
        return -1;
    }
    snprintf(val, sizeof(val), "%d", interval_s);
    pthread_mutex_lock(&MU);
    rc = ini_set_key("scan_interval", val, err, errsz);
    if (rc == 0) {
        G.scan_interval_s = interval_s;
        G.sched_next_ms = interval_s > 0
            ? mono_ms() + (int64_t)interval_s * 1000 : 0;
    }
    pthread_mutex_unlock(&MU);
    if (rc == 0)
        printf("ps5-guard: scan_interval=%d\n", interval_s);
    return rc;
}

/* ---- watch / gate toggles --------------------------------------------- */

int guard_set_watch(int enabled, char *err, size_t errsz)
{
    int rc = 0;

    pthread_mutex_lock(&MU);
    if (G.watch_enabled != (enabled ? 1 : 0)) {
        rc = ini_set_key("watch", enabled ? "1" : "0", err, errsz);
        if (rc == 0) {
            G.watch_enabled = enabled ? 1 : 0;
            G.watch_last_ms = 0;
            G.watch_last_result = 0;
            G.watch_last_changed = 0;
            G.watch_last_digest[0] = '\0';
        }
    }
    pthread_mutex_unlock(&MU);
    if (rc == 0)
        printf("ps5-guard: watch %s\n", enabled ? "on" : "off");
    return rc;
}

int guard_set_gate(int enabled, char *err, size_t errsz)
{
    int rc = 0;

    pthread_mutex_lock(&MU);
    if (G.gate_enabled != (enabled ? 1 : 0)) {
        rc = ini_set_key("gate", enabled ? "1" : "0", err, errsz);
        if (rc == 0)
            G.gate_enabled = enabled ? 1 : 0;
    }
    pthread_mutex_unlock(&MU);
    if (rc == 0)
        printf("ps5-guard: gate %s\n", enabled ? "on" : "off");
    return rc;
}

/* ---- quarantine ------------------------------------------------------- */

static int q_id_ok(const char *id)
{
    size_t i, n;

    if (!id || !(n = strlen(id)) || n > 96)
        return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)id[i];

        if (!(isalnum(c) || c == '-' || c == '_' || c == '.'))
            return 0;
    }
    if (strstr(id, ".."))
        return 0;
    return 1;
}

static int path_under_roots(const char *path)
{
    int i;

    for (i = 0; i < G.nroots; i++) {
        size_t rl = strlen(G.roots[i]);

        if (rl && strncmp(path, G.roots[i], rl) == 0 &&
            (path[rl] == '/' || path[rl] == '\0'))
            return 1;
    }
    return 0;
}

static int copy_file_bytes(const char *src, const char *dst)
{
    int     in = -1, out = -1;
    char   *buf = NULL;
    ssize_t n;
    int     ok = 0;

    in = open(src, O_RDONLY | O_NOFOLLOW);
    if (in < 0)
        goto done;
    out = open(dst, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (out < 0)
        goto done;
    buf = malloc(64 * 1024);
    if (!buf)
        goto done;
    while ((n = read(in, buf, 64 * 1024)) > 0) {
        ssize_t off = 0;

        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));

            if (w <= 0) {
                if (w < 0 && errno == EINTR)
                    continue;
                goto done;
            }
            off += w;
        }
    }
    if (n < 0)
        goto done;
    fsync(out);
    ok = 1;
done:
    free(buf);
    if (in >= 0) close(in);
    if (out >= 0) close(out);
    if (!ok) unlink(dst);
    return ok ? 0 : -1;
}

/* rename(), falling back to copy+unlink when crossing filesystems. */
static int move_file_any(const char *src, const char *dst)
{
    if (rename(src, dst) == 0)
        return 0;
    if (errno != EXDEV)
        return -1;
    if (copy_file_bytes(src, dst) != 0)
        return -1;
    if (unlink(src) != 0)
        return -1;
    return 0;
}

static int json_get_string(const char *buf, size_t len, const char *wanted,
                           char *out, size_t outsz)
{
    jscan s = { buf, buf + len };
    char  key[64];

    out[0] = '\0';
    if (js_expect(&s, '{') != 0)
        return -1;
    for (;;) {
        js_ws(&s);
        if (s.p < s.end && *s.p == '}') {
            s.p++;
            break;
        }
        if (js_string(&s, key, sizeof(key)) != 0 || js_expect(&s, ':') != 0)
            return -1;
        if (strcmp(key, wanted) == 0)
            return js_string(&s, out, outsz);
        if (js_skip_value(&s) != 0)
            return -1;
        js_ws(&s);
        if (s.p < s.end && *s.p == ',') {
            s.p++;
            continue;
        }
        if (s.p < s.end && *s.p == '}') {
            s.p++;
            break;
        }
        return -1;
    }
    return -1;
}

static int quarantine_move_internal(const char *path, const char *reason,
                                    const char *sha_hint, char *id_out,
                                    size_t idsz, char *err, size_t errsz)
{
    char        qroot[GUARD_MAX_PATH + 32], qdir[GUARD_MAX_PATH + 128];
    char        qfile[GUARD_MAX_PATH + 160], mfile[GUARD_MAX_PATH + 160];
    char        id[64], tstr[64];
    struct stat st;
    int64_t     now;
    uint64_t    seq;
    size_t      i;
    jbuf        m;
    char        sha[65] = "";

    if (!path || !*path) {
        set_err(err, errsz, "missing path");
        return -1;
    }
    if (!path_under_roots(path)) {
        set_err(err, errsz, "path is outside the scan roots");
        return -1;
    }
    if (lstat(path, &st) != 0 || S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
        set_err(err, errsz, "not a regular file");
        return -1;
    }
    snprintf(qroot, sizeof(qroot), "%s/quarantine", G.data_dir);
    mkdir_p(qroot);
    now = (int64_t)time(NULL);

    /* id = <epoch>-<seq>, unique in the quarantine dir */
    for (i = 0; i < 1000; i++) {
        pthread_mutex_lock(&MU);
        seq = ++G.q_seq;
        pthread_mutex_unlock(&MU);
        snprintf(id, sizeof(id), "%lld-%llu", (long long)now,
                 (unsigned long long)seq);
        snprintf(qdir, sizeof(qdir), "%s/%s", qroot, id);
        if (access(qdir, F_OK) != 0)
            break;
        id[0] = '\0';
    }
    if (!id[0]) {
        set_err(err, errsz, "could not allocate a quarantine id");
        return -1;
    }
    if (mkdir(qdir, 0700) != 0) {
        set_err(err, errsz, "cannot create quarantine entry");
        return -1;
    }
    snprintf(qfile, sizeof(qfile), "%s/file", qdir);
    if (move_file_any(path, qfile) != 0) {
        char e[128];

        snprintf(e, sizeof(e), "move failed: %s", strerror(errno));
        set_err(err, errsz, e);
        rmdir(qdir);
        return -1;
    }
    /* Fingerprint the quarantined file (works for big files too). */
    {
        int      fd = open(qfile, O_RDONLY | O_NOFOLLOW);
        uint64_t sz = (uint64_t)(st.st_size > 0 ? st.st_size : 0);

        if (fd >= 0) {
            hash_fd(fd, sz, sha, NULL, NULL, NULL, NULL);
            close(fd);
        }
    }
    if (!sha[0] && sha_hint)
        copy_str(sha, sizeof(sha), sha_hint);
    fmt_local(now, tstr, sizeof(tstr));
    jb_init(&m);
    jb_puts(&m, "{\"id\":");
    jb_str(&m, id);
    jb_puts(&m, ",\"path\":");
    jb_str(&m, path);
    jb_puts(&m, ",\"name\":");
    jb_str(&m, strrchr(path, '/') ? strrchr(path, '/') + 1 : path);
    jb_printf(&m, ",\"size\":%llu", (unsigned long long)st.st_size);
    jb_puts(&m, ",\"sha256\":");
    jb_str(&m, sha);
    jb_puts(&m, ",\"reason\":");
    jb_str(&m, reason ? reason : "manual");
    jb_puts(&m, ",\"time\":");
    jb_str(&m, tstr);
    jb_printf(&m, ",\"time_epoch\":%lld}", (long long)now);
    snprintf(mfile, sizeof(mfile), "%s/meta.json", qdir);
    if (m.oom || write_file_atomic(mfile, m.data, m.len, err, errsz) != 0) {
        jb_free(&m);
        move_file_any(qfile, path);
        rmdir(qdir);
        if (m.oom)
            set_err(err, errsz, "out of memory");
        return -1;
    }
    jb_free(&m);
    guard_log("quarantine: %s -> %s (%s)", path, id, reason ? reason : "manual");
    if (id_out && idsz)
        copy_str(id_out, idsz, id);
    return 0;
}

int guard_quarantine_move(const char *path, const char *reason, char *err,
                          size_t errsz)
{
    return quarantine_move_internal(path, reason ? reason : "manual", NULL,
                                    NULL, 0, err, errsz);
}

static int q_item_cmp(const void *a, const void *b)
{
    const char *const *x = a, *const *y = b;

    return strcmp(*y, *x);   /* descending id (epoch first) */
}

int guard_quarantine_json(jbuf *b)
{
    char          qroot[GUARD_MAX_PATH + 32];
    DIR          *d;
    struct dirent *de;
    char        **metas = NULL;
    size_t        n = 0, cap = 0, i;
    int           first = 1;

    snprintf(qroot, sizeof(qroot), "%s/quarantine", G.data_dir);
    d = opendir(qroot);
    jb_puts(b, "{\"ok\":true,\"items\":[");
    if (d) {
        while ((de = readdir(d)) != NULL) {
            char  mfile[GUARD_MAX_PATH + 400];
            char *raw;
            size_t len = 0;

            if (!q_id_ok(de->d_name))
                continue;
            snprintf(mfile, sizeof(mfile), "%s/%s/meta.json", qroot,
                     de->d_name);
            raw = read_file_all(mfile, 64u * 1024u, &len);
            if (!raw)
                continue;
            if (n == cap) {
                size_t nc = cap ? cap * 2 : 8;
                char **nv = realloc(metas, nc * sizeof(*nv));

                if (!nv) {
                    free(raw);
                    break;
                }
                metas = nv;
                cap = nc;
            }
            metas[n++] = raw;
        }
        closedir(d);
    }
    if (n > 1)
        qsort(metas, n, sizeof(metas[0]), q_item_cmp);
    for (i = 0; i < n; i++) {
        if (!first)
            jb_putc(b, ',');
        first = 0;
        jb_puts(b, metas[i]);
        free(metas[i]);
    }
    free(metas);
    jb_printf(b, "],\"count\":%zu}", n);
    return b->oom ? -1 : 0;
}

static int q_load_meta(const char *id, char *path_out, size_t pathsz,
                       char *err, size_t errsz)
{
    char   mfile[GUARD_MAX_PATH + 160];
    char  *raw;
    size_t len = 0;
    int    rc = -1;

    snprintf(mfile, sizeof(mfile), "%s/quarantine/%s/meta.json", G.data_dir,
             id);
    raw = read_file_all(mfile, 64u * 1024u, &len);
    if (!raw) {
        set_err(err, errsz, "quarantine entry not found");
        return -1;
    }
    if (json_get_string(raw, len, "path", path_out, pathsz) == 0)
        rc = 0;
    else
        set_err(err, errsz, "quarantine metadata is corrupt");
    free(raw);
    return rc;
}

int guard_quarantine_restore(const char *id, char *err, size_t errsz)
{
    char        path[GUARD_MAX_PATH], qdir[GUARD_MAX_PATH + 128];
    char        qfile[GUARD_MAX_PATH + 160], mfile[GUARD_MAX_PATH + 160];
    char        parent[GUARD_MAX_PATH];
    struct stat st;
    char       *slash;

    if (!q_id_ok(id)) {
        set_err(err, errsz, "invalid quarantine id");
        return -1;
    }
    if (q_load_meta(id, path, sizeof(path), err, errsz) != 0)
        return -1;
    if (!path_under_roots(path)) {
        set_err(err, errsz, "path is outside the scan roots");
        return -1;
    }
    snprintf(qdir, sizeof(qdir), "%s/quarantine/%s", G.data_dir, id);
    snprintf(qfile, sizeof(qfile), "%s/file", qdir);
    snprintf(mfile, sizeof(mfile), "%s/meta.json", qdir);
    if (lstat(qfile, &st) != 0) {
        set_err(err, errsz, "quarantined file is missing");
        return -1;
    }
    if (lstat(path, &st) == 0) {
        set_err(err, errsz, "target already exists");
        return -1;
    }
    copy_str(parent, sizeof(parent), path);
    slash = strrchr(parent, '/');
    if (slash) {
        *slash = '\0';
        if (parent[0])
            mkdir_p(parent);
    }
    if (move_file_any(qfile, path) != 0) {
        set_err(err, errsz, "could not restore the file");
        return -1;
    }
    unlink(mfile);
    rmdir(qdir);
    guard_log("quarantine restore: %s -> %s", id, path);
    return 0;
}

int guard_quarantine_delete(const char *id, char *err, size_t errsz)
{
    char qdir[GUARD_MAX_PATH + 128], qfile[GUARD_MAX_PATH + 160];
    char mfile[GUARD_MAX_PATH + 160];

    if (!q_id_ok(id)) {
        set_err(err, errsz, "invalid quarantine id");
        return -1;
    }
    snprintf(qdir, sizeof(qdir), "%s/quarantine/%s", G.data_dir, id);
    snprintf(qfile, sizeof(qfile), "%s/file", qdir);
    snprintf(mfile, sizeof(mfile), "%s/meta.json", qdir);
    if (access(qdir, F_OK) != 0) {
        set_err(err, errsz, "quarantine entry not found");
        return -1;
    }
    unlink(qfile);
    unlink(mfile);
    if (rmdir(qdir) != 0) {
        set_err(err, errsz, "could not remove the quarantine entry");
        return -1;
    }
    guard_log("quarantine delete: %s", id);
    return 0;
}

/* ---- localhost port probe --------------------------------------------- */

static int probe_port(int port)
{
    struct sockaddr_in sa;
    struct timeval     tv;
    fd_set             wfds;
    int                fd, flags, rc, soerr = 0;
    socklen_t          sl = sizeof(soerr);

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return 0;
    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc == 0) {
        close(fd);
        return 1;
    }
    if (errno != EINPROGRESS) {
        close(fd);
        return 0;
    }
    FD_ZERO(&wfds);
    FD_SET(fd, &wfds);
    tv.tv_sec = 0;
    tv.tv_usec = 60000;
    rc = select(fd + 1, NULL, &wfds, NULL, &tv);
    if (rc > 0 && FD_ISSET(fd, &wfds) &&
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr == 0) {
        close(fd);
        return 1;
    }
    close(fd);
    return 0;
}

static int port_expected(int port, const int *exp, int nexp, int own)
{
    int i;

    if (port == own)
        return 1;
    for (i = 0; i < nexp; i++)
        if (exp[i] == port)
            return 1;
    return 0;
}

int guard_ports_json(jbuf *b)
{
    static const int base_ports[] = {
        21, 22, 23, 25, 53, 80, 443, 445, 631, 744, 1337, 2121, 3000, 3232,
        5000, 5900, 7860, 7861, 8000, 8443, 8888, 8890, 9000, 10000, 10101
    };
    int      ports[160], uniq[160], nports = 0, nuniq = 0, i, j, own;
    int      opened[160], nopen = 0;
    int      exp[64], nexp;
    char     tstr[64];
    int64_t  now = (int64_t)time(NULL);
    int      first = 1, firstu = 1;

    pthread_mutex_lock(&MU);
    own = G.port_bound > 0 ? G.port_bound : G.port_base;
    nexp = G.nports_expected;
    if (nexp > 64)
        nexp = 64;
    memcpy(exp, G.ports_expected, (size_t)nexp * sizeof(exp[0]));
    pthread_mutex_unlock(&MU);

    for (i = 0; i < (int)(sizeof(base_ports) / sizeof(base_ports[0])); i++)
        ports[nports++] = base_ports[i];
    for (i = 5920; i <= 5929 && nports < 150; i++)
        ports[nports++] = i;
    for (i = 8080; i <= 8095 && nports < 155; i++)
        ports[nports++] = i;
    for (i = 9020; i <= 9029 && nports < 160; i++)
        ports[nports++] = i;
    ports[nports++] = own;

    for (i = 0; i < nports; i++) {
        int dup = 0;

        for (j = 0; j < nuniq; j++)
            if (uniq[j] == ports[i]) {
                dup = 1;
                break;
            }
        if (dup)
            continue;
        uniq[nuniq++] = ports[i];
        if (probe_port(ports[i]) && nopen < 160)
            opened[nopen++] = ports[i];
    }

    fmt_local(now, tstr, sizeof(tstr));
    jb_puts(b, "{\"ok\":true,\"time\":");
    jb_str(b, tstr);
    jb_printf(b, ",\"own_port\":%d,\"expected_ports\":[", own);
    for (i = 0; i < nexp; i++) {
        if (i)
            jb_putc(b, ',');
        jb_printf(b, "%d", exp[i]);
    }
    jb_puts(b, "],\"open\":[");
    for (i = 0; i < nopen; i++) {
        if (!first)
            jb_putc(b, ',');
        first = 0;
        jb_printf(b, "{\"port\":%d,\"expected\":%s}", opened[i],
                  port_expected(opened[i], exp, nexp, own) ? "true" : "false");
    }
    jb_puts(b, "],\"unexpected\":[");
    for (i = 0; i < nopen; i++) {
        if (port_expected(opened[i], exp, nexp, own))
            continue;
        if (!firstu)
            jb_putc(b, ',');
        firstu = 0;
        jb_printf(b, "%d", opened[i]);
    }
    jb_printf(b, "],\"scanned\":%d}", nuniq);
    return b->oom ? -1 : 0;
}
