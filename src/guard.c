/* guard.c - PS5 Guard v0.2 core.
 *
 * Read-only scanner + snapshot/diff:
 *   - walks configured roots (opendir/readdir/lstat, never follows symlinks)
 *   - SHA-256 for files <= 128 MiB, marks larger ones "big"
 *   - diffs against baseline.json (path key; changed if size/mtime/sha differ)
 *   - flags added/changed entries (elf, script, autoload-path, known-bad/good)
 *   - writes report.json and keeps the latest report in memory
 *
 * v0.2 adds: first-run seed of rules/known_good.txt + known_bad.txt from
 * embedded rule text (never overwriting user edits), the autoload audit
 * (pldmgr / OnionHEN / etaHEN) and trust-list status/reload endpoints.
 *
 * The only files ever written are inside the data directory:
 *   guard.ini, baseline.json, report.json, rules/ text files, and .tmp
 *   rename siblings.
 */
#define _GNU_SOURCE
#include "guard.h"
#include "sha256.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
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
#define GUARD_MAX_HASH_BYTES   (128ULL * 1024ULL * 1024ULL)
#define GUARD_REPORT_LIST_MAX  2000
#define GUARD_REPORT_SUSP_MAX  1000
#define GUARD_MAX_RULES        200000
#define GUARD_RULES_LINE       (256 * 1024)   /* max bytes per rules file */
#define GUARD_BASELINE_MAX     (64u * 1024u * 1024u)
#define GUARD_INI_MAX          (256u * 1024u)
#define GUARD_AUTOLOAD_MAX     (1024u * 1024u)

#define DEFAULT_ROOTS "/data/homebrew,/data/OnionHEN/payloads,/data/etaHEN/payloads,/data/pldmgr/payloads"

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

/* Flag bits. */
#define GF_ELF         0x01
#define GF_SCRIPT      0x02
#define GF_AUTOLOAD    0x04
#define GF_KNOWN_BAD   0x08
#define GF_KNOWN_GOOD  0x10
#define GF_SUSPICIOUS  (GF_ELF | GF_SCRIPT | GF_AUTOLOAD | GF_KNOWN_BAD)

/* Rule seeds embedded by the Makefile (xxd -i over the rules/ text files). */
extern unsigned char GUARD_RULES_KNOWN_GOOD[];
extern unsigned int  GUARD_RULES_KNOWN_GOOD_len;
extern unsigned char GUARD_RULES_KNOWN_BAD[];
extern unsigned int  GUARD_RULES_KNOWN_BAD_len;

typedef struct {
    char    *path;
    uint64_t size;
    int64_t  mtime;
    char     sha[65];      /* "" when big */
    int      big;
    int      elf;          /* content starts with 0x7f ELF */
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
    char     bind[64];
    int      autoscan_enabled;
    int      autoscan_delay_ms;
    int64_t  enabled_time;

    guard_list baseline;
    int        has_baseline;
    char       baseline_time[64];
    int64_t    baseline_epoch;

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
    for (i = 0; i < l->n; i++)
        free(l->v[i].path);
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
        }
    }
    fclose(f);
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
    char  body[GUARD_MAX_PATH + 128];
    char  err[256];
    int   n;

    snprintf(path, sizeof(path), "%s/guard.ini", G.data_dir);
    if (access(path, F_OK) == 0)
        return;
    n = snprintf(body, sizeof(body), "enabled=%d\nport=%d\nroots=%s\n",
                 G.enabled, G.port_base, G.roots_csv);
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
    if (baseline_parse(buf, len, &list, tstr, sizeof(tstr), &ep) != 0) {
        printf("ps5-guard: baseline.json is corrupt; ignoring it\n");
        glist_free(&list);
        free(buf);
        return;
    }
    free(buf);
    glist_sort(&list);
    G.baseline = list;
    G.has_baseline = 1;
    G.baseline_epoch = ep;
    copy_str(G.baseline_time, sizeof(G.baseline_time), tstr);
    if (!G.baseline_time[0] && ep > 0)
        fmt_local(ep, G.baseline_time, sizeof(G.baseline_time));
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

static void rules_load(ruleset *r, const char *path)
{
    FILE *f;
    char  line[512];
    size_t i;

    memset(r, 0, sizeof(*r));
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
    if (f->sha[0]) {
        if (ruleset_has(bad, f->sha))
            fl |= GF_KNOWN_BAD;
        if (ruleset_has(good, f->sha))
            fl |= GF_KNOWN_GOOD;
    }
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
    EMIT_FLAG(GF_KNOWN_BAD, "known-bad");
    EMIT_FLAG(GF_KNOWN_GOOD, "known-good");
#undef EMIT_FLAG
    jb_putc(b, ']');
}

/* ---- autoload audit --------------------------------------------------- */

typedef struct {
    char    *name;
    uint64_t size;
    char     sha[65];
    int      elf;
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
                        const char *sha, int elf, int flags)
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
    l->v[l->n].flags = flags;
    l->n++;
    return 0;
}

/* Hash a regular file (<= 128 MiB, magic always read). sha "" when bigger.
 * Returns 0 when the file could be read. */
static int hash_meta(const char *path, uint64_t size, char sha[65],
                     int *is_elf)
{
    int        fd;
    uint8_t    magic[4];
    size_t     mlen = 0;
    sha256_ctx ctx;
    uint8_t    h[32];
    ssize_t    n;
    int        err = 0;

    if (sha)
        sha[0] = '\0';
    if (is_elf)
        *is_elf = 0;
    fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    if (size > GUARD_MAX_HASH_BYTES) {
        n = read(fd, magic, sizeof(magic));
        close(fd);
        if (n == 4 && magic[0] == 0x7f && magic[1] == 'E' &&
            magic[2] == 'L' && magic[3] == 'F' && is_elf)
            *is_elf = 1;
        return 0;
    }
    pthread_mutex_lock(&HASH_MU);
    sha256_init(&ctx);
    while ((n = read(fd, HASH_BUF, sizeof(HASH_BUF))) > 0) {
        if (mlen < 4) {
            size_t take = (size_t)n < 4 - mlen ? (size_t)n : 4 - mlen;

            memcpy(magic + mlen, HASH_BUF, take);
            mlen += take;
        }
        sha256_update(&ctx, HASH_BUF, (size_t)n);
    }
    if (n < 0)
        err = 1;
    pthread_mutex_unlock(&HASH_MU);
    close(fd);
    if (err)
        return -1;
    sha256_final(&ctx, h);
    if (sha)
        sha256_hex(h, sha);
    if (is_elf && mlen == 4 && magic[0] == 0x7f && magic[1] == 'E' &&
        magic[2] == 'L' && magic[3] == 'F')
        *is_elf = 1;
    return 0;
}

static int al_rules_flags(const ruleset *bad, const ruleset *good,
                          const char *sha)
{
    int fl = 0;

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
            int      elf = 0;

            if (hash_meta(full, size, sha, &elf) != 0)
                continue;
            if (!elf && (has_ext(name, "elf") || has_ext(name, "bin")))
                elf = 1;
            al_list_push(out, name, size, sha, elf,
                         al_rules_flags(bad, good, sha));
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
    jb_printf(b, ",\"elf\":%s,\"flags\":", f->elf ? "true" : "false");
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

    snprintf(pbad, sizeof(pbad), "%s/rules/known_bad.txt", G.data_dir);
    snprintf(pgood, sizeof(pgood), "%s/rules/known_good.txt", G.data_dir);
    rules_load(&bad, pbad);
    rules_load(&good, pgood);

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

/* ---- trust lists status ----------------------------------------------- */

int guard_rules_json(jbuf *b)
{
    char     pgood[GUARD_MAX_PATH + 48];
    char     pbad[GUARD_MAX_PATH + 48];
    char     ug[64] = "", ub[64] = "", uu[64] = "";
    ruleset  good, bad;
    struct stat sg, sb;
    int      hg, hb;
    int64_t  tg = 0, tb = 0, tu;

    snprintf(pgood, sizeof(pgood), "%s/rules/known_good.txt", G.data_dir);
    snprintf(pbad, sizeof(pbad), "%s/rules/known_bad.txt", G.data_dir);
    rules_load(&good, pgood);
    rules_load(&bad, pbad);

    hg = stat(pgood, &sg) == 0;
    hb = stat(pbad, &sb) == 0;
    if (hg) {
        tg = (int64_t)sg.st_mtime;
        fmt_local(tg, ug, sizeof(ug));
    }
    if (hb) {
        tb = (int64_t)sb.st_mtime;
        fmt_local(tb, ub, sizeof(ub));
    }
    tu = tg > tb ? tg : tb;
    if (tu > 0)
        fmt_local(tu, uu, sizeof(uu));

    jb_puts(b, "{\"ok\":true");
    jb_printf(b, ",\"known_good\":%zu,\"known_bad\":%zu",
              good.n, bad.n);
    jb_puts(b, ",\"updated\":");
    jb_str(b, uu);
    jb_printf(b, ",\"updated_epoch\":%lld", (long long)tu);
    jb_puts(b, ",\"paths\":{\"known_good\":");
    jb_str(b, pgood);
    jb_puts(b, ",\"known_bad\":");
    jb_str(b, pbad);
    jb_puts(b, "},\"files\":{\"known_good\":");
    if (hg) {
        jb_puts(b, "{\"exists\":true,\"updated\":");
        jb_str(b, ug);
        jb_printf(b, ",\"updated_epoch\":%lld}", (long long)tg);
    } else {
        jb_puts(b, "null");
    }
    jb_puts(b, ",\"known_bad\":");
    if (hb) {
        jb_puts(b, "{\"exists\":true,\"updated\":");
        jb_str(b, ub);
        jb_printf(b, ",\"updated_epoch\":%lld}", (long long)tb);
    } else {
        jb_puts(b, "null");
    }
    jb_puts(b, "}}");

    ruleset_free(&good);
    ruleset_free(&bad);
    return b->oom ? -1 : 0;
}

static void emit_entry(jbuf *b, const ref_entry *e)
{
    const guard_file *f = e->f;

    jb_puts(b, "{\"path\":");
    jb_str(b, f->path ? f->path : "");
    jb_printf(b, ",\"size\":%llu,\"mtime\":%lld",
              (unsigned long long)f->size, (long long)f->mtime);
    jb_puts(b, ",\"sha256\":");
    jb_str(b, f->sha);
    jb_printf(b, ",\"big\":%s", f->big ? "true" : "false");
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
    if (flags & GF_AUTOLOAD)  return 1;
    if (flags & GF_ELF)       return 2;
    if (flags & GF_SCRIPT)    return 3;
    return 4;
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

static void walk_file(const char *path, const struct stat *st, guard_list *out)
{
    guard_file f;
    uint8_t    magic[4];
    size_t     mlen = 0;
    int        fd;
    static uint8_t buf[64 * 1024]; /* scan runs one at a time: keep it off the stack */
    sha256_ctx ctx;
    ssize_t    n;
    int        err = 0;
    uint8_t    h[32];

    memset(&f, 0, sizeof(f));
    memset(magic, 0, sizeof(magic));
    f.path = (char *)path;
    f.size = st->st_size > 0 ? (uint64_t)st->st_size : 0;
    f.mtime = (int64_t)st->st_mtime;

    progress_begin(path);

    if (f.size > GUARD_MAX_HASH_BYTES) {
        f.big = 1;
        fd = open(path, O_RDONLY | O_NOFOLLOW);
        if (fd >= 0) {
            n = read(fd, magic, sizeof(magic));
            close(fd);
            if (n == 4 && magic[0] == 0x7f && magic[1] == 'E' &&
                magic[2] == 'L' && magic[3] == 'F')
                f.elf = 1;
        }
        if (glist_push(out, &f) != 0) { /* OOM: skip this entry */ }
        return;
    }

    fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return;
    pthread_mutex_lock(&HASH_MU);
    sha256_init(&ctx);
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (mlen < 4) {
            size_t take = (size_t)n < 4 - mlen ? (size_t)n : 4 - mlen;

            memcpy(magic + mlen, buf, take);
            mlen += take;
        }
        sha256_update(&ctx, buf, (size_t)n);
        progress_bytes((uint64_t)n);
    }
    if (n < 0)
        err = 1;
    pthread_mutex_unlock(&HASH_MU);
    close(fd);
    if (err)
        return;
    sha256_final(&ctx, h);
    sha256_hex(h, f.sha);
    f.elf = (mlen == 4 && magic[0] == 0x7f && magic[1] == 'E' &&
             magic[2] == 'L' && magic[3] == 'F');
    if (glist_push(out, &f) != 0) { /* OOM: skip this entry */ }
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

/* Build report JSON from a finished scan. Caller owns *out (jb_free). */
static void build_report(const guard_list *cur, const guard_list *base,
                         int has_base, const char *base_time,
                         int64_t base_epoch, int64_t now_epoch,
                         int64_t elapsed_ms, uint64_t bytes_hashed,
                         jbuf *out)
{
    rlist  add, chg, rem, susp;
    ruleset bad, good;
    char   rpath[GUARD_MAX_PATH + 48];
    char   time_str[64];
    size_t i, j;
    int    truncated = 0;

    memset(&add, 0, sizeof(add));
    memset(&chg, 0, sizeof(chg));
    memset(&rem, 0, sizeof(rem));
    memset(&susp, 0, sizeof(susp));

    snprintf(rpath, sizeof(rpath), "%s/rules/known_bad.txt", G.data_dir);
    rules_load(&bad, rpath);
    snprintf(rpath, sizeof(rpath), "%s/rules/known_good.txt", G.data_dir);
    rules_load(&good, rpath);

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
    emit_list(out, "suspicious", &susp, GUARD_REPORT_SUSP_MAX);
    emit_list(out, "added", &add, GUARD_REPORT_LIST_MAX);
    emit_list(out, "changed", &chg, GUARD_REPORT_LIST_MAX);
    emit_list(out, "removed", &rem, GUARD_REPORT_LIST_MAX);
    jb_puts(out, "}\n");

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
    size_t     i;
    int        prev_state_done;
    size_t     files_n;

    (void)arg;
    memset(&cur, 0, sizeof(cur));
    memset(&base, 0, sizeof(base));
    start_ms = mono_ms();

    for (i = 0; i < (size_t)G.nroots; i++)
        walk_dir(G.roots[i], 0, &cur);
    glist_sort(&cur);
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
    if (has_base && glist_copy(&base, &G.baseline) != 0) {
        /* Out of memory: fall back to the no-baseline report path. */
        has_base = 0;
        base_time[0] = '\0';
        base_epoch = 0;
    }
    hashed = G.bytes_hashed;
    pthread_mutex_unlock(&MU);

    build_report(&cur, &base, has_base, base_time, base_epoch,
                 now_epoch, elapsed, hashed, &rep);

    snprintf(report_path, sizeof(report_path), "%s/report.json", G.data_dir);
    if (rep.oom) {
        set_err(werr, sizeof(werr), "out of memory building report");
    } else {
        wr = write_file_atomic(report_path, rep.data, rep.len, werr,
                               sizeof(werr));
    }
    guard_log("scan report: %s (wr=%d, %zu bytes)", wr == 0 ? "ok" : werr, wr, rep.len);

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
    pthread_mutex_unlock(&MU);

    printf("ps5-guard: scan finished: files=%llu bytes=%llu elapsed_ms=%lld%s%s\n",
           (unsigned long long)files_n, (unsigned long long)hashed,
           (long long)elapsed, wr == 0 ? "" : " error=",
           wr == 0 ? "" : werr);

    glist_free(&base);
    jb_free(&rep);
    return NULL;
}

/* Caller holds MU. */
static int start_scan_locked(char *err, size_t errsz)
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

/* ---- public API ------------------------------------------------------- */

const char *guard_bind_addr(void)        { return G.bind; }
const char *guard_data_dir(void)         { return G.data_dir; }
int         guard_base_port(void)        { return G.port_base; }
int         guard_autoscan_enabled(void) { return G.autoscan_enabled; }
int         guard_autoscan_delay_ms(void){ return G.autoscan_delay_ms; }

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
    copy_str(G.bind, sizeof(G.bind), "0.0.0.0");
    copy_str(G.roots_csv, sizeof(G.roots_csv), DEFAULT_ROOTS);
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

    snprintf(ini_path, sizeof(ini_path), "%s/guard.ini", G.data_dir);
    ini_load(ini_path);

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

    ini_create_default();
    split_roots();

    snprintf(rules_dir, sizeof(rules_dir), "%s/rules", G.data_dir);
    mkdir_p(rules_dir);
    seed_rules_file(rules_dir, "known_good.txt", GUARD_RULES_KNOWN_GOOD,
                    GUARD_RULES_KNOWN_GOOD_len);
    seed_rules_file(rules_dir, "known_bad.txt", GUARD_RULES_KNOWN_BAD,
                    GUARD_RULES_KNOWN_BAD_len);

    baseline_load();
    report_load();

    printf("ps5-guard: data=%s sysroot=%s roots=%d enabled=%d baseline=%s report=%s\n",
           G.data_dir, G.sysroot[0] ? G.sysroot : "(none)", G.nroots,
           G.enabled, G.has_baseline ? "yes" : "no",
           G.has_report ? "yes" : "no");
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
    rc = start_scan_locked(err, errsz);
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
    rc = start_scan_locked(err, sizeof(err));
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
                        int *files_out, char *err, size_t errsz)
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
        jb_printf(&b, ",\"big\":%d,\"elf\":%d}", f->big ? 1 : 0,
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
    jb_free(&b);

    glist_free(&G.baseline);
    G.baseline = copy;
    G.has_baseline = 1;
    G.baseline_epoch = now;
    copy_str(G.baseline_time, sizeof(G.baseline_time), tstr);

    if (time_out && time_sz)
        copy_str(time_out, time_sz, tstr);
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
