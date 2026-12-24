/* elfscan.c - read-only deep ELF inspection for PS5 Guard v1.0.
 *
 * No external libraries (the PS5 toolchain has no libm): entropy uses a
 * small IEEE-754 log2 approximation; the string dictionary uses an
 * Aho-Corasick automaton built once (pthread_once), so every ELF is a
 * single pass regardless of dictionary size.
 */
#define _GNU_SOURCE
#include "elfscan.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---- tiny log2 (no libm) ---------------------------------------------- */
static double flog2(double x)
{
    union {
        double   d;
        uint64_t u;
    } v;
    int    e;
    double m, y, y2, ln;

    if (!(x > 0.0))
        return 0.0;
    v.d = x;
    e = (int)((v.u >> 52) & 0x7ff) - 1023;
    m = (double)((v.u & ((UINT64_C(1) << 52) - 1)) | (UINT64_C(1) << 52)) /
        (double)(UINT64_C(1) << 52);
    y = (m - 1.0) / (m + 1.0);
    y2 = y * y;
    ln = 2.0 * y * (1.0 + y2 * (1.0 / 3.0 + y2 * (1.0 / 5.0 +
         y2 * (1.0 / 7.0 + y2 * (1.0 / 9.0)))));
    return (double)e + ln * 1.4426950408889634;
}

static double entropy_shannon(const uint8_t *p, size_t n)
{
    uint32_t cnt[256];
    double   h = 0.0;
    size_t   i;

    if (n == 0)
        return 0.0;
    memset(cnt, 0, sizeof(cnt));
    for (i = 0; i < n; i++)
        cnt[p[i]]++;
    for (i = 0; i < 256; i++) {
        if (cnt[i]) {
            double c = (double)cnt[i];
            double pc = c / (double)n;

            h += pc * flog2((double)n / c);
        }
    }
    return h;
}

/* ---- Aho-Corasick dictionary ------------------------------------------ */
#define AC_SIGMA 127              /* bytes 0..126 (ASCII + controls); >=127 resets */
#define AC_MAX_NODES 512

typedef struct {
    int32_t  next[AC_SIGMA];
    int32_t  link;
    uint32_t out;                 /* bitset of pattern indexes ending here */
} ac_node;

typedef struct {
    const char *pat;
    uint8_t     cat;
} ac_pattern;

static const ac_pattern PATTERNS[] = {
    /* network / download */
    {"http://", GUARD_ELF_CAT_NET},
    {"https://", GUARD_ELF_CAT_NET},
    {"getaddrinfo", GUARD_ELF_CAT_NET},
    {"scenet", GUARD_ELF_CAT_NET},
    {"socket", GUARD_ELF_CAT_NET},
    {"connect(", GUARD_ELF_CAT_NET},
    {"sendto", GUARD_ELF_CAT_NET},
    {"recvfrom", GUARD_ELF_CAT_NET},
    /* loading, exec, persistence */
    {"scekernelloadstartmodule", GUARD_ELF_CAT_EXEC},
    {"scekernelrunwithstack", GUARD_ELF_CAT_EXEC},
    {"execve", GUARD_ELF_CAT_EXEC},
    {"sh -c", GUARD_ELF_CAT_EXEC},
    {"rm -rf", GUARD_ELF_CAT_EXEC},
    {"pldmgr", GUARD_ELF_CAT_EXEC},
    {"elfldr", GUARD_ELF_CAT_EXEC},
    {"autoload", GUARD_ELF_CAT_EXEC},
    {"/data/", GUARD_ELF_CAT_EXEC},
    {"/bin/sh", GUARD_ELF_CAT_EXEC},
    /* debugger / memory tools */
    {"ps5debug", GUARD_ELF_CAT_DBG},
    {"ptrace", GUARD_ELF_CAT_DBG},
    /* packer */
    {"upx!", GUARD_ELF_CAT_PACK},
};
#define NPATTERNS ((int)(sizeof(PATTERNS) / sizeof(PATTERNS[0])))

static ac_node  g_ac[AC_MAX_NODES];
static int      g_ac_n;
static pthread_once_t g_ac_once = PTHREAD_ONCE_INIT;

static int ac_lower(int c)
{
    if (c >= 'A' && c <= 'Z')
        return c + 32;
    return c;
}

static void ac_build(void)
{
    static int32_t queue[AC_MAX_NODES];
    int            i, c, head = 0, tail = 0;

    memset(g_ac, 0, sizeof(g_ac));
    for (c = 0; c < AC_SIGMA; c++)
        g_ac[0].next[c] = -1;
    g_ac[0].link = 0;
    g_ac_n = 1;

    for (i = 0; i < NPATTERNS; i++) {
        int node = 0;
        const char *p = PATTERNS[i].pat;

        while (*p) {
            c = ac_lower((unsigned char)*p);
            if (c >= AC_SIGMA)
                c = 0;            /* dictionary is ASCII; ignore odd bytes */
            if (g_ac[node].next[c] < 0) {
                if (g_ac_n >= AC_MAX_NODES)
                    break;
                memset(&g_ac[g_ac_n], 0, sizeof(g_ac[0]));
                for (int k = 0; k < AC_SIGMA; k++)
                    g_ac[g_ac_n].next[k] = -1;
                g_ac[g_ac_n].link = 0;
                g_ac[node].next[c] = g_ac_n++;
            }
            node = g_ac[node].next[c];
            p++;
        }
        if (*p == '\0')
            g_ac[node].out |= (uint32_t)1u << i;
    }

    /* BFS failure links + complete transitions. */
    for (c = 0; c < AC_SIGMA; c++) {
        int nxt = g_ac[0].next[c];

        if (nxt >= 0) {
            g_ac[nxt].link = 0;
            queue[tail++] = nxt;
        } else {
            g_ac[0].next[c] = 0;
        }
    }
    while (head < tail) {
        int v = queue[head++];
        int f = g_ac[v].link;

        g_ac[v].out |= g_ac[f].out;
        for (c = 0; c < AC_SIGMA; c++) {
            int nxt = g_ac[v].next[c];

            if (nxt >= 0) {
                g_ac[nxt].link = g_ac[f].next[c];
                queue[tail++] = nxt;
            } else {
                g_ac[v].next[c] = g_ac[f].next[c];
            }
        }
    }
}

static void ac_scan(const uint8_t *buf, size_t len, guard_elfinfo *e)
{
    int      node = 0;
    size_t   i;
    uint32_t seen = 0;

    for (i = 0; i < len; i++) {
        int c = buf[i];

        if (c >= AC_SIGMA) {
            node = 0;
            continue;
        }
        node = g_ac[node].next[c];
        if (g_ac[node].out && (g_ac[node].out & ~seen)) {
            uint32_t bits = g_ac[node].out & ~seen;
            int      k;

            seen |= bits;
            for (k = 0; k < NPATTERNS; k++) {
                if (!(bits & ((uint32_t)1u << k)))
                    continue;
                e->cats |= PATTERNS[k].cat;
                if (e->nmatch < GUARD_ELF_MATCH_MAX) {
                    snprintf(e->matches[e->nmatch], GUARD_ELF_MATCH_LEN, "%s",
                             PATTERNS[k].pat);
                    e->nmatch++;
                }
            }
        }
    }
}

/* ---- ELF parsing ------------------------------------------------------ */
static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p)
{
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

typedef struct {
    uint32_t name;
    uint32_t type;
    uint64_t flags;
    uint64_t addr;
    uint64_t off;
    uint64_t size;
    uint32_t link;
    uint32_t info;
    uint64_t align;
    uint64_t entsize;
} elf_shdr;

static void parse_shdr(const uint8_t *p, elf_shdr *s)
{
    s->name = rd32(p);
    s->type = rd32(p + 4);
    s->flags = rd64(p + 8);
    s->addr = rd64(p + 16);
    s->off = rd64(p + 24);
    s->size = rd64(p + 32);
    s->link = rd32(p + 40);
    s->info = rd32(p + 44);
    s->align = rd64(p + 48);
    s->entsize = rd64(p + 56);
}

static uint32_t read_file(const char *path, uint64_t hinted, uint8_t **out)
{
    int      fd;
    uint8_t *buf;
    size_t   n = 0;
    struct stat st;
    uint64_t size;

    *out = NULL;
    fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return 0;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return 0;
    }
    size = (uint64_t)st.st_size;
    if (hinted && hinted < size)
        size = hinted;
    if (size < 64 || size > GUARD_ELF_MAX_BYTES) {
        close(fd);
        return 0;
    }
    buf = malloc((size_t)size);
    if (!buf) {
        close(fd);
        return 0;
    }
    while (n < size) {
        ssize_t r = read(fd, buf + n, (size_t)size - n);

        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r == 0)
            break;
        n += (size_t)r;
    }
    close(fd);
    if (n < 64) {
        free(buf);
        return 0;
    }
    *out = buf;
    return (uint32_t)n;
}

guard_elfinfo *guard_elf_analyze(const char *path, uint64_t size_hint)
{
    uint8_t       *buf = NULL;
    uint32_t       size;
    guard_elfinfo *e;
    uint64_t       phoff, shoff;
    uint16_t       phentsize, phnum, shentsize, shnum;
    uint64_t       maxptr;
    uint32_t       i;

    if (!path)
        return NULL;
    size = read_file(path, size_hint, &buf);
    if (!buf)
        return NULL;
    if (size < 64 || memcmp(buf, "\x7f" "ELF", 4) != 0 || buf[4] != 2 ||
        buf[5] != 1) {          /* ELF64 little-endian only */
        free(buf);
        return NULL;
    }
    e = calloc(1, sizeof(*e));
    if (!e) {
        free(buf);
        return NULL;
    }
    e->valid = 1;
    e->etype = buf[16];

    pthread_once(&g_ac_once, ac_build);
    ac_scan(buf, size, e);

    /* whole-file entropy */
    e->entropy_avg = (float)entropy_shannon(buf, size);

    /* 4 KiB windows, 50 % overlap */
    if (size >= 4096) {
        size_t off;
        float  maxh = 0.0f;

        for (off = 0; off + 4096 <= size; off += 2048) {
            float h = (float)entropy_shannon(buf + off, 4096);

            if (h > maxh)
                maxh = h;
            if (h >= 7.2f)
                e->high_windows++;
        }
        e->entropy_max = maxh;
    } else {
        e->entropy_max = e->entropy_avg;
        if (e->entropy_max >= 7.2f)
            e->high_windows = 1;
    }

    phoff = rd64(buf + 32);
    shoff = rd64(buf + 40);
    phentsize = rd16(buf + 54);
    phnum = rd16(buf + 56);
    shentsize = rd16(buf + 58);
    shnum = rd16(buf + 60);

    /* Program headers: W+X segment. */
    if (phoff && phnum && phentsize >= 56 &&
        phoff <= (uint64_t)size &&
        (uint64_t)phnum * phentsize <= (uint64_t)size - phoff) {
        maxptr = (uint64_t)phnum;

        for (i = 0; i < maxptr; i++) {
            const uint8_t *p = buf + phoff + (uint64_t)i * phentsize;
            uint32_t flags = rd32(p + 4);

            if ((flags & 3u) == 3u && rd64(p + 32) > 0)
                e->wx = 1;
        }
    }

    /* Section headers: section entropy and dynamic imports. */
    if (shoff && shnum && shentsize >= 64 && shoff <= (uint64_t)size &&
        (uint64_t)shnum * shentsize <= (uint64_t)size - shoff) {
        for (i = 0; i < shnum; i++) {
            elf_shdr s;
            uint64_t strsz = 0;

            parse_shdr(buf + shoff + (uint64_t)i * shentsize, &s);
            if (s.type == 8 || s.off > (uint64_t)size ||
                s.size > (uint64_t)size - s.off)
                continue;
            if (s.size >= 2048) {
                size_t len = (size_t)s.size > (1u << 20) ? (1u << 20)
                                                         : (size_t)s.size;
                float  h = (float)entropy_shannon(buf + s.off, len);

                if (h >= 7.2f)
                    e->high_sec = 1;
            }
            if (s.type == 11 /* SHT_DYNSYM */ && s.link < shnum) {
                elf_shdr ls;

                parse_shdr(buf + shoff + (uint64_t)s.link * shentsize, &ls);
                if (ls.type == 3 && ls.off <= (uint64_t)size &&
                    ls.size <= (uint64_t)size - ls.off && s.entsize >= 24) {
                    uint64_t k, nsym = s.size / s.entsize;

                    strsz = ls.size;
                    if (nsym > 65535)
                        nsym = 65535;
                    for (k = 0; k < nsym; k++) {
                        const uint8_t *sym = buf + s.off + k * s.entsize;
                        uint32_t name = rd32(sym);

                        if (name && name < strsz) {
                            if (e->imports < 65535)
                                e->imports++;
                        }
                    }
                }
            }
        }
    }

    /* Evidence score (hint only). */
    if (e->wx)
        e->score += 2;
    if (e->high_sec)
        e->score += 2;
    if (e->high_windows > 0)
        e->score += 1;
    if (e->cats & GUARD_ELF_CAT_NET)
        e->score += 1;
    if (e->cats & GUARD_ELF_CAT_EXEC)
        e->score += 1;
    if (e->cats & GUARD_ELF_CAT_DBG)
        e->score += 1;
    if (e->cats & GUARD_ELF_CAT_PACK)
        e->score += 2;
    if (e->wx && e->imports == 0)
        e->score += 1;
    if (e->score > 12)
        e->score = 12;

    free(buf);
    return e;
}

guard_elfinfo *guard_elf_dup(const guard_elfinfo *e)
{
    guard_elfinfo *n;

    if (!e)
        return NULL;
    n = malloc(sizeof(*n));
    if (n)
        memcpy(n, e, sizeof(*n));
    return n;
}

void guard_elf_free(guard_elfinfo *e)
{
    free(e);
}
