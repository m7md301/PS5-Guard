/* Brother Eye — EMBER2024-ELF classifier in C.
 *
 * Supports the 263-feature legacy model and the 696-feature model:
 *   [size, entropy, is_pe(=0), start_byte0..3, byte_histogram[256]/size,
 *    byteentropy[256] (16x16 normalized), strings[177]]
 * The 696 layout is the first 696 columns of thrember's feature-version-3
 * vector for non-PE files (general 7 + byte histogram 256 + byte/entropy
 * histogram 256 + string stats 177).
 * Only the standard library is used; log2/exp are small local helpers.
 */
#include "ember.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define BE_MAX_BYTES  (128u * 1024u * 1024u)
#define BE_FEATURES   696u
#define BE_HEADER     24u
#define BE_NODE_SIZE  20u
#define BE_STR_MAX    (64u * 1024u)
#define BE_NREGEX     77u

typedef struct {
    int32_t feat;   /* -1 = leaf */
    float   thr;
    int32_t left;
    int32_t right;
    float   val;
} be_node;

typedef char be_node_size_check[(sizeof(be_node) == BE_NODE_SIZE) ? 1 : -1];

static uint8_t       *be_raw;
static const uint32_t *be_roots;
static const be_node  *be_nodes;
static uint32_t       be_ntrees, be_nnodes, be_nfeat;
static int            be_state;          /* 0 = not tried, 1 = ready, -1 = off */
static char           be_path[1024];

/* ---- tiny math (no libm) ------------------------------------------------ */

static double be_log2(double x)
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
         y2 * (1.0 / 7.0 + y2 * (1.0 / 9.0 + y2 * (1.0 / 11.0))))));
    return (double)e + ln * 1.4426950408889634;
}

static double be_exp(double x)
{
    const double ln2 = 0.6931471805599453;
    int          k, i;
    double       r, term, sum;
    union {
        double   d;
        uint64_t u;
    } p2;

    if (x < -40.0)
        return 0.0;
    if (x > 40.0)
        return 1.0;
    k = (int)(x / ln2 + (x >= 0.0 ? 0.5 : -0.5));
    r = x - (double)k * ln2;
    term = 1.0;
    sum = 1.0;
    for (i = 1; i <= 12; i++) {
        term *= r / (double)i;
        sum += term;
    }
    p2.u = (uint64_t)(1023 + k) << 52;
    return sum * p2.d;
}

/* ---- model loading ------------------------------------------------------ */

void guard_ember_configure(const char *data_dir)
{
    if (!data_dir || !*data_dir) {
        be_path[0] = '\0';
        return;
    }
    snprintf(be_path, sizeof(be_path), "%s/ember696.bin", data_dir);
    if (access(be_path, R_OK) != 0)
        snprintf(be_path, sizeof(be_path), "%s/ember263.bin", data_dir);
    be_state = 0;
}

static int be_load(void)
{
    FILE    *fp;
    long     sz;
    uint8_t *raw;
    uint32_t nt, nn, nf, rsv;

    if (be_state)
        return be_state;
    be_state = -1;
    if (!be_path[0])
        return -1;
    fp = fopen(be_path, "rb");
    if (!fp)
        return -1;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    sz = ftell(fp);
    if (sz < (long)BE_HEADER || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return -1;
    }
    raw = (uint8_t *)malloc((size_t)sz);
    if (!raw) {
        fclose(fp);
        return -1;
    }
    if (fread(raw, 1, (size_t)sz, fp) != (size_t)sz) {
        free(raw);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    if (memcmp(raw, "BEYE1\0\0\0", 8) != 0) {
        free(raw);
        return -1;
    }
    memcpy(&nt, raw + 8, 4);
    memcpy(&nn, raw + 12, 4);
    memcpy(&nf, raw + 16, 4);
    memcpy(&rsv, raw + 20, 4);
    (void)rsv;
    if ((nf != 263u && nf != BE_FEATURES) || nt == 0 || nn == 0 ||
        (size_t)sz != (size_t)BE_HEADER + 4u * (size_t)nt + (size_t)BE_NODE_SIZE * (size_t)nn) {
        free(raw);
        return -1;
    }
    be_raw    = raw;
    be_ntrees = nt;
    be_nnodes = nn;
    be_nfeat  = nf;
    be_roots  = (const uint32_t *)(const void *)(raw + BE_HEADER);
    be_nodes  = (const be_node *)(const void *)(raw + BE_HEADER + 4u * (size_t)nt);
    be_state  = 1;
    return 1;
}

/* ---- string regex counts (thrember StringExtractor, sorted names) -------- */

enum {
    BK_SUB = 0,   /* literal substring */
    BK_BOUND,     /* literal substring with \b before */
    BK_URL,       /* \bhttps?://... */
    BK_IPV4,
    BK_IPV6,
    BK_MAC,       /* also email_addr: same pattern in thrember */
    BK_BTC
};

typedef struct {
    const char *pat;
    uint8_t     kind;
    uint8_t     ci;   /* case-insensitive */
} be_pat;

static const be_pat be_pats[BE_NREGEX] = {
    {".click", BK_SUB, 1},
    {"/EmbeddedFile", BK_SUB, 0},
    {"/FlateDecode", BK_SUB, 0},
    {"/URI", BK_SUB, 0},
    {"/bin/", BK_SUB, 0},
    {"/dev/", BK_SUB, 0},
    {"/proc/", BK_SUB, 0},
    {"/tmp/", BK_SUB, 0},
    {"/usr/", BK_SUB, 0},
    {"<script", BK_SUB, 1},
    {"Invoke-Command", BK_SUB, 0},
    {"Invoke-Expression", BK_SUB, 0},
    {"Start-process", BK_SUB, 0},
    {"base64", BK_SUB, 1},
    {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", BK_SUB, 0},
    {"", BK_BTC, 0},
    {"cache", BK_SUB, 1},
    {"certificate", BK_SUB, 1},
    {"clipboard", BK_SUB, 1},
    {"command", BK_SUB, 1},
    {"connect", BK_SUB, 1},
    {"cookie", BK_SUB, 1},
    {"create", BK_SUB, 1},
    {"crypt", BK_SUB, 0},
    {"debug", BK_SUB, 1},
    {"decode", BK_SUB, 1},
    {"delete", BK_SUB, 1},
    {"desktop", BK_SUB, 1},
    {"directory", BK_SUB, 1},
    {"disk", BK_SUB, 1},
    {"!This program ", BK_SUB, 0},
    {"download", BK_SUB, 1},
    {"", BK_MAC, 0},
    {"encode", BK_SUB, 1},
    {"enum", BK_SUB, 1},
    {"environment", BK_SUB, 1},
    {"exit", BK_SUB, 1},
    {"file", BK_SUB, 1},
    {"C:/", BK_BOUND, 0},
    {"ftp:", BK_SUB, 1},
    {"GET /", BK_SUB, 1},
    {"hidden", BK_SUB, 1},
    {"hostname", BK_SUB, 1},
    {"html", BK_SUB, 1},
    {"HTTP/", BK_SUB, 1},
    {"http://", BK_SUB, 1},
    {"https://", BK_SUB, 1},
    {"install", BK_SUB, 1},
    {"internet", BK_SUB, 1},
    {"", BK_IPV4, 0},
    {"", BK_IPV6, 0},
    {"javascript", BK_SUB, 1},
    {"keyboard", BK_SUB, 1},
    {"", BK_MAC, 0},
    {"memory", BK_SUB, 1},
    {"module", BK_SUB, 1},
    {"mutex", BK_SUB, 1},
    {"onclick", BK_SUB, 1},
    {"password", BK_SUB, 1},
    {"POST /", BK_SUB, 1},
    {"powershell", BK_SUB, 1},
    {"privilege", BK_SUB, 1},
    {"process", BK_SUB, 1},
    {"", BK_BOUND, 0}, /* registry_key: KHEY_/KHLM/HKCU handled below */
    {"remote", BK_SUB, 1},
    {"resource", BK_SUB, 1},
    {"security", BK_SUB, 1},
    {"service", BK_SUB, 1},
    {"shell", BK_SUB, 1},
    {"snapshot", BK_SUB, 1},
    {"system", BK_SUB, 1},
    {"thread", BK_SUB, 1},
    {"token", BK_SUB, 1},
    {"", BK_URL, 0},
    {"User-Agent", BK_SUB, 1},
    {"wallet", BK_SUB, 1},
    {"window", BK_SUB, 1},
};

static int be_word(int c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_';
}

static int be_lower(int c)
{
    return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

static int be_has_sub(const uint8_t *s, uint32_t n, const char *pat, int ci)
{
    size_t m = strlen(pat);
    uint32_t i;
    size_t j;

    if (!m || n < m)
        return 0;
    for (i = 0; i + m <= n; i++) {
        for (j = 0; j < m; j++) {
            int a = s[i + j], b = (unsigned char)pat[j];
            if (ci) { a = be_lower(a); b = be_lower(b); }
            if (a != b) break;
        }
        if (j == m) return 1;
    }
    return 0;
}

static int be_has_bound_sub(const uint8_t *s, uint32_t n, const char *pat, int ci)
{
    size_t m = strlen(pat);
    uint32_t i;
    if (!m || n < m) return 0;
    for (i = 0; i + m <= n; i++) {
        if (i > 0 && be_word(s[i - 1])) continue;
        size_t j;
        for (j = 0; j < m; j++) {
            int a = s[i + j], b = (unsigned char)pat[j];
            if (ci) { a = be_lower(a); b = be_lower(b); }
            if (a != b) break;
        }
        if (j == m) return 1;
    }
    return 0;
}

static int be_hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int be_is_url(const uint8_t *s, uint32_t n)
{
    static const char *schemes[3] = {"http://", "https://", "ftp://"};
    int k;
    for (k = 0; k < 3; k++) {
        size_t m = strlen(schemes[k]);
        uint32_t i;
        for (i = 0; i + m <= n; i++) {
            uint32_t j;
            if (i > 0 && be_word(s[i - 1])) continue;
            for (j = 0; j < m; j++) if (s[i + j] != (uint8_t)schemes[k][j]) break;
            if (j != m) continue;
            /* require >=1 allowed URL char after the scheme */
            if (i + m < n) {
                int c = s[i + m];
                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') ||
                    strchr("-._~:?#[]@!$&'()*+,;=", c) != NULL)
                    return 1;
            }
        }
    }
    return 0;
}

static int be_ipv4_at(const uint8_t *s, uint32_t n, uint32_t i)
{
    int part;
    uint32_t p = i;
    for (part = 0; part < 4; part++) {
        int v = 0, digits = 0;
        uint32_t st = p;
        while (p < n && digits < 3 && s[p] >= '0' && s[p] <= '9') {
            v = v * 10 + (s[p] - '0');
            p++; digits++;
        }
        if (!digits || v > 255) return 0;
        if (digits == 3 && (s[st] > '2' || (s[st] == '2' && v > 255))) return 0;
        if (part < 3) {
            if (p >= n || s[p] != '.') return 0;
            p++;
        }
    }
    if (p < n && be_word(s[p])) return 0;
    return 1;
}

static int be_ipv4(const uint8_t *s, uint32_t n)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        if (i > 0 && be_word(s[i - 1])) continue;
        if (s[i] >= '0' && s[i] <= '9' && be_ipv4_at(s, n, i))
            return 1;
    }
    return 0;
}

static int be_wordb(const uint8_t *s, uint32_t n, uint32_t pos)
{
    int left = pos > 0 && be_word(s[pos - 1]);
    int right = pos < n && be_word(s[pos]);
    return left != right;
}

static int be_hexgroup(const uint8_t *s, uint32_t n, uint32_t *p)
{
    uint32_t q = *p;
    int cnt = 0;
    while (q < n && cnt < 4 && be_hexval(s[q]) >= 0) { q++; cnt++; }
    if (!cnt) return 0;
    *p = q;
    return 1;
}

static int be_ipv6(const uint8_t *s, uint32_t n)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        uint32_t p, q;
        int k, groups;
        /* alt 1: (?:H{1,4}:){7}H{1,4} */
        if (be_wordb(s, n, i)) {
            p = i;
            if (be_hexgroup(s, n, &p)) {
                int ok = 1;
                for (k = 0; k < 7; k++) {
                    if (p >= n || s[p] != ':') { ok = 0; break; }
                    p++;
                    if (!be_hexgroup(s, n, &p)) { ok = 0; break; }
                }
                if (ok && be_wordb(s, n, p))
                    return 1;
            }
            /* alt 2: (?:H{1,4}:){1,7}: */
            p = i; groups = 0;
            while (groups < 7) {
                q = p;
                if (!be_hexgroup(s, n, &q) || q >= n || s[q] != ':')
                    break;
                p = q + 1;
                groups++;
            }
            if (groups >= 1 && p < n && s[p] == ':') {
                p++;
                if (be_wordb(s, n, p))
                    return 1;
            }
        }
        /* alt 3: :H{1,4}(?::H{1,4}){1,6} */
        if (s[i] == ':' && be_wordb(s, n, i)) {
            p = i + 1;
            if (be_hexgroup(s, n, &p)) {
                int ok = 0;
                for (k = 0; k < 6; k++) {
                    if (p < n && s[p] == ':') {
                        q = p + 1;
                        if (be_hexgroup(s, n, &q)) { p = q; ok = 1; continue; }
                    }
                    break;
                }
                if (ok && be_wordb(s, n, p))
                    return 1;
            }
        }
    }
    return 0;
}

static int be_mac(const uint8_t *s, uint32_t n)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        uint32_t p = i;
        int k, ok = 1;
        if (i > 0 && be_word(s[i - 1])) continue;
        for (k = 0; k < 6; k++) {
            if (p + 1 >= n || be_hexval(s[p]) < 0 || be_hexval(s[p + 1]) < 0) { ok = 0; break; }
            p += 2;
            if (k < 5) {
                if (p >= n || (s[p] != ':' && s[p] != '-')) { ok = 0; break; }
                p++;
            }
        }
        if (ok && (p >= n || !be_word(s[p])))
            return 1;
    }
    return 0;
}

static int be_btc_char(int c)
{
    return (c >= 'a' && c <= 'k') || (c >= 'm' && c <= 'z') ||
           (c >= 'A' && c <= 'H') || (c >= 'J' && c <= 'N') ||
           (c >= 'P' && c <= 'Z') || (c >= '1' && c <= '9');
}

static int be_btc(const uint8_t *s, uint32_t n)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        if (s[i] != '1' && s[i] != '3') continue;
        uint32_t p = i + 1; int cnt = 0;
        while (p < n && cnt < 35 && be_btc_char(s[p])) { p++; cnt++; }
        if (cnt >= 25) return 1;
    }
    return 0;
}

static int be_regex_match(const uint8_t *s, uint32_t n, uint32_t idx)
{
    const be_pat *p = &be_pats[idx];
    switch (p->kind) {
    case BK_SUB: return be_has_sub(s, n, p->pat, p->ci);
    case BK_BOUND:
        if (idx == 63) { /* registry_key */
            return be_has_bound_sub(s, n, "KHEY_", 0) ||
                   be_has_bound_sub(s, n, "KHLM", 0) ||
                   be_has_bound_sub(s, n, "HKCU", 0);
        }
        return be_has_bound_sub(s, n, p->pat, p->ci);
    case BK_URL: return be_is_url(s, n);
    case BK_IPV4: return be_ipv4(s, n);
    case BK_IPV6: return be_ipv6(s, n);
    case BK_MAC: return be_mac(s, n);
    case BK_BTC: return be_btc(s, n);
    }
    return 0;
}

/* ---- feature extraction ------------------------------------------------- */

static uint64_t be_be_counts[256];    /* byteentropy raw 16x16 */
static uint64_t be_str_hist[96];      /* printable char histogram */
static uint64_t be_str_counts[BE_NREGEX];
static uint64_t be_numstrings, be_str_totlen, be_printables;
static uint8_t  be_sbuf[BE_STR_MAX];
static uint32_t be_slen;
static uint64_t be_stotal;

static void be_flush_string(void)
{
    uint32_t n = be_slen < BE_STR_MAX ? be_slen : BE_STR_MAX;
    uint32_t i;
    uint32_t idx;

    if (be_stotal < 5) { be_stotal = 0; be_slen = 0; return; }
    be_numstrings++;
    be_str_totlen += be_stotal;
    for (i = 0; i < n; i++)
        be_str_hist[be_sbuf[i] - 0x20]++;
    be_printables += n;
    for (idx = 0; idx < BE_NREGEX; idx++)
        if (be_regex_match(be_sbuf, n, idx))
            be_str_counts[idx]++;
    be_slen = 0;
    be_stotal = 0;
}

static void be_byteentropy_block(const uint8_t *win, uint32_t len)
{
    uint32_t c[16] = {0};
    uint32_t i;
    double H = 0.0;
    int hb;
    uint64_t nz = 0;

    for (i = 0; i < len; i++)
        c[win[i] >> 4]++;
    /* p = c / 2048 (thrember uses the fixed window size, even short files) */
    for (i = 0; i < 16; i++) {
        if (c[i]) {
            double p = (double)c[i] / 2048.0;
            H -= p * be_log2(p);
            nz++;
        }
    }
    H *= 2.0;
    hb = (int)(H * 2.0);
    if (hb > 15) hb = 15;
    if (hb < 0) hb = 0;
    for (i = 0; i < 16; i++)
        be_be_counts[(uint64_t)hb * 16u + i] += c[i];
    (void)nz;
}

static int be_features(const char *path, float *x, uint32_t nfeat)
{
    int       fd;
    struct stat st;
    uint64_t  cnt[256] = {0};
    uint8_t   head[4] = {0, 0, 0, 0};
    size_t    hl = 0, i;
    uint64_t  total = 0;
    uint8_t   buf[65536];
    uint8_t   ring[2048];
    ssize_t   n;
    double    h = 0.0, H;
    double    be_sum;

    fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return -1;
    }
    if ((uint64_t)st.st_size > BE_MAX_BYTES) {
        close(fd);
        return -1;
    }
    memset(be_be_counts, 0, sizeof(be_be_counts));
    memset(be_str_hist, 0, sizeof(be_str_hist));
    memset(be_str_counts, 0, sizeof(be_str_counts));
    be_numstrings = be_str_totlen = be_printables = 0;
    be_slen = 0; be_stotal = 0;

    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        ssize_t k;
        if (hl < 4) {
            size_t take = (size_t)n < 4 - hl ? (size_t)n : 4 - hl;
            memcpy(head + hl, buf, take);
            hl += take;
        }
        for (k = 0; k < n; k++) {
            uint8_t b = buf[k];
            cnt[b]++;
            total++;
            if (nfeat >= 696) {
                ring[(total - 1) & 2047u] = b;
                if (total >= 2048 && ((total - 2048) % 1024) == 0)
                    be_byteentropy_block(ring, 2048);
                if (b >= 0x20 && b <= 0x7f) {
                    if (be_slen < BE_STR_MAX) be_sbuf[be_slen++] = b;
                    be_stotal++;
                } else {
                    if (be_stotal) be_flush_string();
                }
            }
        }
    }
    close(fd);
    if (n < 0 || total == 0)
        return -1;
    if (nfeat >= 696) {
        if (be_stotal) be_flush_string();
        if (total < 2048)
            be_byteentropy_block(ring, (uint32_t)total);
    }

    for (i = 0; i < 256; i++) {
        if (cnt[i]) {
            double p = (double)cnt[i] / (double)total;
            h -= p * be_log2(p);
        }
    }
    x[0] = (float)total;
    x[1] = (float)h;
    x[2] = 0.0f;                  /* is_pe */
    x[3] = (float)head[0];
    x[4] = (float)head[1];
    x[5] = (float)head[2];
    x[6] = (float)head[3];
    for (i = 0; i < 256; i++)
        x[7 + i] = (float)((double)cnt[i] / (double)total);
    if (nfeat < 696)
        return 0;

    /* byteentropy normalized */
    be_sum = 0.0;
    for (i = 0; i < 256; i++) be_sum += (double)be_be_counts[i];
    if (be_sum <= 0.0) be_sum = 1.0;
    for (i = 0; i < 256; i++)
        x[263 + i] = (float)((double)be_be_counts[i] / be_sum);

    /* strings: numstrings, avlength, printables, printabledist/printables,
     * entropy, then 77 regex counts */
    x[519] = (float)be_numstrings;
    x[520] = be_numstrings ? (float)((double)be_str_totlen / (double)be_numstrings) : 0.0f;
    x[521] = (float)be_printables;
    H = 0.0;
    for (i = 0; i < 96; i++) {
        double p = be_printables ? (double)be_str_hist[i] / (double)be_printables : 0.0;
        x[522 + i] = (float)p;
        if (be_str_hist[i])
            H -= p * be_log2(p);
    }
    x[618] = (float)H;
    for (i = 0; i < BE_NREGEX; i++)
        x[619 + i] = (float)be_str_counts[i];
    return 0;
}

static float be_predict(const float *x)
{
    double   sum = 0.0;
    uint32_t t;

    for (t = 0; t < be_ntrees; t++) {
        uint32_t idx = be_roots[t];
        const be_node *nd;
        uint32_t       guard = 0;

        while (idx < be_nnodes) {
            nd = &be_nodes[idx];
            if (nd->feat < 0) {
                sum += (double)nd->val;
                break;
            }
            idx = ((uint32_t)nd->feat < be_nfeat && x[nd->feat] <= nd->thr)
                      ? (uint32_t)nd->left
                      : (uint32_t)nd->right;
            if (++guard > 64)
                break;
        }
    }
    return (float)(1.0 / (1.0 + be_exp(-sum)));
}

float guard_ember_file(const char *path, uint64_t size)
{
    float x[BE_FEATURES];

    (void)size;
    if (!path || be_load() != 1)
        return -1.0f;
    if (be_features(path, x, be_nfeat) != 0)
        return -1.0f;
    return be_predict(x);
}
