/* Brother Eye — EMBER2024-ELF classifier in C (263 features).
 *
 * Model: LightGBM (400 trees) trained on the EMBER2024 ELF train split
 * (52,000 samples) plus 43 homebrew ELF hard negatives (weight 5).
 * Features (same order the model was trained on):
 *   [size, entropy, is_pe(=0), start_byte0..3, byte_histogram[256] / size]
 * Only the standard library is used; log2/exp are small local helpers.
 */
#include "ember.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define BE_MAX_BYTES (128u * 1024u * 1024u)
#define BE_FEATURES  263u
#define BE_HEADER    24u
#define BE_NODE_SIZE 20u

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
    if (nf != BE_FEATURES || nt == 0 || nn == 0 ||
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

/* ---- feature extraction ------------------------------------------------- */

static int be_features(const char *path, float *x)
{
    int       fd;
    struct stat st;
    uint64_t  cnt[256];
    uint8_t   head[4] = {0, 0, 0, 0};
    size_t    hl = 0, i;
    uint64_t  total = 0;
    uint8_t   buf[65536];
    ssize_t   n;
    double    h = 0.0;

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
    memset(cnt, 0, sizeof(cnt));
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (hl < 4) {
            size_t take = (size_t)n < 4 - hl ? (size_t)n : 4 - hl;
            memcpy(head + hl, buf, take);
            hl += take;
        }
        for (ssize_t k = 0; k < n; k++)
            cnt[buf[k]]++;
        total += (uint64_t)n;
    }
    close(fd);
    if (n < 0 || total == 0)
        return -1;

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
    if (be_features(path, x) != 0)
        return -1.0f;
    return be_predict(x);
}
