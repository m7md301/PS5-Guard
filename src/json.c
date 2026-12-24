/* json.c - growable buffer and JSON string escaping (see json.h). */
#include "json.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void jb_init(jbuf *b)
{
    b->data = NULL;
    b->len  = 0;
    b->cap  = 0;
    b->oom  = 0;
}

void jb_free(jbuf *b)
{
    free(b->data);
    jb_init(b);
}

void jb_reset(jbuf *b)
{
    b->len = 0;
    b->oom = 0;
    if (b->data && b->cap)
        b->data[0] = '\0';
}

/* Ensure there is room for `extra` more bytes plus the trailing NUL. */
int jb_reserve(jbuf *b, size_t extra)
{
    size_t need, cap;
    char  *p;

    if (b->oom)
        return -1;
    if (extra > (size_t)-1 - b->len - 1) {
        b->oom = 1;
        return -1;
    }
    need = b->len + extra + 1;
    if (need <= b->cap) {
        if (b->data)
            b->data[b->len] = '\0';
        return 0;
    }
    cap = b->cap ? b->cap : 512;
    while (cap < need) {
        if (cap > ((size_t)-1) / 2) {
            b->oom = 1;
            return -1;
        }
        cap *= 2;
    }
    p = realloc(b->data, cap);
    if (!p) {
        b->oom = 1;
        return -1;
    }
    b->data = p;
    b->cap  = cap;
    b->data[b->len] = '\0';
    return 0;
}

void jb_putc(jbuf *b, char c)
{
    if (jb_reserve(b, 1) != 0)
        return;
    b->data[b->len++] = c;
    b->data[b->len]   = '\0';
}

void jb_append(jbuf *b, const char *s, size_t n)
{
    if (n == 0)
        return;
    if (jb_reserve(b, n) != 0)
        return;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

void jb_puts(jbuf *b, const char *s)
{
    if (!s)
        return;
    jb_append(b, s, strlen(s));
}

void jb_printf(jbuf *b, const char *fmt, ...)
{
    char    tmp[512];
    va_list ap;
    int     n;

    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n < sizeof(tmp)) {
        jb_append(b, tmp, (size_t)n);
        return;
    }
    /* Rare: message longer than the stack scratch buffer. */
    if (jb_reserve(b, (size_t)n) != 0)
        return;
    va_start(ap, fmt);
    vsnprintf(b->data + b->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
    b->data[b->len] = '\0';
}

/* Length of the valid UTF-8 sequence starting at p, or 0 if invalid.
 * Never reads past the terminating NUL: each continuation byte is checked
 * for NUL before the next one is examined. */
static int utf8_len(const unsigned char *p)
{
    unsigned c = p[0];

    if (c < 0x80)
        return 1;
    if (c >= 0xC2 && c <= 0xDF) {
        if (p[1] && (p[1] & 0xC0) == 0x80)
            return 2;
        return 0;
    }
    if (c >= 0xE0 && c <= 0xEF) {
        if (!p[1] || (p[1] & 0xC0) != 0x80)
            return 0;
        if (!p[2] || (p[2] & 0xC0) != 0x80)
            return 0;
        /* Reject overlong / surrogate encodings. */
        if (c == 0xE0 && p[1] < 0xA0)
            return 0;
        if (c == 0xED && p[1] > 0x9F)
            return 0;
        return 3;
    }
    if (c >= 0xF0 && c <= 0xF4) {
        if (!p[1] || (p[1] & 0xC0) != 0x80)
            return 0;
        if (!p[2] || (p[2] & 0xC0) != 0x80)
            return 0;
        if (!p[3] || (p[3] & 0xC0) != 0x80)
            return 0;
        if (c == 0xF0 && p[1] < 0x90)
            return 0;
        if (c == 0xF4 && p[1] > 0x8F)
            return 0;
        return 4;
    }
    return 0;
}

void jb_esc(jbuf *b, const char *s)
{    const unsigned char *p = (const unsigned char *)s;

    if (!s)
        return;
    while (*p) {
        unsigned c = *p;
        int      n;

        switch (c) {
        case '"':  jb_append(b, "\\\"", 2); p++; continue;
        case '\\': jb_append(b, "\\\\", 2); p++; continue;
        case '\b': jb_append(b, "\\b", 2);  p++; continue;
        case '\f': jb_append(b, "\\f", 2);  p++; continue;
        case '\n': jb_append(b, "\\n", 2);  p++; continue;
        case '\r': jb_append(b, "\\r", 2);  p++; continue;
        case '\t': jb_append(b, "\\t", 2);  p++; continue;
        default: break;
        }
        if (c < 0x20 || c == 0x7F) {
            jb_printf(b, "\\u%04x", c);
            p++;
            continue;
        }
        if (c < 0x80) {
            jb_putc(b, (char)c);
            p++;
            continue;
        }
        n = utf8_len(p);
        if (n == 0) {
            /* Invalid byte: emit the Unicode replacement character. */
            jb_append(b, "\\ufffd", 6);
            p++;
        } else {
            jb_append(b, (const char *)p, (size_t)n);
            p += n;
        }
    }
}

void jb_str(jbuf *b, const char *s)
{
    jb_putc(b, '"');
    jb_esc(b, s ? s : "");
    jb_putc(b, '"');
}

void jb_i64(jbuf *b, long long v)
{
    char tmp[32];

    snprintf(tmp, sizeof(tmp), "%lld", v);
    jb_puts(b, tmp);
}
