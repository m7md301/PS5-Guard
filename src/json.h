/* json.h - tiny growable string buffer + JSON escaping helpers.
 *
 * Only what this payload needs: append bytes/numbers/strings into a
 * dynamically grown buffer, and escape arbitrary (possibly non-UTF-8)
 * filesystem paths so the output is always valid JSON.
 */
#ifndef GUARD_JSON_H
#define GUARD_JSON_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    char  *data;   /* NUL-terminated whenever data != NULL */
    size_t len;    /* used bytes, excluding the trailing NUL */
    size_t cap;    /* allocated bytes */
    int    oom;    /* sticky out-of-memory flag */
} jbuf;

void jb_init(jbuf *b);
void jb_free(jbuf *b);
void jb_reset(jbuf *b);

int  jb_reserve(jbuf *b, size_t extra);
void jb_putc(jbuf *b, char c);
void jb_puts(jbuf *b, const char *s);
void jb_append(jbuf *b, const char *s, size_t n);
void jb_printf(jbuf *b, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;

/* Append the *contents* of a JSON string (no surrounding quotes).
 * Bytes >= 0x80 are validated as UTF-8; invalid bytes become U+FFFD so the
 * document stays parseable even if a directory name is not valid UTF-8. */
void jb_esc(jbuf *b, const char *s);

/* Append a quoted, escaped JSON string. NULL becomes "". */
void jb_str(jbuf *b, const char *s);

/* Append a signed 64-bit integer. */
void jb_i64(jbuf *b, long long v);

#endif /* GUARD_JSON_H */
