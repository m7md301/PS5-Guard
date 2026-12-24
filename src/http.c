/* http.c - minimal HTTP handling for the PS5 Guard control page.
 *
 * Deliberately tiny: parse one request (request line, Content-Length, small
 * body), percent-decode query values, answer with Connection: close. No
 * keep-alive, no chunked bodies, no TLS. Every response closes the socket.
 */
#include "http.h"
#include "json.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_HEAD (24 * 1024)

static __thread int head_only = 0;

void http_set_head_only(int on)
{
    head_only = on;
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int http_send_all(int fd, const char *buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        off += (size_t)n;
    }
    return 0;
}

/* Case-insensitive prefix match (ASCII). */
static int ci_prefix(const char *s, const char *prefix)
{
    while (*prefix) {
        if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix))
            return 0;
        s++;
        prefix++;
    }
    return 1;
}

int http_read_request(int fd, http_req *r)
{
    /* Per-thread scratch so concurrent connections never share a buffer. */
    static __thread char buf[MAX_HEAD + HTTP_MAX_BODY + 2];
    size_t  used = 0;
    char   *head_end = NULL;
    size_t  head_len = 0;
    char   *line_end, *sp1, *sp2;
    ssize_t n;
    size_t  content_len = 0;
    int     has_content_len = 0;

    memset(r, 0, sizeof(*r));

    while (used < MAX_HEAD) {
        n = recv(fd, buf + used, MAX_HEAD - used, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        used += (size_t)n;
        buf[used] = '\0';
        head_end = strstr(buf, "\r\n\r\n");
        if (head_end) {
            head_len = (size_t)(head_end - buf) + 4;
            break;
        }
        head_end = strstr(buf, "\n\n");
        if (head_end) {
            head_len = (size_t)(head_end - buf) + 2;
            break;
        }
    }
    if (!head_end)
        return -2;

    /* Request line: METHOD SP target SP version CRLF */
    line_end = strpbrk(buf, "\r\n");
    if (!line_end)
        return -1;
    *line_end = '\0';

    sp1 = strchr(buf, ' ');
    if (!sp1)
        return -1;
    *sp1 = '\0';
    sp2 = strchr(sp1 + 1, ' ');
    if (!sp2)
        return -1;
    *sp2 = '\0';

    if (strlen(buf) == 0 || strlen(buf) >= sizeof(r->method))
        return -1;
    if (strlen(sp1 + 1) == 0 || strlen(sp1 + 1) >= sizeof(r->target))
        return -1;

    strcpy(r->method, buf);
    strcpy(r->target, sp1 + 1);

    /* Keep the raw header block so callers can read auth headers/cookies. */
    {
        const char *hs = line_end + 1;

        if (line_end[1] == '\n')
            hs = line_end + 2;
        if ((size_t)(head_end - hs) < sizeof(r->headers) && head_end >= hs) {
            size_t hl = (size_t)(head_end - hs);

            memcpy(r->headers, hs, hl);
            r->headers[hl] = '\0';
        }
    }

    /* Content-Length header (case-insensitive), bounded by head_end. */
    {
        const char *p = line_end + 1;
        while (p < head_end && (*p == '\r' || *p == '\n'))
            p++;
        while (p < head_end) {
            const char *nl = memchr(p, '\n', (size_t)(head_end - p));
            const char *le = nl ? nl : head_end;

            if ((size_t)(le - p) > 15 && ci_prefix(p, "content-length:")) {
                const char *q = p + 15;
                unsigned long long v = 0;

                while (q < le && (*q == ' ' || *q == '\t'))
                    q++;
                while (q < le && *q >= '0' && *q <= '9') {
                    v = v * 10 + (unsigned)(*q - '0');
                    if (v > 1000000ULL)
                        v = 1000001ULL;   /* clamp; rejected below */
                    q++;
                }
                content_len = (size_t)v;
                has_content_len = 1;
            }
            if (!nl)
                break;
            p = nl + 1;
        }
    }

    if (has_content_len && content_len > HTTP_MAX_BODY)
        return -3;

    /* Body: bytes already buffered after the head, then read the rest. */
    if (content_len > 0) {
        size_t have = used > head_len ? used - head_len : 0;
        size_t got  = have < content_len ? have : content_len;

        if (got)
            memcpy(r->body, buf + head_len, got);
        while (got < content_len) {
            n = recv(fd, r->body + got, content_len - got, 0);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                return -1;
            }
            if (n == 0)
                return -1;
            got += (size_t)n;
        }
        r->body_len = content_len;
        r->body[content_len] = '\0';
    }

    /* Split target into path + query. */
    {
        char *q = strchr(r->target, '?');
        if (q) {
            *q = '\0';
            if (strlen(q + 1) >= sizeof(r->query))
                return -1;
            strcpy(r->query, q + 1);
        }
        if (strlen(r->target) >= sizeof(r->path))
            return -1;
        strcpy(r->path, r->target);
    }
    return 0;
}

static const char *status_text(int code)
{
    switch (code) {
    case 200: return "OK";
    case 202: return "Accepted";
    case 204: return "No Content";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 413: return "Payload Too Large";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    case 429: return "Too Many Requests";
    default:  return "OK";
    }
}

int http_send_ex(int fd, int code, const char *content_type,
                 const char *extra_headers, const char *body, size_t len)
{
    char head[1024];
    int  hn;

    if (!content_type)
        content_type = "text/plain; charset=utf-8";
    if (!body)
        len = 0;

    hn = snprintf(head, sizeof(head),
                  "HTTP/1.1 %d %s\r\n"
                  "Content-Type: %s\r\n"
                  "Content-Length: %zu\r\n"
                  "Cache-Control: no-store\r\n"
                  "X-Content-Type-Options: nosniff\r\n"
                  "%s"
                  "Connection: close\r\n"
                  "\r\n",
                  code, status_text(code), content_type, len,
                  extra_headers ? extra_headers : "");
    if (hn <= 0 || (size_t)hn >= sizeof(head))
        return -1;
    if (http_send_all(fd, head, (size_t)hn) != 0)
        return -1;
    if (len && !head_only && http_send_all(fd, body, len) != 0)
        return -1;
    return 0;
}

int http_send(int fd, int code, const char *content_type,
              const char *body, size_t len)
{
    return http_send_ex(fd, code, content_type, NULL, body, len);
}

int http_send_json_ex(int fd, int code, const char *extra_headers,
                      const char *body, size_t len)
{
    return http_send_ex(fd, code, "application/json; charset=utf-8",
                        extra_headers, body, len);
}

int http_send_json(int fd, int code, const char *body, size_t len)
{
    return http_send_json_ex(fd, code, NULL, body, len);
}

int http_send_file(int fd, int code, const char *content_type,
                   const char *filename, const char *body, size_t len)
{
    char head[768];
    int  hn;

    if (!content_type)
        content_type = "application/octet-stream";
    if (!body)
        len = 0;
    if (!filename || !*filename)
        filename = "download";

    hn = snprintf(head, sizeof(head),
                  "HTTP/1.1 %d %s\r\n"
                  "Content-Type: %s\r\n"
                  "Content-Length: %zu\r\n"
                  "Content-Disposition: attachment; filename=\"%s\"\r\n"
                  "Cache-Control: no-store\r\n"
                  "X-Content-Type-Options: nosniff\r\n"
                  "Connection: close\r\n"
                  "\r\n",
                  code, status_text(code), content_type, len, filename);
    if (hn <= 0 || (size_t)hn >= sizeof(head))
        return -1;
    if (http_send_all(fd, head, (size_t)hn) != 0)
        return -1;
    if (len && !head_only && http_send_all(fd, body, len) != 0)
        return -1;
    return 0;
}

int http_send_error(int fd, int code, const char *msg)
{
    jbuf b;

    jb_init(&b);
    jb_puts(&b, "{\"ok\":false,\"error\":");
    jb_str(&b, msg ? msg : "error");
    jb_puts(&b, "}");
    if (b.oom) {
        static const char fallback[] = "{\"ok\":false,\"error\":\"oom\"}";
        jb_free(&b);
        return http_send_json(fd, 500, fallback, sizeof(fallback) - 1);
    }
    http_send_json(fd, code, b.data, b.len);
    jb_free(&b);
    return 0;
}

/* Case-insensitive (ASCII) name match against a "Name: value" line. */
int http_header_get(const http_req *r, const char *name, char *out, size_t outsz)
{
    const char *p;
    size_t      nlen;

    if (!out || outsz == 0)
        return -1;
    out[0] = '\0';
    if (!r || !name || !*name)
        return 0;
    nlen = strlen(name);
    p = r->headers;
    while (*p) {
        const char *nl = strchr(p, '\n');
        const char *le = nl ? nl : p + strlen(p);
        const char *q = p;

        if ((size_t)(le - p) > nlen + 1) {
            size_t i;
            int    eq = 1;

            for (i = 0; i < nlen; i++)
                if (tolower((unsigned char)q[i]) !=
                    tolower((unsigned char)name[i])) {
                    eq = 0;
                    break;
                }
            if (eq && q[nlen] == ':') {
                const char *v = q + nlen + 1;
                size_t      vl;

                while (v < le && (*v == ' ' || *v == '\t'))
                    v++;
                while (le > v && (le[-1] == '\r' || le[-1] == ' ' ||
                                  le[-1] == '\t'))
                    le--;
                vl = (size_t)(le - v);
                if (vl >= outsz)
                    return -1;
                memcpy(out, v, vl);
                out[vl] = '\0';
                return 1;
            }
        }
        if (!nl)
            break;
        p = nl + 1;
    }
    return 0;
}

/* Decode %XX / '+' inside a query value. Returns decoded length or -1. */
static int url_decode(const char *src, size_t slen, char *out, size_t outsz)
{
    size_t i, o = 0;

    for (i = 0; i < slen; i++) {
        int c = (unsigned char)src[i];
        if (c == '+') {
            c = ' ';
        } else if (c == '%') {
            int hi, lo;
            if (i + 2 >= slen)
                return -1;
            hi = hexval((unsigned char)src[i + 1]);
            lo = hexval((unsigned char)src[i + 2]);
            if (hi < 0 || lo < 0)
                return -1;
            c = (hi << 4) | lo;
            if (c == 0)          /* never allow an embedded NUL */
                return -1;
            i += 2;
        }
        if (o + 1 >= outsz)
            return -1;
        out[o++] = (char)c;
    }
    out[o] = '\0';
    return (int)o;
}

int http_query_get(const char *query, const char *key, char *out, size_t outsz)
{
    size_t klen;
    const char *p;

    if (!out || outsz == 0)
        return -1;
    out[0] = '\0';
    if (!query || !*query || !key)
        return 0;

    klen = strlen(key);
    p = query;
    while (*p) {
        const char *amp = strchr(p, '&');
        const char *eq;
        size_t plen = amp ? (size_t)(amp - p) : strlen(p);

        eq = memchr(p, '=', plen);
        if (eq && (size_t)(eq - p) == klen && strncmp(p, key, klen) == 0) {
            const char *val = eq + 1;
            size_t vlen = plen - (size_t)(eq - p) - 1;
            return url_decode(val, vlen, out, outsz) < 0 ? -1 : 1;
        }
        if (!amp)
            break;
        p = amp + 1;
    }
    return 0;
}
