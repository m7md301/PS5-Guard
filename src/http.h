/* http.h - minimal blocking HTTP handling (one request per connection). */
#ifndef GUARD_HTTP_H
#define GUARD_HTTP_H

#include <stddef.h>

#define HTTP_MAX_BODY 4096

typedef struct {
    char   method[8];      /* "GET" / "POST" / "HEAD" */
    char   target[2048];   /* raw request target */
    char   path[1024];     /* target without the query string */
    char   query[2048];    /* query string without '?' (may be empty) */
    char   headers[8192];  /* raw request header lines (without request line) */
    char   body[HTTP_MAX_BODY + 1]; /* request body (POST) */
    size_t body_len;
} http_req;

/* Read one request (head + Content-Length body). Returns 0 on success,
 * -1 on closed/garbage socket, -2 when the head is too large, -3 when the
 * body is larger than HTTP_MAX_BODY. */
int http_read_request(int fd, http_req *r);

/* Write everything or fail. Returns 0 on success. */
int http_send_all(int fd, const char *buf, size_t len);

/* When set for the current thread, http_send* sends headers (with the real
 * Content-Length) but no body. Used to answer HEAD requests correctly. */
void http_set_head_only(int on);

/* Send a complete response (adds Content-Length and Connection: close). */
int http_send(int fd, int code, const char *content_type,
              const char *body, size_t len);

int http_send_json(int fd, int code, const char *body, size_t len);

/* Same as http_send / http_send_json but injects `extra_headers` (each line
 * must end with CRLF) after the common headers, e.g. Set-Cookie. */
int http_send_ex(int fd, int code, const char *content_type,
                 const char *extra_headers, const char *body, size_t len);
int http_send_json_ex(int fd, int code, const char *extra_headers,
                      const char *body, size_t len);
int http_send_error(int fd, int code, const char *msg);

/* Find header `name` (case-insensitive) in the raw header block and copy its
 * trimmed value into `out`. Returns 1 when found, 0 when missing, -1 when the
 * value is longer than outsz. */
int http_header_get(const http_req *r, const char *name, char *out, size_t outsz);

int http_send_file(int fd, int code, const char *content_type,
                   const char *filename, const char *body, size_t len);

/* Percent-decode query parameter `key` into `out`.
 * Returns 1 when found, 0 when absent, -1 when invalid/too long. */
int http_query_get(const char *query, const char *key, char *out, size_t outsz);

#endif /* GUARD_HTTP_H */
