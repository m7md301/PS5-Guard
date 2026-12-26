/* main.c - PS5 Guard v0.3 payload entry + HTTP server.
 *
 * Serves an embedded Arabic/English RTL/LTR web UI (Gotham theme) and a JSON
 * API on port 5920 (walks forward to 5929 if busy). Every /api/… endpoint
 * except /api/auth, /api/login and /api/logout requires the API key from
 * guard.ini (X-API-Key header, Authorization: Bearer, ?key= or the session
 * cookie set by /api/login).
 *
 * All scan/baseline/diff logic lives in guard.c; this file only parses
 * CLI/env, checks auth and routes HTTP requests. The payload never writes
 * outside GUARD_DATA (/data/ps5guard by default).
 */
#define _GNU_SOURCE
#include "guard.h"
#include "http.h"
#include "json.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Generated at build time from web/index.html by `xxd -i -n GUARD_UI_HTML`. */
extern unsigned char GUARD_UI_HTML[];
extern unsigned int  GUARD_UI_HTML_len;

static void usage(const char *argv0)
{
    printf("usage: %s [--data DIR] [--port N] [--bind ADDR] [--roots CSV]\n"
           "          [--config-paths CSV] [--no-autoscan] [--no-auth]\n"
           "          [--autoscan-delay-ms N] [--watch-interval N]\n"
           "env: GUARD_DATA, GUARD_PORT, GUARD_BIND, GUARD_ROOTS,\n"
           "     GUARD_CONFIG_PATHS, GUARD_NO_AUTOSCAN, GUARD_AUTH,\n"
           "     GUARD_WATCH_INTERVAL, GUARD_SYSROOT\n", argv0);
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

/* Tolerant parser for {"enabled": true|false|1|0}. Returns 0 on success. */
static int parse_enabled_body(const char *body, int *out)
{
    const char *p;

    if (!body)
        return -1;
    p = strstr(body, "\"enabled\"");
    if (!p)
        return -1;
    p += 9;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;
    if (*p != ':')
        return -1;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;
    if (strncmp(p, "true", 4) == 0) {
        *out = 1;
        return 0;
    }
    if (strncmp(p, "false", 5) == 0) {
        *out = 0;
        return 0;
    }
    if (*p == '1') {
        *out = 1;
        return 0;
    }
    if (*p == '0') {
        *out = 0;
        return 0;
    }
    return -1;
}

/* Tolerant {"key": <integer>} extractor. Returns 0 on success. */
static int parse_int_body(const char *body, const char *key, int *out)
{
    char        pat[80];
    const char *p;
    char       *end = NULL;
    long        v;

    if (!body || !out)
        return -1;
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(body, pat);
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
    v = strtol(p, &end, 10);
    if (end == p || v < -2147483647L || v > 2147483647L)
        return -1;
    *out = (int)v;
    return 0;
}

/* Tolerant {"key":"string"} extractor (handles \" \\ \/ \n \r \t). */
static int json_get_string(const char *body, const char *key, char *out,
                           size_t outsz)
{
    char        pat[80];
    const char *p;
    size_t      o = 0;

    if (!body || !out || outsz == 0)
        return -1;
    out[0] = '\0';
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(body, pat);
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
    while (*p) {
        unsigned char c = (unsigned char)*p++;

        if (c == '"') {
            out[o] = '\0';
            return 0;
        }
        if (c == '\\') {
            c = (unsigned char)*p++;
            switch (c) {
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'u': {
                int i;

                for (i = 0; i < 4 && p[i]; i++)
                    ;
                p += i;
                c = '?';
                break;
            }
            default: break;
            }
        }
        if (o + 1 >= outsz)
            return -1;
        out[o++] = (char)c;
    }
    return -1;
}

static int ct_equal(const char *a, const char *b)
{
    size_t la, lb, i;
    unsigned char d = 0;

    if (!a || !b)
        return 0;
    la = strlen(a);
    lb = strlen(b);
    if (la != lb || la == 0)
        return 0;
    for (i = 0; i < la; i++)
        d |= (unsigned char)(a[i] ^ b[i]);
    return d == 0;
}

/* Extract one cookie value from the Cookie: header. */
static int cookie_get(const http_req *r, const char *name, char *out,
                      size_t outsz)
{
    char        hdr[2048];
    const char *p;
    size_t      nlen = strlen(name);

    out[0] = '\0';
    if (http_header_get(r, "Cookie", hdr, sizeof(hdr)) != 1)
        return 0;
    p = hdr;
    while (*p) {
        const char *semi;
        const char *eq;
        size_t      klen;

        while (*p == ' ' || *p == ';' || *p == '\t')
            p++;
        semi = strchr(p, ';');
        eq = strchr(p, '=');
        if (!semi)
            semi = p + strlen(p);
        if (eq && eq < semi) {
            klen = (size_t)(eq - p);
            if (klen == nlen && strncmp(p, name, nlen) == 0) {
                size_t vl = (size_t)(semi - eq - 1);

                while (vl > 0 && (eq[1 + vl - 1] == ' ' ||
                                  eq[1 + vl - 1] == '\t'))
                    vl--;
                if (vl >= outsz)
                    return -1;
                memcpy(out, eq + 1, vl);
                out[vl] = '\0';
                return 1;
            }
        }
        p = semi;
    }
    return 0;
}

/* Authenticated? Always true when auth is disabled. Accepts:
 *   X-API-Key: <key>
 *   Authorization: Bearer <key>
 *   Cookie: guard_session=<session token>
 *   ?key=<key>   (for scripts)
 */
static int request_authed(const http_req *r)
{
    char v[512];
    char q[256];

    if (!guard_auth_required())
        return 1;
    if (http_header_get(r, "X-API-Key", v, sizeof(v)) == 1 &&
        ct_equal(v, guard_api_key()))
        return 1;
    if (http_header_get(r, "Authorization", v, sizeof(v)) == 1 &&
        strncasecmp(v, "Bearer ", 7) == 0 &&
        ct_equal(v + 7, guard_api_key()))
        return 1;
    if (cookie_get(r, "guard_session", v, sizeof(v)) == 1 &&
        ct_equal(v, guard_session_token()))
        return 1;
    if (http_query_get(r->query, "key", q, sizeof(q)) == 1 &&
        ct_equal(q, guard_api_key()))
        return 1;
    return 0;
}

/* ---- API handlers ----------------------------------------------------- */

static void send_ui(int fd)
{
    http_send(fd, 200, "text/html; charset=utf-8",
              (const char *)GUARD_UI_HTML, GUARD_UI_HTML_len);
}

static void handle_auth(int fd, const http_req *req)
{
    jbuf b;

    jb_init(&b);
    jb_puts(&b, "{\"ok\":true,\"version\":");
    jb_str(&b, GUARD_VERSION);
    jb_printf(&b, ",\"auth_required\":%s,\"authenticated\":%s}",
              guard_auth_required() ? "true" : "false",
              request_authed(req) ? "true" : "false");
    if (b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_login(int fd, const http_req *req)
{
    char key[256];
    char cookie[256];
    static const char okbody[] = "{\"ok\":true}";

    if (!guard_auth_required()) {
        http_send_json(fd, 200, okbody, sizeof(okbody) - 1);
        return;
    }
    if (json_get_string(req->body, "key", key, sizeof(key)) != 0 ||
        !ct_equal(key, guard_api_key())) {
        usleep(350000);            /* slow down guessing attempts */
        http_send_error(fd, 401, "invalid key");
        return;
    }
    snprintf(cookie, sizeof(cookie),
             "Set-Cookie: guard_session=%s; Path=/; HttpOnly; SameSite=Strict; "
             "Max-Age=2592000\r\n", guard_session_token());
    http_send_json_ex(fd, 200, cookie, okbody, sizeof(okbody) - 1);
}

static void handle_logout(int fd)
{
    static const char body[] = "{\"ok\":true}";
    static const char cookie[] =
        "Set-Cookie: guard_session=; Path=/; HttpOnly; SameSite=Strict; "
        "Max-Age=0\r\n";

    http_send_json_ex(fd, 200, cookie, body, sizeof(body) - 1);
}

static void handle_status(int fd)
{
    jbuf b;

    jb_init(&b);
    if (guard_status_json(&b) != 0 || b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_report(int fd)
{
    size_t len = 0;
    char  *json = guard_report_copy(&len);

    if (!json) {
        http_send_error(fd, 404, "no report yet");
        return;
    }
    http_send_json(fd, 200, json, len);
    free(json);
}

static void handle_scan(int fd)
{
    char err[256] = "";
    int  rc = guard_start_scan(err, sizeof(err));

    if (rc == 0) {
        static const char body[] = "{\"ok\":true,\"started\":true}";

        http_send_json(fd, 202, body, sizeof(body) - 1);
    } else if (rc == 1) {
        http_send_error(fd, 409, "scan in progress");
    } else {
        http_send_error(fd, 500, err[0] ? err : "failed to start scan");
    }
}

static void handle_enabled(int fd, const http_req *req)
{
    char err[256] = "";
    char tstr[64];
    int  enabled = 0;
    int64_t t;
    jbuf b;

    if (parse_enabled_body(req->body, &enabled) != 0) {
        http_send_error(fd, 400,
                        "invalid JSON body, expected {\"enabled\":true|false}");
        return;
    }
    if (guard_set_enabled(enabled, err, sizeof(err)) != 0) {
        http_send_error(fd, 500, err[0] ? err : "failed to persist guard.ini");
        return;
    }
    t = guard_enabled_time();
    fmt_local(t, tstr, sizeof(tstr));

    jb_init(&b);
    jb_printf(&b, "{\"ok\":true,\"enabled\":%s,\"enabled_time\":%lld,"
                  "\"enabled_time_text\":",
              enabled ? "true" : "false", (long long)t);
    jb_str(&b, tstr);
    jb_putc(&b, '}');
    if (b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_baseline(int fd)
{
    char    err[256] = "";
    char    tstr[64] = "";
    char    sha[65] = "";
    int64_t epoch = 0;
    int     files = 0;
    jbuf    b;

    if (guard_make_baseline(tstr, sizeof(tstr), &epoch, &files, sha,
                            sizeof(sha), err, sizeof(err)) != 0) {
        if (strcmp(err, "scan first") == 0)
            http_send_error(fd, 409, "scan first");
        else
            http_send_error(fd, 500, err[0] ? err : "failed to write baseline");
        return;
    }
    jb_init(&b);
    jb_printf(&b, "{\"ok\":true,\"files\":%d,\"time\":", files);
    jb_str(&b, tstr);
    jb_printf(&b, ",\"time_epoch\":%lld,\"sha256\":", (long long)epoch);
    jb_str(&b, sha);
    jb_puts(&b, ",\"hmac\":");
    jb_str(&b, guard_baseline_hmac());
    jb_puts(&b, ",\"hmac_algo\":\"HMAC-SHA256\"");
    jb_putc(&b, '}');
    if (b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_history(int fd, const http_req *req)
{
    jbuf b;
    char lim[16] = "20";
    int  n;

    (void)http_query_get(req->query, "limit", lim, sizeof(lim));
    n = atoi(lim);
    jb_init(&b);
    if (guard_history_json(&b, n) != 0 || b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_sysaudit(int fd)
{
    jbuf b;

    jb_init(&b);
    if (guard_sysaudit_json(&b) != 0 || b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_autoload(int fd)
{
    jbuf b;

    jb_init(&b);
    if (guard_autoload_json(&b) != 0 || b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_rules(int fd)
{
    jbuf b;

    jb_init(&b);
    if (guard_rules_json(&b) != 0 || b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_trust(int fd, const http_req *req)
{
    char sha[128] = "", verdict[16] = "good", name[200] = "";
    char err[256] = "";
    int  added = 0;
    jbuf b;

    if (json_get_string(req->body, "sha256", sha, sizeof(sha)) != 0) {
        http_send_error(fd, 400, "missing sha256");
        return;
    }
    json_get_string(req->body, "verdict", verdict, sizeof(verdict));
    json_get_string(req->body, "name", name, sizeof(name));
    if (guard_trust_add(sha, verdict, name, &added, err, sizeof(err)) != 0) {
        http_send_error(fd, 400, err[0] ? err : "bad sha256");
        return;
    }
    jb_init(&b);
    jb_puts(&b, "{\"ok\":true,\"added\":");
    jb_puts(&b, added ? "true" : "false");
    jb_puts(&b, ",\"verdict\":");
    jb_str(&b, strcmp(verdict, "bad") == 0 ? "bad" : "good");
    jb_puts(&b, ",\"sha256\":");
    jb_str(&b, sha);
    jb_putc(&b, '}');
    if (b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_quarantine_list(int fd)
{
    jbuf b;

    jb_init(&b);
    if (guard_quarantine_json(&b) != 0 || b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

/* Trigger a manual scan after a quarantine change; ignore a busy scanner. */
static void rescan_after_action(void)
{
    char err[128] = "";

    guard_start_scan(err, sizeof(err));   /* 1 = already scanning: fine */
}

static void handle_quarantine_add(int fd, const http_req *req)
{
    char path[GUARD_MAX_PATH] = "";
    char err[256] = "";
    int  rc;
    jbuf b;

    if (json_get_string(req->body, "path", path, sizeof(path)) != 0 || !path[0]) {
        http_send_error(fd, 400, "missing path");
        return;
    }
    rc = guard_quarantine_move(path, "manual", err, sizeof(err));
    if (rc != 0) {
        http_send_error(fd, 400, err[0] ? err : "quarantine failed");
        return;
    }
    rescan_after_action();
    jb_init(&b);
    jb_puts(&b, "{\"ok\":true,\"path\":");
    jb_str(&b, path);
    jb_puts(&b, ",\"scan_requested\":true}");
    if (b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_quarantine_restore(int fd, const http_req *req)
{
    char id[128] = "";
    char err[256] = "";
    static const char *prefix = "{\"ok\":true,\"id\":";
    jbuf b;

    if (json_get_string(req->body, "id", id, sizeof(id)) != 0 || !id[0]) {
        http_send_error(fd, 400, "missing id");
        return;
    }
    if (guard_quarantine_restore(id, err, sizeof(err)) != 0) {
        http_send_error(fd, 409, err[0] ? err : "restore failed");
        return;
    }
    rescan_after_action();
    jb_init(&b);
    jb_puts(&b, prefix);
    jb_str(&b, id);
    jb_puts(&b, ",\"scan_requested\":true}");
    if (b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_quarantine_delete(int fd, const http_req *req)
{
    char id[128] = "";
    char err[256] = "";
    jbuf b;

    if (json_get_string(req->body, "id", id, sizeof(id)) != 0 || !id[0]) {
        http_send_error(fd, 400, "missing id");
        return;
    }
    if (guard_quarantine_delete(id, err, sizeof(err)) != 0) {
        http_send_error(fd, 404, err[0] ? err : "delete failed");
        return;
    }
    jb_init(&b);
    jb_puts(&b, "{\"ok\":true,\"id\":");
    jb_str(&b, id);
    jb_putc(&b, '}');
    if (b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_ports(int fd)
{
    jbuf b;

    jb_init(&b);
    if (guard_ports_json(&b) != 0 || b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_toggle(int fd, const http_req *req, int is_gate)
{
    int  enabled = 0;
    char err[256] = "";
    jbuf b;

    if (parse_enabled_body(req->body, &enabled) != 0) {
        http_send_error(fd, 400,
                        "invalid JSON body, expected {\"enabled\":true|false}");
        return;
    }
    if ((is_gate ? guard_set_gate(enabled, err, sizeof(err))
                 : guard_set_watch(enabled, err, sizeof(err))) != 0) {
        http_send_error(fd, 500, err[0] ? err : "failed to persist guard.ini");
        return;
    }
    jb_init(&b);
    jb_printf(&b, "{\"ok\":true,\"enabled\":%s}",
              enabled ? "true" : "false");
    if (b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

static void handle_schedule(int fd, const http_req *req)
{
    int  interval = -1;
    char err[256] = "";
    jbuf b;

    if (parse_int_body(req->body, "interval_s", &interval) != 0) {
        http_send_error(fd, 400,
                        "invalid JSON body, expected {\"interval_s\":N}");
        return;
    }
    if (interval < 0 || interval > 604800) {
        http_send_error(fd, 400, "interval out of range (0..604800)");
        return;
    }
    if (guard_set_schedule(interval, err, sizeof(err)) != 0) {
        http_send_error(fd, 500,
                        err[0] ? err : "failed to persist guard.ini");
        return;
    }
    jb_init(&b);
    jb_printf(&b, "{\"ok\":true,\"interval_s\":%d}", interval);
    if (b.oom) {
        jb_free(&b);
        http_send_error(fd, 500, "out of memory");
        return;
    }
    http_send_json(fd, 200, b.data, b.len);
    jb_free(&b);
}

/* ---- request dispatch -------------------------------------------------- */

static int is_get_or_head(const http_req *r)
{
    return strcmp(r->method, "GET") == 0 || strcmp(r->method, "HEAD") == 0;
}

static int is_public_api(const char *path)
{
    return strcmp(path, "/api/auth") == 0 || strcmp(path, "/api/login") == 0 ||
           strcmp(path, "/api/logout") == 0;
}

static void handle_client(int fd)
{
    http_req req;
    int      rc;

    rc = http_read_request(fd, &req);
    if (rc != 0) {
        if (rc == -2 || rc == -3)
            http_send_error(fd, 413, "request too large");
        return;
    }
    if (strcmp(req.method, "GET") != 0 && strcmp(req.method, "POST") != 0 &&
        strcmp(req.method, "HEAD") != 0) {
        http_send_error(fd, 405, "method not allowed");
        return;
    }
    http_set_head_only(strcmp(req.method, "HEAD") == 0);

    if (strncmp(req.path, "/api/", 5) != 0) {
        if (strcmp(req.path, "/") == 0 || strcmp(req.path, "/index.html") == 0)
            send_ui(fd);
        else if (strcmp(req.path, "/favicon.ico") == 0)
            http_send(fd, 204, NULL, NULL, 0);
        else
            http_send_error(fd, 404, "not found");
        return;
    }

    if (!is_public_api(req.path) && !request_authed(&req)) {
        http_send_error(fd, 401, "unauthorized");
        return;
    }

    if (strcmp(req.path, "/api/auth") == 0) {
        if (!is_get_or_head(&req)) {
            http_send_error(fd, 405, "use GET");
            return;
        }
        handle_auth(fd, &req);
    } else if (strcmp(req.path, "/api/login") == 0) {
        if (strcmp(req.method, "POST") != 0) {
            http_send_error(fd, 405, "use POST");
            return;
        }
        handle_login(fd, &req);
    } else if (strcmp(req.path, "/api/logout") == 0) {
        if (strcmp(req.method, "POST") != 0) {
            http_send_error(fd, 405, "use POST");
            return;
        }
        handle_logout(fd);
    } else if (strcmp(req.path, "/api/status") == 0) {
        if (!is_get_or_head(&req)) {
            http_send_error(fd, 405, "use GET");
            return;
        }
        handle_status(fd);
    } else if (strcmp(req.path, "/api/report") == 0) {
        if (!is_get_or_head(&req)) {
            http_send_error(fd, 405, "use GET");
            return;
        }
        handle_report(fd);
    } else if (strcmp(req.path, "/api/history") == 0) {
        if (!is_get_or_head(&req)) {
            http_send_error(fd, 405, "use GET");
            return;
        }
        handle_history(fd, &req);
    } else if (strcmp(req.path, "/api/scan") == 0) {
        if (strcmp(req.method, "POST") != 0) {
            http_send_error(fd, 405, "use POST");
            return;
        }
        handle_scan(fd);
    } else if (strcmp(req.path, "/api/enabled") == 0) {
        if (strcmp(req.method, "POST") != 0) {
            http_send_error(fd, 405, "use POST");
            return;
        }
        handle_enabled(fd, &req);
    } else if (strcmp(req.path, "/api/baseline") == 0) {
        if (strcmp(req.method, "POST") != 0) {
            http_send_error(fd, 405, "use POST");
            return;
        }
        handle_baseline(fd);
    } else if (strcmp(req.path, "/api/autoload") == 0) {
        if (!is_get_or_head(&req)) {
            http_send_error(fd, 405, "use GET");
            return;
        }
        handle_autoload(fd);
    } else if (strcmp(req.path, "/api/sysaudit") == 0) {
        if (!is_get_or_head(&req)) {
            http_send_error(fd, 405, "use GET");
            return;
        }
        handle_sysaudit(fd);
    } else if (strcmp(req.path, "/api/rules") == 0) {
        if (!is_get_or_head(&req)) {
            http_send_error(fd, 405, "use GET");
            return;
        }
        handle_rules(fd);
    } else if (strcmp(req.path, "/api/rules/reload") == 0) {
        if (strcmp(req.method, "POST") != 0) {
            http_send_error(fd, 405, "use POST");
            return;
        }
        handle_rules(fd);
    } else if (strcmp(req.path, "/api/trust") == 0) {
        if (strcmp(req.method, "POST") != 0) {
            http_send_error(fd, 405, "use POST");
            return;
        }
        handle_trust(fd, &req);
    } else if (strcmp(req.path, "/api/quarantine") == 0) {
        if (is_get_or_head(&req))
            handle_quarantine_list(fd);
        else if (strcmp(req.method, "POST") == 0)
            handle_quarantine_add(fd, &req);
        else
            http_send_error(fd, 405, "use GET or POST");
    } else if (strcmp(req.path, "/api/quarantine/restore") == 0) {
        if (strcmp(req.method, "POST") != 0) {
            http_send_error(fd, 405, "use POST");
            return;
        }
        handle_quarantine_restore(fd, &req);
    } else if (strcmp(req.path, "/api/quarantine/delete") == 0) {
        if (strcmp(req.method, "POST") != 0) {
            http_send_error(fd, 405, "use POST");
            return;
        }
        handle_quarantine_delete(fd, &req);
    } else if (strcmp(req.path, "/api/ports") == 0) {
        if (!is_get_or_head(&req)) {
            http_send_error(fd, 405, "use GET");
            return;
        }
        handle_ports(fd);
    } else if (strcmp(req.path, "/api/watch") == 0) {
        if (strcmp(req.method, "POST") != 0) {
            http_send_error(fd, 405, "use POST");
            return;
        }
        handle_toggle(fd, &req, 0);
    } else if (strcmp(req.path, "/api/gate") == 0) {
        if (strcmp(req.method, "POST") != 0) {
            http_send_error(fd, 405, "use POST");
            return;
        }
        handle_toggle(fd, &req, 1);
    } else if (strcmp(req.path, "/api/schedule") == 0) {
        if (strcmp(req.method, "POST") != 0) {
            http_send_error(fd, 405, "use POST");
            return;
        }
        handle_schedule(fd, &req);
    } else {
        http_send_error(fd, 404, "unknown endpoint");
    }
}

static void *client_thread(void *arg)
{
    int fd = *(int *)arg;

    free(arg);
    pthread_detach(pthread_self());
    handle_client(fd);
    close(fd);
    return NULL;
}

/* Startup auto-scan timer: waits, then scans once if enabled + baseline. */
static void *autoscan_thread(void *arg)
{
    int left = (int)(intptr_t)arg;

    while (left > 0) {
        int             step = left > 100 ? 100 : left;
        struct timespec ts;

        ts.tv_sec = step / 1000;
        ts.tv_nsec = (long)(step % 1000) * 1000000L;
        nanosleep(&ts, NULL);
        left -= step;
    }
    guard_autoscan_tick();
    return NULL;
}

/* Watch thread: cheap stat-only check, ticking once per second. */
static void *watch_thread(void *arg)
{
    (void)arg;
    for (;;) {
        struct timespec ts = {1, 0};

        guard_watch_tick();
        guard_schedule_tick();
        nanosleep(&ts, NULL);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    guard_options opt;
    int           srv, one = 1, i;
    int           base, port = 0, bound = 0;
    struct sockaddr_in addr;
    const char   *bind_addr;

    memset(&opt, 0, sizeof(opt));
    setvbuf(stdout, NULL, _IOLBF, 0);   /* logs stay useful when redirected */

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--data") == 0 && i + 1 < argc) {
            opt.data_dir = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            int p = atoi(argv[++i]);

            if (p <= 0 || p >= 65536) {
                printf("ps5-guard: invalid --port\n");
                return 2;
            }
            opt.port = p;
        } else if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            opt.bind = argv[++i];
        } else if (strcmp(argv[i], "--roots") == 0 && i + 1 < argc) {
            opt.roots_csv = argv[++i];
        } else if (strcmp(argv[i], "--config-paths") == 0 && i + 1 < argc) {
            opt.config_csv = argv[++i];
        } else if (strcmp(argv[i], "--no-autoscan") == 0) {
            opt.no_autoscan = 1;
        } else if (strcmp(argv[i], "--no-auth") == 0) {
            opt.no_auth = 1;
        } else if (strcmp(argv[i], "--autoscan-delay-ms") == 0 &&
                   i + 1 < argc) {
            int ms = atoi(argv[++i]);

            if (ms < 0) {
                printf("ps5-guard: invalid --autoscan-delay-ms\n");
                return 2;
            }
            opt.autoscan_delay_ms = ms;
        } else if (strcmp(argv[i], "--watch-interval") == 0 &&
                   i + 1 < argc) {
            int s = atoi(argv[++i]);

            if (s <= 0) {
                printf("ps5-guard: invalid --watch-interval\n");
                return 2;
            }
            opt.watch_interval_s = s;
        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            printf("ps5-guard: unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    signal(SIGPIPE, SIG_IGN);

    if (guard_init(&opt) != 0)
        return 1;

    if (guard_autoscan_enabled()) {
        pthread_t tid;

        if (pthread_create(&tid, NULL, autoscan_thread,
                           (void *)(intptr_t)guard_autoscan_delay_ms()) == 0)
            pthread_detach(tid);
        else
            printf("ps5-guard: could not start auto-scan timer\n");
    }
    {
        pthread_t wtd;

        if (pthread_create(&wtd, NULL, watch_thread, NULL) == 0)
            pthread_detach(wtd);
        else
            printf("ps5-guard: could not start watch thread\n");
    }

    srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        printf("ps5-guard: socket() failed: %s\n", strerror(errno));
        return 1;
    }
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    bind_addr = guard_bind_addr();
    if (inet_pton(AF_INET, bind_addr, &addr.sin_addr) != 1)
        addr.sin_addr.s_addr = htonl(INADDR_ANY);

    base = guard_base_port();
    for (port = base; port < base + 10 && port < 65536; port++) {
        addr.sin_port = htons((unsigned short)port);
        if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            bound = 1;
            break;
        }
        if (errno != EADDRINUSE && errno != EACCES) {
            printf("ps5-guard: bind(%s:%d) failed: %s\n", bind_addr, port,
                   strerror(errno));
            close(srv);
            return 1;
        }
    }
    if (!bound) {
        printf("ps5-guard: no free port in %d..%d\n", base, base + 9);
        close(srv);
        return 1;
    }
    if (port != base)
        printf("ps5-guard: port %d busy, using %d\n", base, port);
    if (listen(srv, 16) < 0) {
        printf("ps5-guard: listen() failed: %s\n", strerror(errno));
        close(srv);
        return 1;
    }
    guard_set_bound_port(port);

    printf("ps5-guard %s: ready on http://%s:%d/ (data %s, autoscan %s, auth %s)\n",
           GUARD_VERSION, bind_addr, port, guard_data_dir(),
           guard_autoscan_enabled() ? "on" : "off",
           guard_auth_required() ? "on" : "off");
    fflush(stdout);

    for (;;) {
        struct sockaddr_in peer;
        socklen_t          plen = sizeof(peer);
        int                fd = accept(srv, (struct sockaddr *)&peer, &plen);
        int               *arg;
        pthread_t          tid;

        if (fd < 0) {
            if (errno == EINTR)
                continue;
            usleep(1000);
            continue;
        }
        arg = malloc(sizeof(*arg));
        if (!arg) {
            close(fd);
            continue;
        }
        *arg = fd;
        {
            pthread_attr_t attr;
            int            rc;

            /* The console's default thread stack is small; API handlers such
             * as the system audit need more headroom than that. */
            pthread_attr_init(&attr);
            pthread_attr_setstacksize(&attr, 1024u * 1024u);
            rc = pthread_create(&tid, &attr, client_thread, arg);
            pthread_attr_destroy(&attr);
            if (rc != 0) {
                free(arg);
                close(fd);
            }
        }
    }
    return 0;
}
