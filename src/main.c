/* main.c - PS5 Guard v0.2 payload entry + HTTP server.
 *
 * Serves an embedded Arabic/English RTL/LTR web UI and a small JSON API on port 5920
 * (walks forward to 5921..5929 if busy). All scan/baseline/diff logic lives
 * in guard.c; this file only parses CLI/env and routes HTTP requests.
 *
 * The payload never writes outside GUARD_DATA (/data/ps5guard by default).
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
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Generated at build time from web/index.html by `xxd -i -n GUARD_UI_HTML`. */
extern unsigned char GUARD_UI_HTML[];
extern unsigned int  GUARD_UI_HTML_len;

static void usage(const char *argv0)
{
    printf("usage: %s [--data DIR] [--port N] [--bind ADDR] [--roots CSV]\n"
           "          [--no-autoscan] [--autoscan-delay-ms N]\n"
           "env: GUARD_DATA, GUARD_PORT, GUARD_BIND, GUARD_ROOTS,\n"
           "     GUARD_NO_AUTOSCAN, GUARD_SYSROOT\n", argv0);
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

/* ---- API handlers ----------------------------------------------------- */

static void send_ui(int fd)
{
    http_send(fd, 200, "text/html; charset=utf-8",
              (const char *)GUARD_UI_HTML, GUARD_UI_HTML_len);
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
    int64_t epoch = 0;
    int     files = 0;
    jbuf    b;

    if (guard_make_baseline(tstr, sizeof(tstr), &epoch, &files, err,
                            sizeof(err)) != 0) {
        if (strcmp(err, "scan first") == 0)
            http_send_error(fd, 409, "scan first");
        else
            http_send_error(fd, 500, err[0] ? err : "failed to write baseline");
        return;
    }
    jb_init(&b);
    jb_printf(&b, "{\"ok\":true,\"files\":%d,\"time\":", files);
    jb_str(&b, tstr);
    jb_printf(&b, ",\"time_epoch\":%lld}", (long long)epoch);
    if (b.oom) {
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

/* ---- request dispatch -------------------------------------------------- */

static int is_get_or_head(const http_req *r)
{
    return strcmp(r->method, "GET") == 0 || strcmp(r->method, "HEAD") == 0;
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

    if (strcmp(req.path, "/api/status") == 0) {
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
        } else if (strcmp(argv[i], "--no-autoscan") == 0) {
            opt.no_autoscan = 1;
        } else if (strcmp(argv[i], "--autoscan-delay-ms") == 0 &&
                   i + 1 < argc) {
            int ms = atoi(argv[++i]);

            if (ms < 0) {
                printf("ps5-guard: invalid --autoscan-delay-ms\n");
                return 2;
            }
            opt.autoscan_delay_ms = ms;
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

    printf("ps5-guard %s: ready on http://%s:%d/ (data %s, autoscan %s)\n",
           GUARD_VERSION, bind_addr, port, guard_data_dir(),
           guard_autoscan_enabled() ? "on" : "off");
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
        if (pthread_create(&tid, NULL, client_thread, arg) != 0) {
            free(arg);
            close(fd);
        }
    }
    return 0;
}
