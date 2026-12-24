/* guard.h - PS5 Guard v0.2 core: config, scan, baseline, diff, report,
 * autoload audit and trust-list (rules) status.
 *
 * All state lives in guard.c behind one mutex. main.c is only HTTP + startup.
 */
#ifndef GUARD_H
#define GUARD_H

#include <stddef.h>
#include <stdint.h>

#include "json.h"

#define GUARD_VERSION "0.2.0"
#define GUARD_MAX_PATH 1024

typedef struct {
    const char *data_dir;      /* NULL -> GUARD_DATA -> default             */
    int         port;          /* 0 -> GUARD_PORT -> guard.ini -> 5920      */
    const char *roots_csv;     /* NULL -> GUARD_ROOTS -> guard.ini -> def   */
    const char *bind;          /* NULL -> GUARD_BIND -> "0.0.0.0"           */
    int         no_autoscan;   /* 1 -> never auto-scan this run             */
    int         autoscan_delay_ms; /* 0 -> 3000                             */
} guard_options;

/* Initialize data dir/config, load baseline + cached report.
 * Returns 0 on success, -1 when the data directory is unusable. */
int guard_init(const guard_options *opt);

/* Immutable-after-init getters. */
const char *guard_bind_addr(void);
const char *guard_data_dir(void);
int         guard_base_port(void);
int         guard_autoscan_enabled(void);
int         guard_autoscan_delay_ms(void);

/* Port the HTTP server actually bound (after walking forward if busy). */
void guard_set_bound_port(int port);

/* GET /api/status payload. Returns 0 or -1 on allocation failure. */
int guard_status_json(jbuf *b);

/* GET /api/autoload payload: pldmgr / OnionHEN / etaHEN autoload audit with
 * hashes and trust-list flags. Paths are prefixed by GUARD_SYSROOT (env). */
int guard_autoload_json(jbuf *b);

/* GET /api/rules and POST /api/rules/reload payload: re-reads the two rules
 * files from disk and reports their hash counts + mtimes. */
int guard_rules_json(jbuf *b);

/* Latest report (malloc'd, NUL-terminated). NULL when there is none.
 * Caller frees. */
char *guard_report_copy(size_t *len);

/* Start a background scan. Returns 0 accepted, 1 already scanning,
 * -1 error (err filled). */
int guard_start_scan(char *err, size_t errsz);

/* Startup auto-scan hook: scans once if enabled && baseline exists. */
void guard_autoscan_tick(void);

/* Persist enabled= in guard.ini (other keys/lines kept) and update state.
 * Returns 0 on success, -1 on failure (err filled). */
int guard_set_enabled(int enabled, char *err, size_t errsz);
int guard_enabled_get(void);
int64_t guard_enabled_time(void);

/* Write baseline.json from the latest completed scan and use it from now on.
 * Returns 0, or -1 with err "scan first" (or a write error). */
int guard_make_baseline(char *time_out, size_t time_sz, int64_t *epoch_out,
                        int *files_out, char *err, size_t errsz);

#endif /* GUARD_H */
