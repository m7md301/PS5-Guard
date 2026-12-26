/* guard.h - PS5 Guard v0.3 core: config, scan, baseline, diff, report,
 * autoload audit, trust lists, config watch, quarantine, watch mode, ports.
 *
 * All state lives in guard.c behind one mutex. main.c is only HTTP + startup.
 */
#ifndef GUARD_H
#define GUARD_H

#include <stddef.h>
#include <stdint.h>

#include "json.h"

#define GUARD_VERSION "1.1.1"
#define GUARD_MAX_PATH 1024

typedef struct {
    const char *data_dir;      /* NULL -> GUARD_DATA -> default             */
    int         port;          /* 0 -> GUARD_PORT -> guard.ini -> 5920      */
    const char *roots_csv;     /* NULL -> GUARD_ROOTS -> guard.ini -> def   */
    const char *config_csv;    /* NULL -> GUARD_CONFIG_PATHS -> ini -> def  */
    const char *bind;          /* NULL -> GUARD_BIND -> "0.0.0.0"           */
    int         no_autoscan;   /* 1 -> never auto-scan this run             */
    int         autoscan_delay_ms; /* 0 -> 3000                             */
    int         no_auth;       /* 1 -> --no-auth: keep the API open         */
    int         watch_interval_s; /* 0 -> GUARD_WATCH_INTERVAL -> ini       */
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
const char *guard_api_key(void);
const char *guard_session_token(void);
int         guard_auth_required(void);
const char *guard_baseline_hmac(void);

/* Port the HTTP server actually bound (after walking forward if busy). */
void guard_set_bound_port(int port);

/* GET /api/status payload. Returns 0 or -1 on allocation failure. */
int guard_status_json(jbuf *b);

/* GET /api/autoload payload: pldmgr / OnionHEN / etaHEN autoload audit with
 * hashes and trust-list flags. Paths are prefixed by GUARD_SYSROOT (env). */
int guard_autoload_json(jbuf *b);

/* GET /api/sysaudit: appmeta/app param.json comparison, unregistered
 * app folders, duplicate content ids and mounted USB paths. */
int guard_sysaudit_json(jbuf *b);

/* GET /api/rules and POST /api/rules/reload payload: re-reads the rules
 * files (official + local) from disk and reports counts + mtimes. */
int guard_rules_json(jbuf *b);

/* Add one hash to rules/local_good.txt ("good") or rules/local_bad.txt
 * ("bad"). `added` is set to 1 when a line was appended, 0 when it already
 * existed. Returns 0 on success, -1 with err filled. */
int guard_trust_add(const char *sha, const char *verdict, const char *name,
                    int *added, char *err, size_t errsz);

/* GET /api/history payload: last `limit` scan summaries, newest first. */
int guard_history_json(jbuf *b, int limit);

/* Latest report (malloc'd, NUL-terminated). NULL when there is none.
 * Caller frees. */
char *guard_report_copy(size_t *len);

/* Start a background scan. Returns 0 accepted, 1 already scanning,
 * -1 error (err filled). */
int guard_start_scan(char *err, size_t errsz);

/* Startup auto-scan hook: scans once if enabled && baseline exists. */
void guard_autoscan_tick(void);

/* Watch mode: call about once per second. Stat-only expiry check every
 * watch interval; a difference starts a full scan. */
void guard_watch_tick(void);

/* Scheduled scans: call about once per second. When scan_interval > 0,
 * protection is enabled and a baseline exists, starts a full scan every
 * scan_interval seconds (origin "sched"). */
void guard_schedule_tick(void);

/* Persist scan_interval= in guard.ini (0 disables periodic scans). */
int guard_set_schedule(int interval_s, char *err, size_t errsz);

/* Persist enabled= in guard.ini (other keys/lines kept) and update state.
 * Returns 0 on success, -1 on failure (err filled). */
int guard_set_enabled(int enabled, char *err, size_t errsz);
int guard_enabled_get(void);
int64_t guard_enabled_time(void);

/* Persist watch= / gate= in guard.ini. */
int guard_set_watch(int enabled, char *err, size_t errsz);
int guard_set_gate(int enabled, char *err, size_t errsz);

/* Write baseline.json from the latest completed scan and use it from now on.
 * Returns 0, or -1 with err "scan first" (or a write error). */
int guard_make_baseline(char *time_out, size_t time_sz, int64_t *epoch_out,
                        int *files_out, char *sha_out, size_t sha_sz,
                        char *err, size_t errsz);

/* Quarantine: move a file inside one of the scan roots into
 * <data>/quarantine/<id>/ (reversible), list entries, restore, delete. */
int guard_quarantine_json(jbuf *b);
int guard_quarantine_move(const char *path, const char *reason,
                          char *err, size_t errsz);
int guard_quarantine_restore(const char *id, char *err, size_t errsz);
int guard_quarantine_delete(const char *id, char *err, size_t errsz);

/* GET /api/ports payload: probe common localhost ports, compare with the
 * expected list (guard.ini ports_expected=). */
int guard_ports_json(jbuf *b);

#endif /* GUARD_H */
