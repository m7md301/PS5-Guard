/* Brother Eye — EMBER2024-ELF (263 features, hard-negative) LightGBM model.
 * Runs inside the guard payload: static, offline, no libm. */
#ifndef GUARD_EMBER_H
#define GUARD_EMBER_H

#include <stdint.h>

/* Set the data directory that holds ember263.bin (call once after guard init). */
void guard_ember_configure(const char *data_dir);

/* Probability in [0,1] that `path` is malicious, or -1.0f if the model is
 * missing/unreadable or the file cannot be scored. */
float guard_ember_file(const char *path, uint64_t size);

#endif
