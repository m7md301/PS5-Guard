/* sha256.h - compact SHA-256 (FIPS 180-4), no external dependencies.
 *
 * Public-domain-style implementation: standard algorithm, own code.
 * Used to fingerprint scanned files and to compare against the rules files.
 */
#ifndef GUARD_SHA256_H
#define GUARD_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;      /* message length in bits */
    uint8_t  data[64];    /* partially filled block */
    size_t   datalen;
} sha256_ctx;

void sha256_init(sha256_ctx *ctx);
void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len);
void sha256_final(sha256_ctx *ctx, uint8_t hash[32]);

/* Lower-case hex (64 chars) + NUL. */
void sha256_hex(const uint8_t hash[32], char out[65]);

/* HMAC-SHA256 (RFC 2104): compute the 32-byte MAC of msg under key. */
void sha256_hmac(const uint8_t *key, size_t keylen, const uint8_t *msg,
                 size_t msglen, uint8_t out[32]);

#endif /* GUARD_SHA256_H */
