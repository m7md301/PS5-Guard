/* elfscan.h - PS5 Guard deep ELF read-only inspection (v1.0).
 *
 * Static analysis only: the payload never executes a scanned file. For every
 * ELF found during a scan we parse the ELF64 headers, count imports, measure
 * Shannon entropy (whole file, 4 KiB windows, sections) and run one
 * Aho-Corasick pass over the bytes with a dictionary of unusual tokens
 * (network, exec/persistence, debug, packer). The result is a small evidence
 * record attached to the report entry; it is a hint for the user, not a
 * verdict.
 */
#ifndef GUARD_ELFSCAN_H
#define GUARD_ELFSCAN_H

#include <stdint.h>

/* Files larger than this are not inspected (edges-hash rule still applies). */
#define GUARD_ELF_MAX_BYTES (32u * 1024u * 1024u)
#define GUARD_ELF_MATCH_MAX 8
#define GUARD_ELF_MATCH_LEN 32
#define GUARD_ELF_RISK_SCORE 4

/* Category bits (guard_elfinfo.cats). */
#define GUARD_ELF_CAT_NET  0x01 /* network / download */
#define GUARD_ELF_CAT_EXEC 0x02 /* loading, exec, persistence paths */
#define GUARD_ELF_CAT_DBG  0x04 /* debugger / memory tools */
#define GUARD_ELF_CAT_PACK 0x08 /* packer markers */

typedef struct {
    uint8_t  valid;      /* ELF64 little-endian with sane headers */
    uint8_t  etype;      /* 2 = EXEC, 3 = DYN */
    uint8_t  wx;         /* a PT_LOAD segment is writable + executable */
    uint8_t  high_sec;   /* a section (>= 2 KiB) has entropy >= threshold */
    uint8_t  cats;       /* GUARD_ELF_CAT_* bits hit by the dictionary */
    uint8_t  score;      /* 0..12 evidence score; >= 4 raises elf-risk */
    uint8_t  nmatch;     /* how many distinct tokens are in matches[] */
    uint16_t imports;    /* .dynsym symbols with a name (capped 65535) */
    uint16_t high_windows; /* 4 KiB windows at/above the entropy threshold */
    float    entropy_max; /* highest window entropy (bits/byte) */
    float    entropy_avg; /* whole-file entropy (bits/byte) */
    char     matches[GUARD_ELF_MATCH_MAX][GUARD_ELF_MATCH_LEN];
} guard_elfinfo;

/* Inspect one path. Returns NULL when the file cannot be read or is not an
 * ELF64 file (truncated fixtures included); caller frees with guard_elf_free. */
guard_elfinfo *guard_elf_analyze(const char *path, uint64_t size);
guard_elfinfo *guard_elf_dup(const guard_elfinfo *e);
void           guard_elf_free(guard_elfinfo *e);

#endif /* GUARD_ELFSCAN_H */
