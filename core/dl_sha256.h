#ifndef DISKLIGHT_SHA256_H
#define DISKLIGHT_SHA256_H

/*
 * Pure C11/C17 FIPS 180-4 SHA-256 implementation (zero external dependencies).
 */

#include "dl_types.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#define DL_SHA256_DIGEST_SIZE 32

typedef struct DL_Sha256Ctx {
    uint32_t state[8];
    uint64_t bit_len;
    uint8_t  buf[64];
    size_t   buf_len;
} DL_Sha256Ctx;

void dl_sha256_init(DL_Sha256Ctx *ctx);
void dl_sha256_update(DL_Sha256Ctx *ctx, const uint8_t *data, size_t len);
void dl_sha256_final(DL_Sha256Ctx *ctx, uint8_t out_digest[DL_SHA256_DIGEST_SIZE]);

/* Convenience one-shot helper for memory buffers. */
void dl_sha256_bytes(const uint8_t *data, size_t len,
                     uint8_t out_digest[DL_SHA256_DIGEST_SIZE]);

/* Hash the first 64 KB + last 64 KB of a file (with file size mixed in).
 * Fast elimination stage for duplicate detection. */
bool dl_sha256_file_partial_w(const wchar_t *path, uint64_t file_size,
                              uint8_t out_digest[DL_SHA256_DIGEST_SIZE]);

/* Streaming full-file SHA-256 (64 KB chunks, cooperative cancel_flag). */
bool dl_sha256_file_full_w(const wchar_t *path,
                           const volatile LONG *cancel_flag,
                           uint8_t out_digest[DL_SHA256_DIGEST_SIZE]);

#endif /* DISKLIGHT_SHA256_H */
