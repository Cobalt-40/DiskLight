#include "dl_sha256.h"
#include "dl_safety.h"

#include <stdlib.h>
#include <string.h>

#define DL_PARTIAL_WINDOW (64ULL * 1024ULL)
#define DL_STREAM_CHUNK   (64u * 1024u)

static const uint32_t kRoundK[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(DL_Sha256Ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + kRoundK[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void dl_sha256_init(DL_Sha256Ctx *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bit_len  = 0;
    ctx->buf_len  = 0;
}

void dl_sha256_update(DL_Sha256Ctx *ctx, const uint8_t *data, size_t len) {
    if (!ctx || !data || len == 0) return;
    ctx->bit_len += (uint64_t)len * 8ULL;

    size_t i = 0;
    if (ctx->buf_len > 0) {
        size_t need = 64 - ctx->buf_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        i += take;
        if (ctx->buf_len == 64) {
            sha256_transform(ctx, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (i + 64 <= len) {
        sha256_transform(ctx, data + i);
        i += 64;
    }
    if (i < len) {
        memcpy(ctx->buf, data + i, len - i);
        ctx->buf_len = len - i;
    }
}

void dl_sha256_final(DL_Sha256Ctx *ctx, uint8_t out_digest[DL_SHA256_DIGEST_SIZE]) {
    uint64_t bit_len = ctx->bit_len;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56) {
        while (ctx->buf_len < 64) ctx->buf[ctx->buf_len++] = 0;
        sha256_transform(ctx, ctx->buf);
        ctx->buf_len = 0;
    }
    while (ctx->buf_len < 56) ctx->buf[ctx->buf_len++] = 0;
    for (int i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)(bit_len >> (56 - i * 8));
    }
    sha256_transform(ctx, ctx->buf);

    for (int i = 0; i < 8; i++) {
        out_digest[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        out_digest[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out_digest[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out_digest[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

void dl_sha256_bytes(const uint8_t *data, size_t len,
                     uint8_t out_digest[DL_SHA256_DIGEST_SIZE]) {
    DL_Sha256Ctx ctx;
    dl_sha256_init(&ctx);
    dl_sha256_update(&ctx, data, len);
    dl_sha256_final(&ctx, out_digest);
}

static HANDLE open_read_ext(const wchar_t *path) {
    wchar_t ext[4300];
    const wchar_t *target = path;
    if (dl_path_to_extended_w(path, ext, 4300)) {
        target = ext;
    }
    return CreateFileW(target, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
}

bool dl_sha256_file_partial_w(const wchar_t *path, uint64_t file_size,
                              uint8_t out_digest[DL_SHA256_DIGEST_SIZE]) {
    HANDLE h = open_read_ext(path);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }

    uint8_t *chunk = (uint8_t *)malloc(DL_STREAM_CHUNK);
    if (!chunk) {
        CloseHandle(h);
        return false;
    }

    DL_Sha256Ctx ctx;
    dl_sha256_init(&ctx);
    /* Mix exact size first for domain separation. */
    uint8_t sz_le[8];
    for (int i = 0; i < 8; i++) sz_le[i] = (uint8_t)(file_size >> (i * 8));
    dl_sha256_update(&ctx, sz_le, 8);

    DWORD got = 0;
    BOOL ok = ReadFile(h, chunk, DL_STREAM_CHUNK, &got, NULL);
    if (!ok) {
        free(chunk);
        CloseHandle(h);
        return false;
    }
    if (got > 0) dl_sha256_update(&ctx, chunk, got);

    if (file_size > DL_PARTIAL_WINDOW) {
        LARGE_INTEGER pos;
        pos.QuadPart = (LONGLONG)(file_size - DL_PARTIAL_WINDOW);
        if (pos.QuadPart < (LONGLONG)DL_PARTIAL_WINDOW) {
            pos.QuadPart = (LONGLONG)DL_PARTIAL_WINDOW;
        }
        if (SetFilePointerEx(h, pos, NULL, FILE_BEGIN)) {
            if (!ReadFile(h, chunk, DL_STREAM_CHUNK, &got, NULL)) {
                free(chunk);
                CloseHandle(h);
                return false;
            }
            if (got > 0) dl_sha256_update(&ctx, chunk, got);
        }
    }

    free(chunk);
    CloseHandle(h);
    dl_sha256_final(&ctx, out_digest);
    return true;
}

bool dl_sha256_file_full_w(const wchar_t *path,
                           const volatile LONG *cancel_flag,
                           uint8_t out_digest[DL_SHA256_DIGEST_SIZE]) {
    HANDLE h = open_read_ext(path);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    uint8_t *chunk = (uint8_t *)malloc(DL_STREAM_CHUNK);
    if (!chunk) {
        CloseHandle(h);
        return false;
    }

    DL_Sha256Ctx ctx;
    dl_sha256_init(&ctx);
    bool ok = true;
    for (;;) {
        if (cancel_flag && InterlockedCompareExchange((volatile LONG *)cancel_flag, 0, 0) != 0) {
            ok = false;
            break;
        }
        DWORD got = 0;
        if (!ReadFile(h, chunk, DL_STREAM_CHUNK, &got, NULL)) {
            ok = false;
            break;
        }
        if (got == 0) break;
        dl_sha256_update(&ctx, chunk, got);
    }

    free(chunk);
    CloseHandle(h);
    if (ok) {
        dl_sha256_final(&ctx, out_digest);
    }
    return ok;
}
