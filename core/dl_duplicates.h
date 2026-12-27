#ifndef DISKLIGHT_DUPLICATES_H
#define DISKLIGHT_DUPLICATES_H

/*
 * Exact duplicate-file finder for personal/outer folders only.
 * Pure C11/C17 + kernel32 — NO UI code.
 *
 * Guarantees:
 *  - Personal folders only (never Windows, Program Files, ProgramData, AppData, .git, node_modules)
 *  - Skips 0-byte files, reparse points, cloud placeholders, and hard links (nNumberOfLinks > 1)
 *  - 4-stage exact pipeline:
 *      (1) exact file size
 *      (2) partial SHA-256 (first 64 KB + last 64 KB)
 *      (3) full-file SHA-256
 *      (4) final byte-for-byte memcmp in 64 KB chunks
 *  - At least 1 copy per group must always remain unchecked in the UI.
 */

#include "dl_types.h"
#include "dl_safety.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

typedef struct DL_DupFile {
    wchar_t  *path;
    FILETIME  last_write_utc;
} DL_DupFile;

typedef struct DL_DupGroup {
    uint64_t    file_size;
    uint64_t    reclaimable_bytes; /* file_size * (count - 1) */
    DL_DupFile *files;
    size_t      count;
} DL_DupGroup;

typedef struct DL_DupResult {
    DL_DupGroup *groups;
    size_t       groups_len;
    uint64_t     total_reclaimable_bytes;
    uint64_t     hard_links_skipped;
    uint64_t     files_considered;
    bool         was_cancelled;
} DL_DupResult;

/* Find exact duplicates across the provided root folders (must be personal/outer folders).
 * `min_bytes`: skip files smaller than max(1, min_bytes) (e.g. 1 byte or 4096 bytes).
 * Caller must release `out_result` with dl_dup_result_free(). */
bool dl_duplicates_find(const wchar_t *const *roots,
                        size_t root_count,
                        uint64_t min_bytes,
                        const wchar_t *const *exclude_dirs,
                        size_t exclude_count,
                        const DL_SafetyContext *sctx,
                        const volatile LONG *cancel_flag,
                        DL_DupResult *out_result);

void dl_dup_result_free(DL_DupResult *res);

#endif /* DISKLIGHT_DUPLICATES_H */
