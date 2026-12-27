#ifndef DISKLIGHT_QUARANTINE_H
#define DISKLIGHT_QUARANTINE_H

/*
 * Per-drive restorable Quarantine engine with atomic UTF-8 Undo manifest.
 * Pure C11/C17 + Win32 kernel32/advapi32/shell32 — NO UI code (no HWND).
 *
 * Guarantees:
 *  - Per-drive Quarantine folders (same-drive rename = instant, 0 copy)
 *  - Pre-flight free-space check (100 MB safety buffer)
 *  - Hard deny-list check enforced INSIDE the move engine before every move
 *  - Plain, unencrypted, browsable files + atomic UTF-8 manifest.tsv
 *  - Safe Restore never overwrites an existing file ("name (restored).ext")
 *  - Skips locked/in-use files cleanly and records why
 *  - Permanent delete allowed ONLY for entries inside a Quarantine root
 *  - Optional Windows Recycle Bin fallback & optional X-day retention prune
 */

#include "dl_types.h"
#include "dl_safety.h"
#include "dl_scanner.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

typedef enum DL_QuarantineGroupBy {
    DL_QGROUP_CATEGORY = 0,
    DL_QGROUP_SESSION  = 1,
    DL_QGROUP_OLDEST   = 2
} DL_QuarantineGroupBy;

typedef struct DL_QEntry {
    wchar_t       *root_dir;          /* owning quarantine root (e.g. D:\.DiskLight-Quarantine) */
    wchar_t       *batch_id;          /* e.g. L"20261227_232015_001" */
    DL_ScanMode    mode;
    DL_CategoryId  category;
    wchar_t       *title;             /* human label, e.g. L"Chrome Cache" */
    wchar_t       *original_path;     /* canonical path before move */
    wchar_t       *quarantined_path;  /* plain browsable path inside Quarantine */
    uint64_t       size_bytes;
    uint64_t       moved_unix_sec;    /* UTC epoch seconds */
} DL_QEntry;

typedef struct DL_QList {
    DL_QEntry     *items;
    size_t         len;
    size_t         cap;
    uint64_t       total_bytes;
} DL_QList;

typedef struct DL_QItemToMove {
    const wchar_t *path;
    DL_CategoryId  category;
    const wchar_t *title;
    uint64_t       size_bytes;
} DL_QItemToMove;

typedef struct DL_QSkippedItem {
    wchar_t       *path;
    DWORD          win32_error;
    DL_SafetyVerdict safety_verdict;
    wchar_t       *reason;
} DL_QSkippedItem;

typedef struct DL_QMoveResult {
    wchar_t         batch_id[48];
    uint64_t        moved_count;
    uint64_t        moved_bytes;
    uint64_t        skipped_count;
    uint64_t        skipped_bytes;
    DL_QSkippedItem *skipped;
    size_t          skipped_len;
    size_t          skipped_cap;
    bool            low_space_aborted;
} DL_QMoveResult;

typedef struct DL_QRestoreResult {
    uint64_t restored_count;
    uint64_t restored_bytes;
    uint64_t renamed_count;  /* restored as "name (restored).ext" to avoid overwrite */
    uint64_t failed_count;
} DL_QRestoreResult;

typedef struct DL_QDeleteResult {
    uint64_t deleted_count;
    uint64_t deleted_bytes;
    uint64_t failed_count;
} DL_QDeleteResult;

/* Determine the per-drive Quarantine root directory for a source drive letter.
 *  - If `app_data_dir` is on the same drive as `drive_letter`, uses `<app_data_dir>\Quarantine`.
 *  - Else uses `<drive_letter>:\.DiskLight-Quarantine`.
 * Returns true on success. */
bool dl_quarantine_root_for_drive(wchar_t drive_letter,
                                  const wchar_t *app_data_dir,
                                  wchar_t *out, size_t out_cap);

/* Pre-flight free-space check.
 * Verifies free_bytes >= extra_bytes_needed + DL_SAFETY_FREE_BUFFER_BYTES.
 * Pass extra_bytes_needed = 0 for same-drive renames. */
bool dl_quarantine_check_free_space(const wchar_t *drive_root,
                                    uint64_t extra_bytes_needed,
                                    uint64_t *out_free_bytes);

/* Check if Quarantine is "getting big" (total > warn_bytes OR drive free < low_free_bytes). */
bool dl_quarantine_is_getting_big(uint64_t total_q_bytes,
                                  uint64_t drive_free_bytes,
                                  uint64_t warn_bytes,
                                  uint64_t low_free_bytes);

/* Move candidate items into per-drive Quarantine folders with atomic manifest writes.
 * `override_q_root`: optional single Quarantine root for deterministic unit tests
 *                    (must be on the same drive as test files). Pass NULL in production.
 * `app_data_dir`:    e.g. %LOCALAPPDATA%\DiskLight (used when override_q_root == NULL).
 * `sctx`:            optional safety context (NULL = live OS env).
 * Caller must release `out_result` with dl_q_move_result_free(). */
bool dl_quarantine_move_items(const DL_QItemToMove *items,
                              size_t count,
                              DL_ScanMode mode,
                              const wchar_t *app_data_dir,
                              const wchar_t *override_q_root,
                              const DL_SafetyContext *sctx,
                              const volatile LONG *cancel_flag,
                              DL_QMoveResult *out_result);

void dl_q_move_result_free(DL_QMoveResult *res);

/* Load all Quarantine entries from one or more Quarantine root folders.
 * Caller must release `out_list` with dl_q_list_free(). */
bool dl_quarantine_load_roots(const wchar_t *const *roots,
                              size_t root_count,
                              DL_QList *out_list);

/* Sort a loaded DL_QList in-place for display (Category / Session / Oldest). */
void dl_quarantine_sort_list(DL_QList *list, DL_QuarantineGroupBy group_by);

void dl_q_list_free(DL_QList *list);

/* Restore selected entries (by indices into `list`).
 * Recreates missing parent dirs and NEVER overwrites an existing file
 * (renames restored file to "name (restored).ext", "name (restored 2).ext", ...).
 * Updates each owning manifest.tsv atomically. */
bool dl_quarantine_restore_indices(const DL_QList *list,
                                   const size_t *indices,
                                   size_t index_count,
                                   DL_QRestoreResult *out_result);

/* Restore the most recent batch (by moved_unix_sec / batch_id) — backs Ctrl+Z. */
bool dl_quarantine_restore_last_batch(const DL_QList *list,
                                      DL_QRestoreResult *out_result);

/* Permanently delete selected entries inside Quarantine ONLY.
 * Refuses any path that is not strictly inside its owning `root_dir`.
 * Updates manifests atomically and removes empty batch directories. */
bool dl_quarantine_delete_indices(const DL_QList *list,
                                  const size_t *indices,
                                  size_t index_count,
                                  DL_QDeleteResult *out_result);

/* Permanently delete ALL entries currently in `list`. */
bool dl_quarantine_empty_all(const DL_QList *list,
                             DL_QDeleteResult *out_result);

/* Optional startup retention helper: delete entries older than `max_age_days`.
 * When max_age_days == 0 (the default "Never"), does nothing and returns true. */
bool dl_quarantine_prune_older_than(const wchar_t *const *roots,
                                    size_t root_count,
                                    uint32_t max_age_days,
                                    uint64_t now_unix_sec,
                                    DL_QDeleteResult *out_result);

/* Optional alternative destination: send items to the Windows Recycle Bin.
 * Still enforces dl_safety_check_move_path_w on every single path first! */
bool dl_send_to_recycle_bin(const wchar_t *const *paths,
                            size_t count,
                            const DL_SafetyContext *sctx,
                            uint64_t *out_deleted_count,
                            uint64_t *out_failed_count);

/* Current UTC epoch seconds helper (used for manifests & retention). */
uint64_t dl_unix_now_sec(void);

#endif /* DISKLIGHT_QUARANTINE_H */
