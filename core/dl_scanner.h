#ifndef DISKLIGHT_SCANNER_H
#define DISKLIGHT_SCANNER_H

/*
 * Non-admin Win32 scanner engine (FindFirstFileExW + safety rules).
 * Pure C11/C17 + kernel32/advapi32 — NO UI code (no HWND).
 *
 * Key guarantees:
 *  - Skips reparse points (no loops, no cloud triggers)
 *  - Skips cloud placeholders (OFFLINE / RECALL_ON_DATA_ACCESS / RECALL_ON_OPEN)
 *  - Uses real disk size for sparse/compressed files via GetCompressedFileSizeW
 *  - Never scans other Windows users, USB/external drives, or OneDrive
 *  - Marks running browsers/apps as DL_RISK_IN_USE (never auto-kills)
 *  - Windows-managed space hogs are read-only Info rows with Copy command text
 */

#include "dl_types.h"
#include "dl_safety.h"
#include "dl_system.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

/* Category IDs for Light, Deep, and Info rows. */
typedef enum DL_CategoryId {
    DL_CAT_USER_TEMP = 0,
    DL_CAT_BROWSER_CACHE,
    DL_CAT_APP_CACHE,
    DL_CAT_CRASH_DUMPS,
    DL_CAT_THUMBNAIL_CACHE,
    DL_CAT_OLD_INSTALLERS,
    DL_CAT_LARGE_OLD_FILES,
    DL_CAT_WIN_TEMP,
    DL_CAT_WU_CACHE,
    DL_CAT_MINIDUMP,
    DL_CAT_DUPLICATES,
    /* Read-only Windows-managed Info rows (Deep/Custom) */
    DL_CAT_INFO_HIBERFIL,
    DL_CAT_INFO_PAGEFILE,
    DL_CAT_INFO_WINSXS,
    DL_CAT_INFO_WINDOWS_OLD,
    DL_CAT_INFO_WSL_DOCKER
} DL_CategoryId;

/* Reason a file was skipped during scanning (never silently swallowed). */
typedef enum DL_SkipReason {
    DL_SKIP_NONE = 0,
    DL_SKIP_REPARSE,
    DL_SKIP_CLOUD_PLACEHOLDER,
    DL_SKIP_ACCESS_DENIED,
    DL_SKIP_SAFETY_DENIED
} DL_SkipReason;

/* Single discovered file entry. */
typedef struct DL_ScanFile {
    wchar_t       *path;          /* canonical local path (heap-allocated) */
    uint64_t       disk_bytes;    /* actual disk usage (sparse/compressed aware) */
    uint64_t       logical_bytes; /* logical file size */
    FILETIME       last_write_utc;
} DL_ScanFile;

/* Logical review row (e.g. "Chrome Cache", "User Temp Files", "Hibernation"). */
typedef struct DL_ScanGroup {
    DL_CategoryId  category;
    DL_RiskLevel   risk;
    bool           checked_default;
    bool           is_info_only;
    uint32_t       app_flag;        /* DL_APP_* bit if tied to a running app */
    wchar_t       *title;
    wchar_t       *plain_desc;
    wchar_t       *copy_command;    /* populated for read-only Info rows */
    wchar_t       *source_folder;   /* primary folder for "Open folder" */
    uint64_t       disk_bytes;      /* total actual disk bytes of matched files */
    uint64_t       logical_bytes;
    uint64_t       file_count;
    uint64_t       skipped_count;
    uint64_t       skipped_bytes;
    DL_ScanFile   *files;           /* sorted descending by disk_bytes */
    size_t         files_len;
    size_t         files_cap;
} DL_ScanGroup;

typedef struct DL_ScanResult {
    DL_ScanGroup  *groups;
    size_t         groups_len;
    size_t         groups_cap;
    uint64_t       total_safe_bytes;
    uint64_t       total_check_bytes;
    uint64_t       total_info_bytes;
    uint64_t       total_skipped_bytes;
    uint64_t       total_skipped_count;
    uint32_t       running_mask;
    uint64_t       scan_duration_ms;
    bool           was_cancelled;
} DL_ScanResult;

typedef void (*DL_ScanProgressFn)(const wchar_t *current_path,
                                  uint64_t files_seen,
                                  uint64_t bytes_seen,
                                  void *user_ctx);

/* Custom category bitmask when mode == DL_MODE_CUSTOM. */
enum {
    DL_CUSTOM_TEMP       = 1u << 0,
    DL_CUSTOM_CACHES     = 1u << 1,
    DL_CUSTOM_DUMPS      = 1u << 2,
    DL_CUSTOM_INSTALLERS = 1u << 3,
    DL_CUSTOM_LARGE_OLD  = 1u << 4,
    DL_CUSTOM_INFO_ROWS  = 1u << 5,
    DL_CUSTOM_DUPLICATES = 1u << 6,
    DL_CUSTOM_ALL        = 0x7Fu
};

typedef struct DL_ScanOptions {
    DL_ScanMode             mode;
    uint32_t                custom_mask;       /* used only when mode == DL_MODE_CUSTOM */
    uint32_t                old_installer_days;
    uint64_t                large_file_bytes;
    uint32_t                large_file_days;
    const wchar_t *const   *exclude_dirs;      /* optional user-excluded folders */
    size_t                  exclude_count;
    const volatile LONG    *cancel_flag;       /* optional cooperative cancellation */
    DL_ScanProgressFn       progress_fn;       /* optional progress callback */
    void                   *progress_ctx;
    /* Optional deterministic overrides (NULL/0 = live system defaults). */
    const DL_SafetyContext *safety_ctx;
    FILETIME                now_utc;           /* zero = GetSystemTimeAsFileTime */
    uint32_t                running_mask_override;
    bool                    use_running_override;
} DL_ScanOptions;

/* Initialize DL_ScanOptions with locked-in v0.1 defaults. */
void dl_scan_options_init_defaults(DL_ScanOptions *opts, DL_ScanMode mode);

/* Run a complete non-admin scan into `out_result`.
 * Caller must release resources with dl_scan_result_free(out_result). */
bool dl_scan_run(const DL_ScanOptions *opts, DL_ScanResult *out_result);

/* Free all heap memory owned by a DL_ScanResult and zero it. */
void dl_scan_result_free(DL_ScanResult *res);

/* Targeted helpers exposed for deterministic unit testing and reuse. */
bool dl_scan_collect_dir_to_group(DL_ScanGroup *group,
                                  const wchar_t *dir_path,
                                  const wchar_t *const *ext_filter,
                                  size_t ext_count,
                                  uint64_t min_bytes,
                                  uint64_t min_age_days,
                                  const DL_ScanOptions *opts,
                                  const DL_SafetyContext *sctx,
                                  FILETIME now_utc);

/* Scan a Chromium-style browser "User Data" folder (only Cache / Code Cache / GPUCache
 * inside Default, Profile *, Guest Profile) — never logins, cookies, history, etc. */
bool dl_scan_chromium_user_data_to_group(DL_ScanGroup *group,
                                         const wchar_t *user_data_dir,
                                         const DL_ScanOptions *opts,
                                         const DL_SafetyContext *sctx,
                                         FILETIME now_utc);

/* Finalize group totals and sort its file list descending by disk_bytes. */
void dl_scan_group_finalize(DL_ScanGroup *group);

#endif /* DISKLIGHT_SCANNER_H */
